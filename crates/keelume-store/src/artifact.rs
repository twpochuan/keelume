//! Canonical immutable declaration artifacts.

use std::path::{Path, PathBuf};

use keelume_model::artifact::{
    ArtifactRef, PlanCandidatePublicationBindingV1, ProjectInitBinding, PublishedArtifact,
    WorkPackageCandidatePublicationBindingV1,
};
use keelume_model::canonical::{CanonicalJson, parse_json_strict};
use keelume_model::declaration::DeclarationPayload;
use keelume_model::{
    DeclaredRef, GenerationId, ModelValue, NG_PROTOCOL, PlanRevision, Project, Revision,
    Sha256Digest, SourceRef, SurveyDraftRevision, WorkPackageSpecRevision,
    canonicalize_json_value_v1,
};

use crate::{
    digest::sha256,
    error::{StoreError, StoreErrorCode},
    fsops::{CurrentWork, FaultPoint, NoClobber, record_current_work},
    lock::WriterLease,
    store::Store,
};

/// Includes failed decodes and in-memory canonical previews, not just disk reads.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Serialize)]
pub struct ArtifactDecodeWork {
    pub attempts: u64,
    pub input_bytes: u64,
}

thread_local! {
    static DECODE_WORK: std::cell::Cell<Option<ArtifactDecodeWork>> = const { std::cell::Cell::new(None) };
}

/// Opt-in, same-thread diagnostic scope; nested scopes cannot reset a caller.
pub struct ArtifactDecodeProbe(std::marker::PhantomData<std::rc::Rc<()>>);

impl ArtifactDecodeProbe {
    pub fn start() -> Option<Self> {
        DECODE_WORK.with(|slot| {
            if slot.get().is_some() {
                return None;
            }
            slot.set(Some(ArtifactDecodeWork::default()));
            Some(Self(std::marker::PhantomData))
        })
    }

    pub fn snapshot(&self) -> ArtifactDecodeWork {
        DECODE_WORK.with(|slot| slot.get().expect("probe owns this thread"))
    }
}

impl Drop for ArtifactDecodeProbe {
    fn drop(&mut self) {
        DECODE_WORK.with(|slot| slot.set(None));
    }
}

fn payload_kind(payload: &DeclarationPayload) -> &'static str {
    match payload {
        DeclarationPayload::Project(_) => "project",
        DeclarationPayload::Survey(_) => "survey_draft_revision",
        DeclarationPayload::Plan(_) => "plan_revision",
        DeclarationPayload::WorkPackageSpec(_) => "work_package_spec_revision",
    }
}

fn payload_id(payload: &DeclarationPayload) -> &str {
    match payload {
        DeclarationPayload::Project(value) => value.id.as_str(),
        DeclarationPayload::Survey(value) => value.id.as_str(),
        DeclarationPayload::Plan(value) => value.id.as_str(),
        DeclarationPayload::WorkPackageSpec(value) => value.work_package_id.as_str(),
    }
}

fn payload_revision(payload: &DeclarationPayload) -> Option<Revision> {
    match payload {
        DeclarationPayload::Project(_) => None,
        DeclarationPayload::Survey(value) => Some(value.revision),
        DeclarationPayload::Plan(value) => Some(value.revision),
        DeclarationPayload::WorkPackageSpec(value) => Some(value.revision),
    }
}

fn payload_model_json(payload: &DeclarationPayload) -> Result<Vec<u8>, StoreError> {
    let result = match payload {
        DeclarationPayload::Project(value) => value.to_canonical_json_v1(),
        DeclarationPayload::Survey(value) => value.to_canonical_json_v1(),
        DeclarationPayload::Plan(value) => value.to_canonical_json_v1(),
        DeclarationPayload::WorkPackageSpec(value) => value.to_canonical_json_v1(),
    };
    result.map_err(|error| StoreError::new(StoreErrorCode::ArtifactCorrupt, error.to_string()))
}

fn payload_relative_path(payload: &DeclarationPayload) -> String {
    match payload {
        DeclarationPayload::Project(_) => ".keelume/project.md".to_owned(),
        DeclarationPayload::Survey(value) => format!(
            ".keelume/surveys/{}/revisions/{}.md",
            value.id.as_str(),
            value.revision.get()
        ),
        DeclarationPayload::Plan(value) => format!(
            ".keelume/plans/{}/revisions/{}.md",
            value.id.as_str(),
            value.revision.get()
        ),
        DeclarationPayload::WorkPackageSpec(value) => format!(
            ".keelume/work_packages/{}/revisions/{}.md",
            value.work_package_id.as_str(),
            value.revision.get()
        ),
    }
}

/// Typed model, canonical semantic projection, and Markdown body.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArtifactDraft {
    pub protocol: String,
    pub generation_id: GenerationId,
    pub plan_candidate_publication: Option<PlanCandidatePublicationBindingV1>,
    pub work_package_candidate_publication: Option<WorkPackageCandidatePublicationBindingV1>,
    pub project_init: Option<ProjectInitBinding>,
    pub payload: DeclarationPayload,
    pub semantic_json: CanonicalJson,
    pub markdown_body: String,
}

impl ArtifactDraft {
    /// Compute the exact reference before any publication or operation lookup.
    pub fn reference(&self) -> Result<ArtifactRef, StoreError> {
        Ok(encode_artifact(self)?.reference)
    }

    /// Encode the exact canonical bytes without publication or a read/decode.
    /// This performs no I/O and does not establish owner admission, membership
    /// or durability. Use `canonical_preview` when a fully decoded artifact is
    /// required; successful encoding alone does not promise successful decoding.
    pub fn canonical_bytes_preview(&self) -> Result<UncommittedArtifactPreview, StoreError> {
        let encoded = encode_artifact(self)?;
        Ok(UncommittedArtifactPreview {
            bytes: encoded.bytes,
            anticipated_reference: encoded.reference,
        })
    }

    /// Predict the values a canonical publish followed by a read would return.
    /// This performs no I/O and is not evidence of publication or durability.
    pub fn canonical_preview(&self) -> Result<PublishedArtifact, StoreError> {
        let encoded = encode_artifact(self)?;
        decode_artifact(&encoded.reference.path, &encoded.bytes)
    }
}

/// In-memory bytes and an anticipated reference, not a published artifact or
/// Store capability. Construction remains private to the canonical encoder.
///
/// ```compile_fail
/// use keelume_model::artifact::ArtifactRef;
/// use keelume_store::artifact::UncommittedArtifactPreview;
/// fn fabricated(reference: ArtifactRef) {
///     let _ = UncommittedArtifactPreview {
///         bytes: Vec::new(),
///         anticipated_reference: reference,
///     };
/// }
/// ```
///
/// ```compile_fail
/// use keelume_model::artifact::PublishedArtifact;
/// use keelume_store::artifact::UncommittedArtifactPreview;
/// fn published(preview: UncommittedArtifactPreview) -> PublishedArtifact { preview.into() }
/// ```
///
/// ```compile_fail
/// use keelume_store::artifact::{PublishOutcome, UncommittedArtifactPreview};
/// fn published(preview: UncommittedArtifactPreview) -> PublishOutcome { preview.into() }
/// ```
///
/// ```compile_fail
/// use keelume_store::{artifact::UncommittedArtifactPreview, lock::WriterLease};
/// fn writer(preview: UncommittedArtifactPreview) -> WriterLease { preview.into() }
/// ```
///
/// ```compile_fail
/// use keelume_store::{artifact::UncommittedArtifactPreview, current_state::CurrentAcquisitionV2};
/// fn acquired(preview: UncommittedArtifactPreview) -> CurrentAcquisitionV2 { preview.into() }
/// ```
#[derive(Debug)]
pub struct UncommittedArtifactPreview {
    bytes: Vec<u8>,
    anticipated_reference: ArtifactRef,
}

impl UncommittedArtifactPreview {
    /// Exact bytes emitted by the artifact encoder, preserving the body bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Reference anticipated from encoding, without publication or membership.
    pub fn anticipated_reference(&self) -> &ArtifactRef {
        &self.anticipated_reference
    }
}

/// Result of an immutable no-clobber publish.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PublishOutcome {
    Published(ArtifactRef),
    AlreadyPresent(ArtifactRef),
}

impl PublishOutcome {
    pub fn artifact_ref(&self) -> &ArtifactRef {
        match self {
            Self::Published(reference) | Self::AlreadyPresent(reference) => reference,
        }
    }
}

pub(crate) struct EncodedArtifact {
    pub(crate) bytes: Vec<u8>,
    pub(crate) reference: ArtifactRef,
}

impl Store {
    /// Atomically publishes a declaration without replacing an existing path.
    pub fn publish_artifact(
        &self,
        lease: &mut WriterLease,
        draft: ArtifactDraft,
    ) -> Result<PublishOutcome, StoreError> {
        self.validate_writer_lease(lease)?;
        self.validate_generation(&draft.protocol, &draft.generation_id)?;
        let encoded = encode_artifact(&draft)?;
        self.ensure_runtime(lease)?;
        let final_path = self.path_from_relative(&encoded.reference.path)?;
        self.ensure_artifact_parent(&final_path)?;
        let publish_dir = self.root.authority_path().join(".runtime/publish");
        let result = self.ops.write_no_clobber(
            &self.io_scope,
            &publish_dir,
            &final_path,
            &encoded.bytes,
            false,
        )?;
        if result == NoClobber::Published {
            let parent = final_path
                .parent()
                .expect("derived artifact path has parent");
            self.ops.sync_dir(&self.io_scope, parent)?;
            self.ops.fault(FaultPoint::AfterParentSync)?;
        }
        let actual = self.ops.read(&self.io_scope, &final_path)?;
        if actual != encoded.bytes {
            return Err(StoreError::at_path(
                StoreErrorCode::ArtifactConflict,
                final_path,
                "immutable artifact path already contains different bytes",
            ));
        }
        let published = decode_artifact(&encoded.reference.path, &actual)?;
        if published.reference != encoded.reference {
            return Err(StoreError::at_path(
                StoreErrorCode::ArtifactCorrupt,
                final_path,
                "published artifact did not reread to the expected digests",
            ));
        }
        Ok(match result {
            NoClobber::Published => PublishOutcome::Published(encoded.reference),
            NoClobber::Exists => PublishOutcome::AlreadyPresent(encoded.reference),
        })
    }

    /// Reads and fully validates one declaration reference without mutation.
    pub fn read_artifact(&self, reference: &ArtifactRef) -> Result<PublishedArtifact, StoreError> {
        self.validate_generation(&reference.protocol, &reference.generation_id)?;
        let path = self.path_from_relative(&reference.path)?;
        let bytes = self.ops.read(&self.io_scope, &path).map_err(|error| {
            StoreError::at_path(
                StoreErrorCode::MissingOrCorruptArtifact,
                path.clone(),
                error.detail,
            )
        })?;
        record_current_work(CurrentWork::ArtifactRead(bytes.len() as u64));
        let artifact = decode_artifact(&reference.path, &bytes)
            .map_err(|error| StoreError::at_path(error.code, path.clone(), error.detail))?;
        if &artifact.reference != reference {
            return Err(StoreError::at_path(
                StoreErrorCode::MissingOrCorruptArtifact,
                path,
                "artifact reference digests do not match immutable bytes",
            ));
        }
        Ok(artifact)
    }

    pub(crate) fn read_artifact_at(&self, relative: &str) -> Result<PublishedArtifact, StoreError> {
        let path = self.path_from_relative(relative)?;
        let bytes = self.ops.read(&self.io_scope, &path)?;
        record_current_work(CurrentWork::ArtifactRead(bytes.len() as u64));
        let artifact = decode_artifact(relative, &bytes)?;
        self.validate_generation(
            &artifact.reference.protocol,
            &artifact.reference.generation_id,
        )?;
        Ok(artifact)
    }

    /// Confirm only this validated declaration and its namespace ancestry.
    /// Existing directories can originate from an interrupted earlier publish.
    pub(crate) fn sync_artifact(&self, reference: &ArtifactRef) -> Result<(), StoreError> {
        let path = self.path_from_relative(&reference.path)?;
        self.ops.sync_file(&self.io_scope, &path)?;
        for parent in path.ancestors().skip(1) {
            self.ops.sync_dir(&self.io_scope, parent)?;
            if parent == self.root.as_path() {
                return Ok(());
            }
        }
        Err(StoreError::at_path(
            StoreErrorCode::InvalidEvent,
            path,
            "artifact ancestry does not reach the canonical root",
        ))
    }

    pub(crate) fn path_from_relative(&self, relative: &str) -> Result<PathBuf, StoreError> {
        let suffix = relative.strip_prefix(".keelume/").ok_or_else(|| {
            StoreError::new(
                StoreErrorCode::ArtifactCorrupt,
                "artifact path must be .keelume-relative",
            )
        })?;
        if suffix.is_empty()
            || suffix.contains('\\')
            || suffix
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == "..")
        {
            return Err(StoreError::new(
                StoreErrorCode::ArtifactCorrupt,
                "artifact path is not a clean .keelume-relative path",
            ));
        }
        Ok(self.root.authority_path().join(suffix))
    }

    fn ensure_artifact_parent(&self, final_path: &Path) -> Result<(), StoreError> {
        let authority = self.root.authority_path();
        let parent = final_path
            .parent()
            .expect("derived artifact path has parent");
        let relative = parent.strip_prefix(&authority).map_err(|_| {
            StoreError::new(
                StoreErrorCode::ArtifactCorrupt,
                "artifact escaped authority root",
            )
        })?;
        let mut current = authority;
        for (depth, component) in relative.components().enumerate() {
            current.push(component);
            self.create_dir_durable(&current, depth)?;
        }
        Ok(())
    }
}

pub(crate) fn encode_artifact(draft: &ArtifactDraft) -> Result<EncodedArtifact, StoreError> {
    if draft.protocol != NG_PROTOCOL {
        return Err(StoreError::new(
            StoreErrorCode::ArtifactCorrupt,
            "unsupported artifact protocol",
        ));
    }
    if draft.markdown_body.contains('\0') {
        return Err(StoreError::new(
            StoreErrorCode::InvalidMarkdownBody,
            "Markdown body contains NUL",
        ));
    }
    let bindings = usize::from(draft.plan_candidate_publication.is_some())
        + usize::from(draft.work_package_candidate_publication.is_some())
        + usize::from(draft.project_init.is_some());
    if bindings > 1 {
        return Err(StoreError::new(
            StoreErrorCode::ArtifactCorrupt,
            "Plan, WorkPackage and Project initialization bindings are mutually exclusive",
        ));
    }
    let live_work_package = matches!(
        &draft.payload,
        DeclarationPayload::WorkPackageSpec(spec) if spec.behavior_contract.is_some()
    );
    if draft.work_package_candidate_publication.is_some() != live_work_package {
        return Err(StoreError::new(
            StoreErrorCode::ArtifactCorrupt,
            "WorkPackage publication binding and live WorkPackage payload must occur together",
        ));
    }
    if draft.plan_candidate_publication.is_some()
        && (!matches!(&draft.payload, DeclarationPayload::Plan(_)) || draft.project_init.is_some())
    {
        return Err(StoreError::new(
            StoreErrorCode::ArtifactCorrupt,
            "Plan publication binding requires a Plan without Project initialization binding",
        ));
    }
    let plan_candidate_publication_json = draft
        .plan_candidate_publication
        .as_ref()
        .map(|binding| {
            let value = serde_json::to_value(binding).map_err(|error| {
                StoreError::new(StoreErrorCode::ArtifactCorrupt, error.to_string())
            })?;
            canonicalize_json_value_v1(&value).map_err(model_corrupt)
        })
        .transpose()?;
    let work_package_candidate_publication_json = draft
        .work_package_candidate_publication
        .as_ref()
        .map(|binding| {
            let value = serde_json::to_value(binding).map_err(|error| {
                StoreError::new(StoreErrorCode::ArtifactCorrupt, error.to_string())
            })?;
            canonicalize_json_value_v1(&value).map_err(model_corrupt)
        })
        .transpose()?;
    let project_init_json = canonicalize_json_value_v1(
        &serde_json::to_value(&draft.project_init)
            .map_err(|error| StoreError::new(StoreErrorCode::ArtifactCorrupt, error.to_string()))?,
    )
    .map_err(model_corrupt)?;
    let model_json = payload_model_json(&draft.payload)?;
    let content_digest = sha256(&model_json);
    let semantic_digest = sha256(draft.semantic_json.as_bytes());
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"+++\n");
    if work_package_candidate_publication_json.is_some() {
        bytes.extend_from_slice(b"schema_version = 3\nprotocol = \"");
    } else if plan_candidate_publication_json.is_some() {
        bytes.extend_from_slice(b"schema_version = 2\nprotocol = \"");
    } else {
        bytes.extend_from_slice(b"schema_version = 1\nprotocol = \"");
    }
    bytes.extend_from_slice(draft.protocol.as_bytes());
    bytes.extend_from_slice(b"\"\ngeneration_id = \"");
    bytes.extend_from_slice(draft.generation_id.as_str().as_bytes());
    bytes.extend_from_slice(b"\"\nproject_init_json = \"");
    bytes.extend_from_slice(
        toml_escape(std::str::from_utf8(&project_init_json).expect("JSON is UTF-8")).as_bytes(),
    );
    bytes.extend_from_slice(b"\"\n");
    if let Some(binding_json) = &plan_candidate_publication_json {
        bytes.extend_from_slice(b"plan_candidate_publication_json = \"");
        bytes.extend_from_slice(
            toml_escape(std::str::from_utf8(binding_json).expect("JSON is UTF-8")).as_bytes(),
        );
        bytes.extend_from_slice(b"\"\n");
    }
    if let Some(binding_json) = &work_package_candidate_publication_json {
        bytes.extend_from_slice(b"work_package_candidate_publication_json = \"");
        bytes.extend_from_slice(
            toml_escape(std::str::from_utf8(binding_json).expect("JSON is UTF-8")).as_bytes(),
        );
        bytes.extend_from_slice(b"\"\n");
    }
    bytes.extend_from_slice(b"kind = \"");
    bytes.extend_from_slice(toml_escape(payload_kind(&draft.payload)).as_bytes());
    bytes.extend_from_slice(b"\"\nid = \"");
    bytes.extend_from_slice(toml_escape(payload_id(&draft.payload)).as_bytes());
    bytes.extend_from_slice(b"\"\n");
    if let Some(revision) = payload_revision(&draft.payload) {
        bytes.extend_from_slice(format!("revision = {}\n", revision.get()).as_bytes());
    }
    bytes.extend_from_slice(b"content_digest = \"");
    bytes.extend_from_slice(content_digest.as_str().as_bytes());
    bytes.extend_from_slice(b"\"\nsemantic_digest = \"");
    bytes.extend_from_slice(semantic_digest.as_str().as_bytes());
    bytes.extend_from_slice(b"\"\nmodel_json = \"");
    bytes.extend_from_slice(
        toml_escape(std::str::from_utf8(&model_json).expect("JSON is UTF-8")).as_bytes(),
    );
    bytes.extend_from_slice(b"\"\nsemantic_json = \"");
    bytes.extend_from_slice(
        toml_escape(std::str::from_utf8(draft.semantic_json.as_bytes()).expect("JSON is UTF-8"))
            .as_bytes(),
    );
    bytes.extend_from_slice(b"\"\n+++\n\n");
    bytes.extend_from_slice(draft.markdown_body.as_bytes());
    let reference = ArtifactRef {
        protocol: draft.protocol.clone(),
        generation_id: draft.generation_id.clone(),
        path: payload_relative_path(&draft.payload),
        raw_digest: sha256(&bytes),
        content_digest,
        semantic_digest,
    };
    Ok(EncodedArtifact { bytes, reference })
}

fn toml_escape(value: &str) -> String {
    let mut output = String::new();
    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\u{0008}' => output.push_str("\\b"),
            '\t' => output.push_str("\\t"),
            '\u{000c}' => output.push_str("\\f"),
            '\r' => output.push_str("\\r"),
            control if control <= '\u{001f}' || control == '\u{007f}' => {
                use std::fmt::Write;
                write!(&mut output, "\\u{:04X}", control as u32)
                    .expect("writing into String cannot fail");
            }
            other => output.push(other),
        }
    }
    output
}

pub(crate) fn decode_artifact(
    relative_path: &str,
    bytes: &[u8],
) -> Result<PublishedArtifact, StoreError> {
    DECODE_WORK.with(|slot| {
        if let Some(mut work) = slot.get() {
            work.attempts += 1;
            work.input_bytes += bytes.len() as u64;
            slot.set(Some(work));
        }
    });
    let text = std::str::from_utf8(bytes).map_err(|error| {
        StoreError::new(
            StoreErrorCode::ArtifactCorrupt,
            format!("artifact is not UTF-8: {error}"),
        )
    })?;
    let rest = text.strip_prefix("+++\n").ok_or_else(|| {
        StoreError::new(StoreErrorCode::ArtifactCorrupt, "missing opening delimiter")
    })?;
    let (header, body) = rest.split_once("+++\n\n").ok_or_else(|| {
        StoreError::new(
            StoreErrorCode::ArtifactCorrupt,
            "missing canonical closing delimiter",
        )
    })?;
    if body.contains('\0') {
        return Err(StoreError::new(
            StoreErrorCode::ArtifactCorrupt,
            "artifact body must be NUL-free",
        ));
    }
    let table: toml::Table = toml::from_str(header).map_err(|error| {
        StoreError::new(
            StoreErrorCode::ArtifactCorrupt,
            format!("invalid TOML: {error}"),
        )
    })?;
    let schema_version = table_integer(&table, "schema_version")?;
    let kind = table_string(&table, "kind")?;
    let has_revision = match kind {
        "project" => false,
        "survey_draft_revision" | "plan_revision" | "work_package_spec_revision" => true,
        _ => {
            return Err(StoreError::new(
                StoreErrorCode::ArtifactCorrupt,
                "unknown artifact kind",
            ));
        }
    };
    let (has_plan_binding, has_work_package_binding) = match schema_version {
        1 => (false, false),
        2 if kind == "plan_revision" => (true, false),
        3 if kind == "work_package_spec_revision" => (false, true),
        _ => {
            return Err(StoreError::new(
                StoreErrorCode::ArtifactCorrupt,
                "unsupported artifact schema and kind",
            ));
        }
    };
    const COMMON_KEYS: [&str; 10] = [
        "schema_version",
        "protocol",
        "generation_id",
        "project_init_json",
        "kind",
        "id",
        "content_digest",
        "semantic_digest",
        "model_json",
        "semantic_json",
    ];
    let expected_keys = COMMON_KEYS.len()
        + usize::from(has_revision)
        + usize::from(has_plan_binding)
        + usize::from(has_work_package_binding);
    if table.len() != expected_keys
        || COMMON_KEYS.iter().any(|key| !table.contains_key(*key))
        || table.contains_key("revision") != has_revision
        || table.contains_key("plan_candidate_publication_json") != has_plan_binding
        || table.contains_key("work_package_candidate_publication_json") != has_work_package_binding
    {
        return Err(StoreError::new(
            StoreErrorCode::ArtifactCorrupt,
            "front matter contains missing or unknown keys",
        ));
    }
    let protocol = table_string(&table, "protocol")?;
    if protocol != NG_PROTOCOL {
        return Err(StoreError::new(
            StoreErrorCode::ArtifactCorrupt,
            "unsupported artifact protocol",
        ));
    }
    let generation_id =
        GenerationId::new(table_string(&table, "generation_id")?).map_err(model_corrupt)?;
    let project_init = decode_project_init(table_string(&table, "project_init_json")?.as_bytes())?;
    let plan_candidate_publication = if has_plan_binding {
        Some(decode_plan_candidate_publication(
            table_string(&table, "plan_candidate_publication_json")?.as_bytes(),
        )?)
    } else {
        None
    };
    let work_package_candidate_publication = if has_work_package_binding {
        Some(decode_work_package_candidate_publication(
            table_string(&table, "work_package_candidate_publication_json")?.as_bytes(),
        )?)
    } else {
        None
    };
    let id = table_string(&table, "id")?;
    let content_digest = parse_digest(table_string(&table, "content_digest")?)?;
    let semantic_digest = parse_digest(table_string(&table, "semantic_digest")?)?;
    let model_json = table_string(&table, "model_json")?.as_bytes();
    let semantic_bytes = table_string(&table, "semantic_json")?.as_bytes();
    parse_json_strict(model_json).map_err(model_corrupt)?;
    parse_json_strict(semantic_bytes).map_err(model_corrupt)?;
    let semantic_json = CanonicalJson::new(semantic_bytes.to_vec())
        .map_err(|error| StoreError::new(StoreErrorCode::ArtifactCorrupt, error.detail))?;
    if sha256(model_json) != content_digest || sha256(semantic_bytes) != semantic_digest {
        return Err(StoreError::new(
            StoreErrorCode::ArtifactCorrupt,
            "content digest mismatch",
        ));
    }
    let revision = table
        .get("revision")
        .map(|_| table_integer(&table, "revision"))
        .transpose()?;
    let payload = match kind {
        "project" => {
            if revision.is_some() {
                return Err(StoreError::new(
                    StoreErrorCode::ArtifactCorrupt,
                    "project has revision",
                ));
            }
            DeclarationPayload::Project(Project::from_json_v1(model_json).map_err(model_corrupt)?)
        }
        "survey_draft_revision" => DeclarationPayload::Survey(
            SurveyDraftRevision::from_json_v1(model_json).map_err(model_corrupt)?,
        ),
        "plan_revision" => {
            DeclarationPayload::Plan(PlanRevision::from_json_v1(model_json).map_err(model_corrupt)?)
        }
        "work_package_spec_revision" if has_work_package_binding => {
            DeclarationPayload::WorkPackageSpec(
                WorkPackageSpecRevision::from_live_json_v1(model_json).map_err(model_corrupt)?,
            )
        }
        "work_package_spec_revision" => DeclarationPayload::WorkPackageSpec(
            WorkPackageSpecRevision::from_json_v1(model_json).map_err(model_corrupt)?,
        ),
        _ => {
            return Err(StoreError::new(
                StoreErrorCode::ArtifactCorrupt,
                "unknown artifact kind",
            ));
        }
    };
    if payload_id(&payload) != id
        || payload_revision(&payload).map(Revision::get) != revision
        || payload_relative_path(&payload) != relative_path
        || payload_model_json(&payload)? != model_json
    {
        return Err(StoreError::new(
            StoreErrorCode::ArtifactCorrupt,
            "typed metadata, path, or canonical model bytes disagree",
        ));
    }
    let draft = ArtifactDraft {
        protocol: protocol.to_owned(),
        generation_id,
        plan_candidate_publication: plan_candidate_publication.clone(),
        work_package_candidate_publication: work_package_candidate_publication.clone(),
        project_init: project_init.clone(),
        payload: payload.clone(),
        semantic_json: semantic_json.clone(),
        markdown_body: body.to_owned(),
    };
    let encoded = encode_artifact(&draft)?;
    if encoded.bytes != bytes {
        return Err(StoreError::new(
            StoreErrorCode::ArtifactCorrupt,
            "artifact is not in the unique canonical lexical form",
        ));
    }
    Ok(PublishedArtifact {
        reference: encoded.reference,
        plan_candidate_publication,
        work_package_candidate_publication,
        project_init,
        payload,
        semantic_json,
        markdown_body: body.to_owned(),
    })
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePlanCandidatePublication {
    operation_epoch: u64,
    operation_id: String,
    request_digest: String,
}

fn decode_plan_candidate_publication(
    bytes: &[u8],
) -> Result<PlanCandidatePublicationBindingV1, StoreError> {
    let value = parse_json_strict(bytes).map_err(model_corrupt)?;
    let wire: WirePlanCandidatePublication = serde_json::from_value(value)
        .map_err(|error| StoreError::new(StoreErrorCode::ArtifactCorrupt, error.to_string()))?;
    Ok(PlanCandidatePublicationBindingV1 {
        operation_epoch: keelume_model::OperationEpoch::new(wire.operation_epoch)
            .map_err(model_corrupt)?,
        operation_id: parse_digest(&wire.operation_id)?,
        request_digest: parse_digest(&wire.request_digest)?,
    })
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WireWorkPackageCandidatePublication {
    operation_epoch: u64,
    operation_id: String,
    request_digest: String,
}

fn decode_work_package_candidate_publication(
    bytes: &[u8],
) -> Result<WorkPackageCandidatePublicationBindingV1, StoreError> {
    let value = parse_json_strict(bytes).map_err(model_corrupt)?;
    let wire: WireWorkPackageCandidatePublication = serde_json::from_value(value)
        .map_err(|error| StoreError::new(StoreErrorCode::ArtifactCorrupt, error.to_string()))?;
    Ok(WorkPackageCandidatePublicationBindingV1 {
        operation_epoch: keelume_model::OperationEpoch::new(wire.operation_epoch)
            .map_err(model_corrupt)?,
        operation_id: parse_digest(&wire.operation_id)?,
        request_digest: parse_digest(&wire.request_digest)?,
    })
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WireProjectInit {
    operation_id: String,
    actor_reference: String,
    provenance: Vec<serde_json::Value>,
}

fn decode_project_init(bytes: &[u8]) -> Result<Option<ProjectInitBinding>, StoreError> {
    let value = parse_json_strict(bytes).map_err(model_corrupt)?;
    let wire: Option<WireProjectInit> = serde_json::from_value(value)
        .map_err(|error| StoreError::new(StoreErrorCode::ArtifactCorrupt, error.to_string()))?;
    wire.map(|wire| {
        let provenance = wire
            .provenance
            .into_iter()
            .map(|value| {
                let bytes = canonicalize_json_value_v1(&value).map_err(model_corrupt)?;
                SourceRef::from_json_v1(&bytes).map_err(model_corrupt)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(ProjectInitBinding {
            operation_id: parse_digest(&wire.operation_id)?,
            actor_reference: DeclaredRef::new(wire.actor_reference).map_err(model_corrupt)?,
            provenance,
        })
    })
    .transpose()
}

fn table_string<'a>(table: &'a toml::Table, key: &str) -> Result<&'a str, StoreError> {
    table.get(key).and_then(toml::Value::as_str).ok_or_else(|| {
        StoreError::new(
            StoreErrorCode::ArtifactCorrupt,
            format!("{key} must be a TOML string"),
        )
    })
}

fn table_integer(table: &toml::Table, key: &str) -> Result<u64, StoreError> {
    let value = table
        .get(key)
        .and_then(toml::Value::as_integer)
        .ok_or_else(|| {
            StoreError::new(
                StoreErrorCode::ArtifactCorrupt,
                format!("{key} must be an integer"),
            )
        })?;
    u64::try_from(value).map_err(|_| {
        StoreError::new(
            StoreErrorCode::ArtifactCorrupt,
            format!("{key} must be nonnegative"),
        )
    })
}

fn parse_digest(value: &str) -> Result<Sha256Digest, StoreError> {
    Sha256Digest::new(value)
        .map_err(|error| StoreError::new(StoreErrorCode::ArtifactCorrupt, error.to_string()))
}

fn model_corrupt(error: keelume_model::ModelError) -> StoreError {
    StoreError::new(StoreErrorCode::ArtifactCorrupt, error.to_string())
}

#[cfg(test)]
mod tests {
    use std::{
        fs::OpenOptions,
        io::Write,
        path::Path,
        sync::{
            Arc, Barrier,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
    };

    use keelume_model::{
        DeclarationState, ModelSchemaVersion, Project, ProjectId, Revision, Sha256Digest,
        SurveyDraftRevision, SurveyId, ValidatedText,
    };

    use super::*;
    use crate::{
        StoreRoot,
        fsops::{FileOps, StdFileOps},
        ledger::EventDraft,
        replay::RuntimeDiagnosticCategory,
    };
    use keelume_model::canonical::CanonicalPayload;

    struct TestOps {
        inner: StdFileOps,
        target: Option<FaultPoint>,
        hit: Arc<AtomicBool>,
        armed: Arc<AtomicBool>,
        barrier: Option<Arc<Barrier>>,
        effects: Option<Arc<AtomicUsize>>,
    }

    impl TestOps {
        fn record_effect(&self) {
            if let Some(effects) = &self.effects {
                effects.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    impl FileOps for TestOps {
        fn sync_file(&self, scope: &crate::fsops::IoScope, path: &Path) -> Result<(), StoreError> {
            self.record_effect();
            self.inner.sync_file(scope, path)
        }
        fn fault(&self, point: FaultPoint) -> Result<(), StoreError> {
            if !self.armed.load(Ordering::SeqCst) || self.target != Some(point) {
                return Ok(());
            }
            if self.hit.swap(true, Ordering::SeqCst) {
                return Ok(());
            }
            if let Some(barrier) = &self.barrier {
                barrier.wait();
                barrier.wait();
                return Ok(());
            }
            Err(StoreError::new(StoreErrorCode::Io, "injected fault"))
        }

        fn create_dir(&self, scope: &crate::fsops::IoScope, path: &Path) -> Result<(), StoreError> {
            self.record_effect();
            self.inner.create_dir(scope, path)
        }

        fn sync_dir(&self, scope: &crate::fsops::IoScope, path: &Path) -> Result<(), StoreError> {
            self.record_effect();
            self.inner.sync_dir(scope, path)
        }

        fn read(&self, scope: &crate::fsops::IoScope, path: &Path) -> Result<Vec<u8>, StoreError> {
            self.inner.read(scope, path)
        }

        fn write_no_clobber(
            &self,
            scope: &crate::fsops::IoScope,
            publish_dir: &Path,
            final_path: &Path,
            bytes: &[u8],
            bootstrap: bool,
        ) -> Result<NoClobber, StoreError> {
            self.record_effect();
            let temp = publish_dir.join(".keelume-test-temp");
            let temp_parent = scope.parent(&temp)?;
            let final_parent = scope.parent(final_path)?;
            let mut file = temp_parent.open_file(libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)?;
            if bootstrap {
                self.fault(FaultPoint::AfterBootstrapTempCreate)?;
            }
            for (index, byte) in bytes.iter().enumerate() {
                file.write_all(std::slice::from_ref(byte))
                    .map_err(|error| StoreError::io(&temp, error))?;
                if bootstrap {
                    self.fault(FaultPoint::AfterBootstrapTempPartialWrite(index + 1))?;
                }
            }
            file.sync_all()
                .map_err(|error| StoreError::io(&temp, error))?;
            if bootstrap {
                self.fault(FaultPoint::AfterBootstrapTempSync)?;
            } else {
                self.fault(FaultPoint::AfterTempSync)?;
            }
            self.fault(FaultPoint::BeforeNoClobberPersist)?;
            let outcome = temp_parent.link_to(&final_parent)?;
            temp_parent.remove();
            if outcome == NoClobber::Published {
                if bootstrap {
                    self.fault(FaultPoint::AfterBootstrapPublish)?;
                } else {
                    self.fault(FaultPoint::AfterPublish)?;
                }
            }
            Ok(outcome)
        }

        fn atomic_replace(
            &self,
            scope: &crate::fsops::IoScope,
            publish_dir: &Path,
            final_path: &Path,
            bytes: &[u8],
        ) -> Result<(), StoreError> {
            self.record_effect();
            self.inner
                .atomic_replace(scope, publish_dir, final_path, bytes)
        }

        fn append(
            &self,
            scope: &crate::fsops::IoScope,
            path: &Path,
            bytes: &[u8],
        ) -> Result<(), crate::error::AppendError> {
            self.record_effect();
            self.inner.append(scope, path, bytes)
        }

        fn truncate(
            &self,
            scope: &crate::fsops::IoScope,
            path: &Path,
            length: u64,
        ) -> Result<(), StoreError> {
            self.record_effect();
            self.inner.truncate(scope, path, length)
        }
    }

    fn fixed_generation() -> GenerationId {
        GenerationId::new(format!("sha256:{}", "0".repeat(64))).unwrap()
    }

    fn dynamic_survey_draft() -> ArtifactDraft {
        ArtifactDraft {
            protocol: NG_PROTOCOL.to_owned(),
            generation_id: fixed_generation(),
            work_package_candidate_publication: None,
            plan_candidate_publication: None,
            project_init: None,
            payload: DeclarationPayload::Survey(SurveyDraftRevision {
                schema_version: ModelSchemaVersion::V1,
                id: SurveyId::new("S1").unwrap(),
                project_id: ProjectId::new("CPBN").unwrap(),
                revision: Revision::new(1).unwrap(),
                state: DeclarationState::Draft,
                body: ValidatedText::new("survey body").unwrap(),
                sources: vec![],
            }),
            semantic_json: CanonicalJson::new(br#"{"id":"S1"}"#.to_vec()).unwrap(),
            markdown_body: "# Survey\n".to_owned(),
        }
    }

    fn bound_plan_draft() -> ArtifactDraft {
        ArtifactDraft {
            work_package_candidate_publication: None,
            plan_candidate_publication: Some(PlanCandidatePublicationBindingV1 {
                operation_epoch: keelume_model::OperationEpoch::INITIAL,
                operation_id: sha256(b"synthetic bound Plan operation"),
                request_digest: sha256(b"opaque synthetic request observation"),
            }),
            payload: DeclarationPayload::Plan(PlanRevision {
                schema_version: ModelSchemaVersion::V1,
                id: keelume_model::PlanId::new("P1").unwrap(),
                project_id: ProjectId::new("CPBN").unwrap(),
                revision: Revision::new(1).unwrap(),
                state: DeclarationState::Draft,
                goal: ValidatedText::new("deliver").unwrap(),
                observable_success: vec![],
                non_goals: vec![],
                constraints: vec![],
                assumptions: vec![],
                unacceptable_failures: vec![],
                requirements: vec![],
                milestones: vec![],
                execution_dependencies: vec![],
                responsibility_contract: None,
                selected_frontier: vec![],
                sources: vec![],
            }),
            semantic_json: CanonicalJson::new(br#"{"id":"P1"}"#.to_vec()).unwrap(),
            markdown_body: "# Original Plan\r\nNo terminal newline".to_owned(),
            ..dynamic_survey_draft()
        }
    }

    #[test]
    fn plan_publication_binding_roundtrip_preserves_semantics_and_no_clobber() {
        let draft = bound_plan_draft();
        let binding = draft.plan_candidate_publication.clone().unwrap();
        let preview = draft.canonical_preview().unwrap();
        assert_eq!(preview.plan_candidate_publication, Some(binding.clone()));
        assert_eq!(preview.payload, draft.payload);
        assert_eq!(preview.semantic_json, draft.semantic_json);
        assert_eq!(preview.markdown_body, draft.markdown_body);
        assert_eq!(preview.reference, draft.reference().unwrap());

        let mut unbound = draft.clone();
        unbound.plan_candidate_publication = None;
        let unbound_encoded = encode_artifact(&unbound).unwrap();
        let bound_encoded = encode_artifact(&draft).unwrap();
        assert!(
            unbound_encoded
                .bytes
                .starts_with(b"+++\nschema_version = 1\n")
        );
        assert!(
            bound_encoded
                .bytes
                .starts_with(b"+++\nschema_version = 2\n")
        );
        assert_eq!(
            unbound
                .canonical_preview()
                .unwrap()
                .plan_candidate_publication,
            None
        );

        let mut other_operation = draft.clone();
        other_operation
            .plan_candidate_publication
            .as_mut()
            .unwrap()
            .operation_id = sha256(b"another synthetic operation");
        let mut other_request = draft.clone();
        other_request
            .plan_candidate_publication
            .as_mut()
            .unwrap()
            .request_digest = sha256(b"another opaque request observation");

        let temp = tempfile::tempdir().unwrap();
        let root = StoreRoot::new(temp.path().to_owned());
        let (store, mut lease) =
            Store::initialize(root.clone(), bootstrap_project_draft()).unwrap();
        let published = store.publish_artifact(&mut lease, draft.clone()).unwrap();
        assert!(matches!(published, PublishOutcome::Published(_)));
        assert_eq!(published.artifact_ref(), &preview.reference);
        assert_eq!(store.read_artifact(&preview.reference).unwrap(), preview);
        let path = temp.path().join(&preview.reference.path);
        let original = std::fs::read(&path).unwrap();

        for changed in [unbound, other_operation, other_request] {
            let encoded = encode_artifact(&changed).unwrap();
            assert_eq!(encoded.reference.path, preview.reference.path);
            assert_eq!(
                encoded.reference.content_digest,
                preview.reference.content_digest
            );
            assert_eq!(
                encoded.reference.semantic_digest,
                preview.reference.semantic_digest
            );
            assert_ne!(encoded.reference.raw_digest, preview.reference.raw_digest);
            assert_ne!(encoded.bytes, original);
            assert_eq!(
                store
                    .publish_artifact(&mut lease, changed)
                    .unwrap_err()
                    .code,
                StoreErrorCode::ArtifactConflict
            );
            assert_eq!(std::fs::read(&path).unwrap(), original);
        }
        assert!(matches!(
            store.publish_artifact(&mut lease, draft.clone()).unwrap(),
            PublishOutcome::AlreadyPresent(_)
        ));
        assert_eq!(std::fs::read(&path).unwrap(), original);
        drop(lease);
        drop(store);
        let reopened = Store::open(root).unwrap();
        assert_eq!(reopened.read_artifact(&preview.reference).unwrap(), preview);
        assert_eq!(
            reopened
                .read_artifact(&preview.reference)
                .unwrap()
                .plan_candidate_publication,
            Some(binding)
        );
    }

    #[test]
    fn plan_publication_binding_schema_is_unique_and_strict() {
        let draft = bound_plan_draft();
        let encoded = encode_artifact(&draft).unwrap();
        let original = String::from_utf8(encoded.bytes.clone()).unwrap();
        let binding = draft.plan_candidate_publication.as_ref().unwrap();
        let epoch = binding.operation_epoch.get();
        let operation = binding.operation_id.as_str();
        let request = binding.request_digest.as_str();
        let binding_line = original
            .lines()
            .find(|line| line.starts_with("plan_candidate_publication_json = "))
            .unwrap()
            .to_owned();
        let replace_binding = |json: &str| {
            original.replacen(
                &binding_line,
                &format!(
                    "plan_candidate_publication_json = \"{}\"",
                    toml_escape(json)
                ),
                1,
            )
        };
        let mut invalid = vec![
            original.replacen("schema_version = 2", "schema_version = 3", 1),
            original.replacen("schema_version = 2", "schema_version = 1", 1),
            original.replacen(&format!("{binding_line}\n"), "", 1),
            original.replacen(&binding_line, "plan_candidate_publication_json = 1", 1),
            original.replacen(
                "kind = \"plan_revision\"",
                "kind = \"survey_draft_revision\"",
                1,
            ),
            original.replacen("kind = \"plan_revision\"", "kind = \"project\"", 1),
            original.replacen(
                "kind = \"plan_revision\"",
                "extra = true\nkind = \"plan_revision\"",
                1,
            ),
            original.replacen("schema_version = 2", "schema_version=2", 1),
        ];
        for json in [
            "null".to_owned(),
            "{}".to_owned(),
            "[]".to_owned(),
            format!(r#"{{"operation_id":"{operation}","request_digest":"{request}"}}"#),
            format!(
                r#"{{"operation_epoch":0,"operation_id":"{operation}","request_digest":"{request}"}}"#
            ),
            format!(
                r#"{{"operation_epoch":"{epoch}","operation_id":"{operation}","request_digest":"{request}"}}"#
            ),
            format!(r#"{{"operation_epoch":{epoch},"operation_id":"{operation}"}}"#),
            format!(
                r#"{{"operation_epoch":{epoch},"operation_id":"{operation}","request_digest":null}}"#
            ),
            format!(
                r#"{{"operation_epoch":{epoch},"operation_id":"{operation}","request_digest":17}}"#
            ),
            format!(
                r#"{{"operation_epoch":{epoch},"operation_id":"invalid","request_digest":"{request}"}}"#
            ),
            format!(
                r#"{{"operation_epoch":{epoch},"operation_id":"{operation}","request_digest":"invalid"}}"#
            ),
            format!(
                r#"{{"operation_epoch":{epoch},"operation_id":"{operation}","operation_id":"{operation}","request_digest":"{request}"}}"#
            ),
            format!(
                r#"{{"operation_epoch":{epoch},"operation_id":"{operation}","request_digest":"{request}","extra":null}}"#
            ),
            format!(
                r#"{{"operation_epoch":{epoch},"operation_id":"{operation}","request_digest":"{request}","extra":{{"x":1,"x":2}}}}"#
            ),
            format!(
                r#"{{ "operation_epoch":{epoch},"operation_id":"{operation}","request_digest":"{request}"}}"#
            ),
        ] {
            invalid.push(replace_binding(&json));
        }
        let project_init = serde_json::to_string(&bootstrap_project_draft().project_init).unwrap();
        invalid.push(original.replacen(
            "project_init_json = \"null\"",
            &format!("project_init_json = \"{}\"", toml_escape(&project_init)),
            1,
        ));
        let mut unbound = draft.clone();
        unbound.plan_candidate_publication = None;
        let unbound_text = String::from_utf8(encode_artifact(&unbound).unwrap().bytes).unwrap();
        invalid.push(unbound_text.replacen(
            "kind = \"plan_revision\"",
            "plan_candidate_publication_json = \"null\"\nkind = \"plan_revision\"",
            1,
        ));

        let temp = tempfile::tempdir().unwrap();
        let effects = Arc::new(AtomicUsize::new(0));
        let (store, mut lease) = Store::initialize_with_ops(
            StoreRoot::new(temp.path().to_owned()),
            bootstrap_project_draft(),
            Box::new(TestOps {
                inner: StdFileOps,
                target: None,
                hit: Arc::new(AtomicBool::new(false)),
                armed: Arc::new(AtomicBool::new(false)),
                barrier: None,
                effects: Some(effects.clone()),
            }),
        )
        .unwrap();
        store.publish_artifact(&mut lease, draft.clone()).unwrap();
        let path = temp.path().join(&encoded.reference.path);
        for changed in invalid {
            assert_ne!(changed, original);
            // Fixture corruption precedes the measured read-only product call.
            std::fs::write(&path, changed.as_bytes()).unwrap();
            let before = filesystem_snapshot(temp.path());
            effects.store(0, Ordering::SeqCst);
            assert_eq!(
                store.read_artifact(&encoded.reference).unwrap_err().code,
                StoreErrorCode::ArtifactCorrupt
            );
            assert_eq!(effects.load(Ordering::SeqCst), 0);
            assert_eq!(filesystem_snapshot(temp.path()), before);
        }
        std::fs::write(&path, original.as_bytes()).unwrap();

        let mut non_plan = draft.clone();
        non_plan.payload = dynamic_survey_draft().payload;
        let mut mixed = draft.clone();
        mixed.project_init = bootstrap_project_draft().project_init;
        let mut wrong_generation = draft.clone();
        wrong_generation.generation_id =
            GenerationId::new(sha256(b"other generation").as_str()).unwrap();
        for (changed, expected) in [
            (non_plan, StoreErrorCode::ArtifactCorrupt),
            (mixed, StoreErrorCode::ArtifactCorrupt),
            (wrong_generation, StoreErrorCode::InvalidEvent),
        ] {
            let before = filesystem_snapshot(temp.path());
            effects.store(0, Ordering::SeqCst);
            assert_eq!(
                store
                    .publish_artifact(&mut lease, changed)
                    .unwrap_err()
                    .code,
                expected
            );
            assert_eq!(effects.load(Ordering::SeqCst), 0);
            assert_eq!(filesystem_snapshot(temp.path()), before);
        }
        let mut wrong_reference = encoded.reference.clone();
        wrong_reference.generation_id =
            GenerationId::new(sha256(b"other generation").as_str()).unwrap();
        effects.store(0, Ordering::SeqCst);
        assert_eq!(
            store.read_artifact(&wrong_reference).unwrap_err().code,
            StoreErrorCode::InvalidEvent
        );
        assert_eq!(effects.load(Ordering::SeqCst), 0);
        // Existing schema-1 Project initialization remains accepted unchanged.
        assert!(
            bootstrap_project_draft()
                .canonical_preview()
                .unwrap()
                .project_init
                .is_some()
        );
    }

    #[test]
    fn bound_plan_publication_faults_preserve_original_binding() {
        for boundary in [
            FaultPoint::AfterTempSync,
            FaultPoint::AfterPublish,
            FaultPoint::AfterParentSync,
        ] {
            let temp = tempfile::tempdir().unwrap();
            let root = StoreRoot::new(temp.path().to_owned());
            let hit = Arc::new(AtomicBool::new(false));
            let armed = Arc::new(AtomicBool::new(false));
            let (store, mut lease) = Store::initialize_with_ops(
                root.clone(),
                bootstrap_project_draft(),
                Box::new(TestOps {
                    inner: StdFileOps,
                    target: Some(boundary),
                    hit: hit.clone(),
                    armed: armed.clone(),
                    barrier: None,
                    effects: None,
                }),
            )
            .unwrap();
            let draft = bound_plan_draft();
            let reference = draft.reference().unwrap();
            // Synthetic Store envelope, not a lawful Planning owner event.
            let mut event = dynamic_survey_event();
            event.operation_id = draft
                .plan_candidate_publication
                .as_ref()
                .unwrap()
                .operation_id
                .clone();
            event.action = ValidatedText::new("fixture.bound_plan").unwrap();
            event.payload = CanonicalPayload::new(br#"{"synthetic":true}"#.to_vec()).unwrap();
            armed.store(true, Ordering::SeqCst);
            let error = store
                .publish_and_append(&mut lease, draft.clone(), event.clone())
                .unwrap_err();
            assert_eq!(error.store_error().code, StoreErrorCode::Io);
            assert!(hit.load(Ordering::SeqCst));
            drop(lease);
            drop(store);

            let reopened = Store::open(root).unwrap();
            let interrupted = reopened.inspect().unwrap();
            assert!(interrupted.authority.events.is_empty());
            assert!(
                !interrupted
                    .authority
                    .operations
                    .contains_key(&event.operation_id)
            );
            assert!(
                !interrupted
                    .authority
                    .referenced_artifacts
                    .contains_key(&reference.path)
            );
            let present = interrupted.authority.orphan_artifacts.contains(&reference);
            assert_eq!(present, boundary != FaultPoint::AfterTempSync);
            if present {
                assert_eq!(
                    reopened
                        .read_artifact(&reference)
                        .unwrap()
                        .plan_candidate_publication,
                    draft.plan_candidate_publication
                );
            }
            let mut retry_lease = reopened.acquire_writer().unwrap();
            let (_, first) = reopened
                .publish_and_append(&mut retry_lease, draft.clone(), event.clone())
                .unwrap();
            let ledger = temp.path().join(".keelume/events.jsonl");
            let committed = std::fs::read(&ledger).unwrap();
            let (_, exact) = reopened
                .publish_and_append(&mut retry_lease, draft.clone(), event)
                .unwrap();
            assert!(first.is_new());
            assert!(!exact.is_new());
            assert_eq!(first.receipt(), exact.receipt());
            assert_eq!(std::fs::read(&ledger).unwrap(), committed);
            let recovered = reopened.replay_authority().unwrap();
            assert_eq!(recovered.events.len(), 1);
            assert!(!recovered.orphan_artifacts.contains(&reference));
            assert_eq!(
                recovered.referenced_artifacts.get(&reference.path),
                Some(&reference)
            );
            assert_eq!(
                reopened
                    .read_artifact(&reference)
                    .unwrap()
                    .plan_candidate_publication,
                draft.plan_candidate_publication
            );
        }
    }

    #[test]
    fn canonical_preview_matches_published_values() {
        let mut references = Vec::new();
        // Markdown is audit content: no newline is inserted or removed.
        for body in ["# Survey", "# Survey\n", "# Survey\r\n"] {
            let temp = tempfile::tempdir().unwrap();
            let (store, mut lease) = Store::initialize(
                StoreRoot::new(temp.path().to_owned()),
                bootstrap_project_draft(),
            )
            .unwrap();
            let mut draft = dynamic_survey_draft();
            draft.markdown_body = body.into();
            let preview = draft.canonical_preview().unwrap();
            assert_eq!(preview.reference, draft.reference().unwrap());
            assert_eq!(preview.markdown_body, body);
            references.push(preview.reference.clone());
            let published = store.publish_artifact(&mut lease, draft).unwrap();
            assert_eq!(&preview.reference, published.artifact_ref());
            assert_eq!(
                preview,
                store.read_artifact(published.artifact_ref()).unwrap()
            );
        }
        assert!(references.windows(2).all(|pair| pair[0] != pair[1]));
        let mut invalid = dynamic_survey_draft();
        invalid.markdown_body.push('\0');
        assert_eq!(
            invalid.canonical_preview().unwrap_err().code,
            StoreErrorCode::InvalidMarkdownBody
        );
    }

    #[test]
    fn initialization_binding_is_persisted_separately_from_project_semantics() {
        let mut draft = dynamic_survey_draft();
        draft.payload = DeclarationPayload::Project(Project {
            schema_version: ModelSchemaVersion::V1,
            id: ProjectId::new("CPBN").unwrap(),
            name: ValidatedText::new("CPB Next").unwrap(),
        });
        draft.semantic_json = CanonicalJson::new(br#"{"id":"CPBN"}"#.to_vec()).unwrap();
        draft.markdown_body = "# Original\r\nNo terminal newline".to_owned();
        let unbound = draft.reference().unwrap();
        let binding = ProjectInitBinding {
            operation_id: Sha256Digest::new(format!("sha256:{}", "1".repeat(64))).unwrap(),
            actor_reference: DeclaredRef::new("team/author").unwrap(),
            provenance: vec![
                SourceRef::from_json_v1(
                    br#"{"kind":"other","locator":"handoff:source","observed_digest":null}"#,
                )
                .unwrap(),
            ],
        };
        draft.project_init = Some(binding.clone());
        let preview = draft.canonical_preview().unwrap();
        assert_eq!(preview.project_init, Some(binding));
        assert_eq!(preview.markdown_body, draft.markdown_body);
        assert_eq!(preview.payload, draft.payload);
        assert_eq!(preview.semantic_json, draft.semantic_json);
        assert_eq!(preview.reference.content_digest, unbound.content_digest);
        assert_eq!(preview.reference.semantic_digest, unbound.semantic_digest);
        assert_ne!(preview.reference.raw_digest, unbound.raw_digest);
        let temp = tempfile::tempdir().unwrap();
        let (store, mut lease) =
            Store::initialize(StoreRoot::new(temp.path().to_owned()), draft.clone()).unwrap();
        let published = store.publish_artifact(&mut lease, draft.clone()).unwrap();
        assert_eq!(
            store.read_artifact(published.artifact_ref()).unwrap(),
            preview
        );
        draft.markdown_body.push('\n');
        assert_eq!(
            store.publish_artifact(&mut lease, draft).unwrap_err().code,
            StoreErrorCode::ArtifactConflict,
        );
    }

    #[test]
    fn artifact_envelope_and_nested_initialization_are_strict() {
        let draft = dynamic_survey_draft();
        let encoded = encode_artifact(&draft).unwrap();
        let original = String::from_utf8(encoded.bytes).unwrap();
        for changed in [
            original.replacen("protocol = \"keelume/1\"\n", "", 1),
            original.replacen("protocol = \"keelume/1\"", "protocol = \"keelume-ng/2\"", 1),
            original.replacen(
                &format!("generation_id = \"{}\"\n", fixed_generation().as_str()),
                "",
                1,
            ),
            original.replacen("project_init_json = \"null\"\n", "", 1),
            original.replacen(
                "kind = \"survey_draft_revision\"",
                "unknown = true\nkind = \"survey_draft_revision\"",
                1,
            ),
        ] {
            assert_ne!(changed, original);
            assert_eq!(
                decode_artifact(&encoded.reference.path, changed.as_bytes())
                    .unwrap_err()
                    .code,
                StoreErrorCode::ArtifactCorrupt,
            );
        }
        for bytes in [
            br#"{}"#.as_slice(),
            br#"{"operation_id":"invalid","actor_reference":"A","provenance":[]}"#,
            br#"{"operation_id":"invalid","actor_reference":"A","provenance":[],"proof":null}"#,
            br#"{"operation_id":"invalid","actor_reference":"A","provenance":[{"kind":"file","kind":"file"}]}"#,
        ] {
            assert_eq!(decode_project_init(bytes).unwrap_err().code, StoreErrorCode::ArtifactCorrupt);
        }
        let duplicate = br#"{"operation_id":"invalid","actor_reference":"A","actor_reference":"A","provenance":[]}"#;
        assert!(
            decode_project_init(duplicate)
                .unwrap_err()
                .detail
                .contains("duplicate JSON object key")
        );
    }

    fn dynamic_survey_event() -> EventDraft {
        EventDraft {
            protocol: NG_PROTOCOL.to_owned(),
            generation_id: fixed_generation(),
            operation_id: Sha256Digest::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
            actor: DeclaredRef::new("actor-1").unwrap(),
            action: ValidatedText::new("publish_survey").unwrap(),
            subjects: vec![],
            artifacts: vec![],
            payload: CanonicalPayload::new(br#"{"survey_id":"S1"}"#.to_vec()).unwrap(),
        }
    }

    #[test]
    fn fault_and_no_clobber_matrix_is_exact() {
        let payload = DeclarationPayload::Project(Project {
            schema_version: ModelSchemaVersion::V1,
            id: ProjectId::new("CPBN").unwrap(),
            name: ValidatedText::new("star ✻ \"q\" \\ path").unwrap(),
        });
        let draft = ArtifactDraft {
            protocol: NG_PROTOCOL.to_owned(),
            generation_id: fixed_generation(),
            work_package_candidate_publication: None,
            plan_candidate_publication: None,
            project_init: None,
            payload,
            semantic_json: CanonicalJson::new(br#"{"goal":"deliver","id":"CPBN"}"#.to_vec())
                .unwrap(),
            markdown_body: "# ✻ \"Q\"\nline\n".to_owned(),
        };
        let encoded = encode_artifact(&draft).unwrap();
        let expected = r##"+++
schema_version = 1
protocol = "keelume/1"
generation_id = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
project_init_json = "null"
kind = "project"
id = "CPBN"
content_digest = "sha256:cb87df3157279e7da6947b50b938f6c19f583cd6f89644ad0c75fdc71750d6bd"
semantic_digest = "sha256:a50596c869c707c1fc9f5396abdc349b69b9cd7bf810e2629f35a922c2875938"
model_json = "{\"id\":\"CPBN\",\"name\":\"star ✻ \\\"q\\\" \\\\ path\",\"schema_version\":1}"
semantic_json = "{\"goal\":\"deliver\",\"id\":\"CPBN\"}"
+++

# ✻ "Q"
line
"##;
        assert_eq!(encoded.bytes, expected.as_bytes());
        assert_eq!(
            encoded.reference.raw_digest.as_str(),
            "sha256:eee7a6586494fe0f45d2b09d4ec03e4b52ffeca2ff3ef3a9225ceae259f53813"
        );
        let probe = ArtifactDecodeProbe::start().unwrap();
        assert!(ArtifactDecodeProbe::start().is_none());
        let decoded = decode_artifact(".keelume/project.md", expected.as_bytes()).unwrap();
        assert!(decode_artifact(".keelume/project.md", b"invalid").is_err());
        assert_eq!(
            probe.snapshot(),
            ArtifactDecodeWork {
                attempts: 2,
                input_bytes: expected.len() as u64 + 7,
            }
        );
        drop(probe);
        decode_artifact(".keelume/project.md", expected.as_bytes()).unwrap();
        assert_eq!(
            ArtifactDecodeProbe::start().unwrap().snapshot(),
            ArtifactDecodeWork::default()
        );
        assert_eq!(decoded.reference, encoded.reference);

        let mut boundaries = vec![
            FaultPoint::BeforeAuthorityRootCreate,
            FaultPoint::AfterAuthorityRootCreate,
            FaultPoint::AfterProjectRootSync,
            FaultPoint::AfterDirectoryComponentSync(0),
            FaultPoint::AfterDirectoryComponentSync(1),
            FaultPoint::AfterBootstrapTempCreate,
            FaultPoint::AfterBootstrapTempSync,
            FaultPoint::AfterBootstrapPublish,
            FaultPoint::AfterParentSync,
        ];
        boundaries
            .extend((1..b".runtime/\n".len()).map(FaultPoint::AfterBootstrapTempPartialWrite));
        for boundary in boundaries {
            let temp = tempfile::tempdir().unwrap();
            let hit = Arc::new(AtomicBool::new(false));
            let result = Store::initialize_with_ops(
                StoreRoot::new(temp.path().to_owned()),
                bootstrap_project_draft(),
                Box::new(TestOps {
                    inner: StdFileOps,
                    target: Some(boundary),
                    hit: Arc::clone(&hit),
                    armed: Arc::new(AtomicBool::new(true)),
                    barrier: None,
                    effects: None,
                }),
            );
            assert!(
                result.is_err(),
                "fault boundary {boundary:?} was not reachable"
            );
            assert!(hit.load(Ordering::SeqCst));
            let root = StoreRoot::new(temp.path().to_owned());
            if matches!(
                boundary,
                FaultPoint::BeforeAuthorityRootCreate
                    | FaultPoint::AfterAuthorityRootCreate
                    | FaultPoint::AfterProjectRootSync
            ) {
                use std::os::unix::fs::MetadataExt;
                let before_identity = if boundary == FaultPoint::BeforeAuthorityRootCreate {
                    assert!(!root.authority_path().exists());
                    None
                } else {
                    let metadata = std::fs::symlink_metadata(root.authority_path()).unwrap();
                    assert!(metadata.is_dir());
                    assert_eq!(std::fs::read_dir(root.authority_path()).unwrap().count(), 0);
                    Some((metadata.dev(), metadata.ino()))
                };
                let (store, _lease) = Store::initialize(root, bootstrap_project_draft()).unwrap();
                if let Some(expected) = before_identity {
                    assert_eq!((store.identity().st_dev, store.identity().st_ino), expected);
                }
                assert_eq!(
                    store.project_artifact(),
                    &bootstrap_project_draft().canonical_preview().unwrap()
                );
                assert_eq!(
                    std::fs::read(temp.path().join(".keelume/.gitignore")).unwrap(),
                    b".runtime/\n"
                );
                assert_eq!(
                    std::fs::read(temp.path().join(".keelume/events.jsonl")).unwrap(),
                    b""
                );
            } else {
                // These cuts contain partial authority data. The absent/empty
                // cuts above use initialization; fragments retain recovery.
                let before = filesystem_snapshot(temp.path());
                assert_eq!(
                    Store::initialize(root.clone(), bootstrap_project_draft())
                        .unwrap_err()
                        .code,
                    StoreErrorCode::RecoveryRequired
                );
                assert_eq!(
                    Store::open(root).unwrap_err().code,
                    StoreErrorCode::RecoveryRequired
                );
                assert_eq!(filesystem_snapshot(temp.path()), before);
            }
        }

        for boundary in [
            FaultPoint::AfterDirectoryComponentSync(0),
            FaultPoint::AfterDirectoryComponentSync(1),
            FaultPoint::AfterDirectoryComponentSync(2),
            FaultPoint::AfterTempSync,
            FaultPoint::AfterPublish,
            FaultPoint::AfterParentSync,
        ] {
            let temp = tempfile::tempdir().unwrap();
            let root = StoreRoot::new(temp.path().to_owned());
            let hit = Arc::new(AtomicBool::new(false));
            let armed = Arc::new(AtomicBool::new(false));
            let (store, mut lease) = Store::initialize_with_ops(
                root.clone(),
                bootstrap_project_draft(),
                Box::new(TestOps {
                    inner: StdFileOps,
                    target: Some(boundary),
                    hit: Arc::clone(&hit),
                    armed: Arc::clone(&armed),
                    barrier: None,
                    effects: None,
                }),
            )
            .unwrap();

            let initial_project = store.project_artifact().reference.clone();
            armed.store(true, Ordering::SeqCst);
            assert_eq!(
                store
                    .publish_and_append(&mut lease, dynamic_survey_draft(), dynamic_survey_event(),)
                    .unwrap_err()
                    .store_error()
                    .code,
                StoreErrorCode::Io,
                "dynamic fault boundary {boundary:?} did not interrupt publish_and_append"
            );
            assert!(hit.load(Ordering::SeqCst));
            drop(lease);
            drop(store);

            let reopened = Store::open(root).unwrap();
            let interrupted = reopened.inspect().unwrap();
            assert_eq!(interrupted.authority.events.len(), 0);
            assert!(
                interrupted
                    .authority
                    .orphan_artifacts
                    .contains(&initial_project)
            );
            let dynamic_orphans = interrupted
                .authority
                .orphan_artifacts
                .iter()
                .filter(|reference| *reference != &initial_project)
                .collect::<Vec<_>>();
            let categories = interrupted
                .runtime_diagnostics
                .iter()
                .map(|diagnostic| diagnostic.category)
                .collect::<Vec<_>>();
            match boundary {
                FaultPoint::AfterTempSync => {
                    assert!(categories.contains(&RuntimeDiagnosticCategory::PublishTemp));
                    assert!(dynamic_orphans.is_empty());
                }
                FaultPoint::AfterPublish | FaultPoint::AfterParentSync => {
                    assert!(categories.contains(&RuntimeDiagnosticCategory::OrphanArtifact));
                    assert_eq!(dynamic_orphans.len(), 1);
                }
                FaultPoint::AfterDirectoryComponentSync(_) => {
                    assert!(!categories.contains(&RuntimeDiagnosticCategory::PublishTemp));
                    assert!(dynamic_orphans.is_empty());
                }
                _ => unreachable!(),
            }

            let mut retry_lease = reopened.acquire_writer().unwrap();
            let (_, first_receipt) = reopened
                .publish_and_append(
                    &mut retry_lease,
                    dynamic_survey_draft(),
                    dynamic_survey_event(),
                )
                .unwrap();
            let (_, retry_receipt) = reopened
                .publish_and_append(
                    &mut retry_lease,
                    dynamic_survey_draft(),
                    dynamic_survey_event(),
                )
                .unwrap();
            assert_eq!(retry_receipt.receipt(), first_receipt.receipt());
            assert!(first_receipt.is_new());
            assert!(!retry_receipt.is_new());
            let recovered = reopened.replay_authority().unwrap();
            assert_eq!(recovered.events.len(), 1);
            assert_eq!(recovered.operations.len(), 1);
            assert_eq!(recovered.referenced_artifacts.len(), 1);
            assert_eq!(recovered.orphan_artifacts, vec![initial_project]);
        }

        let temp = tempfile::tempdir().unwrap();
        let hit = Arc::new(AtomicBool::new(false));
        let armed = Arc::new(AtomicBool::new(false));
        let barrier = Arc::new(Barrier::new(2));
        let (store, mut lease) = Store::initialize_with_ops(
            StoreRoot::new(temp.path().to_owned()),
            bootstrap_project_draft(),
            Box::new(TestOps {
                inner: StdFileOps,
                target: Some(FaultPoint::BeforeNoClobberPersist),
                hit: Arc::clone(&hit),
                armed: Arc::clone(&armed),
                barrier: Some(Arc::clone(&barrier)),
                effects: None,
            }),
        )
        .unwrap();
        armed.store(true, Ordering::SeqCst);
        let competitor = b"competitor artifact\n";
        let final_path = temp.path().join(".keelume/surveys/S1/revisions/1.md");
        let error = std::thread::scope(|scope| {
            let publisher =
                scope.spawn(|| store.publish_artifact(&mut lease, dynamic_survey_draft()));
            barrier.wait();
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&final_path)
                .unwrap();
            file.write_all(competitor).unwrap();
            file.sync_all().unwrap();
            barrier.wait();
            publisher.join().unwrap().unwrap_err()
        });
        assert_eq!(error.code, StoreErrorCode::ArtifactConflict);
        assert!(hit.load(Ordering::SeqCst));
        assert_eq!(std::fs::read(final_path).unwrap(), competitor);
    }
    fn filesystem_snapshot(
        root: &Path,
    ) -> std::collections::BTreeMap<
        std::path::PathBuf,
        (u32, u64, Vec<u8>, Option<std::path::PathBuf>),
    > {
        use std::os::unix::fs::MetadataExt;
        fn collect(
            root: &Path,
            path: &Path,
            output: &mut std::collections::BTreeMap<
                std::path::PathBuf,
                (u32, u64, Vec<u8>, Option<std::path::PathBuf>),
            >,
        ) {
            let metadata = std::fs::symlink_metadata(path).unwrap();
            let bytes = if metadata.is_file() {
                std::fs::read(path).unwrap()
            } else {
                Vec::new()
            };
            let link = metadata
                .file_type()
                .is_symlink()
                .then(|| std::fs::read_link(path).unwrap());
            output.insert(
                path.strip_prefix(root).unwrap().to_owned(),
                (metadata.mode(), metadata.nlink(), bytes, link),
            );
            if metadata.is_dir() {
                for entry in std::fs::read_dir(path).unwrap() {
                    collect(root, &entry.unwrap().path(), output);
                }
            }
        }
        let mut output = std::collections::BTreeMap::new();
        collect(root, root, &mut output);
        output
    }

    fn bootstrap_project_draft() -> ArtifactDraft {
        ArtifactDraft {
            protocol: NG_PROTOCOL.to_owned(),
            generation_id: fixed_generation(),
            work_package_candidate_publication: None,
            plan_candidate_publication: None,
            project_init: Some(ProjectInitBinding {
                operation_id: Sha256Digest::new(format!("sha256:{}", "1".repeat(64))).unwrap(),
                actor_reference: DeclaredRef::new("bootstrap/author").unwrap(),
                provenance: vec![],
            }),
            payload: DeclarationPayload::Project(Project {
                schema_version: ModelSchemaVersion::V1,
                id: ProjectId::new("CPBN").unwrap(),
                name: ValidatedText::new("CPB Next").unwrap(),
            }),
            semantic_json: CanonicalJson::new(br#"{"id":"CPBN"}"#.to_vec()).unwrap(),
            markdown_body: "# Bootstrap\n".to_owned(),
        }
    }

    #[test]
    fn initialization_refuses_root_replacement_or_new_entries_before_any_later_effect() {
        // Keep one foreign lock held in the second case: WriterLeaseMismatch,
        // not WriterBusy, demonstrates refusal before attempting its flock.
        // The unlocked case would expose the old later-sync/bootstrap path.
        for held_foreign_lock in [false, true] {
            let target = tempfile::tempdir().unwrap();
            let foreign = tempfile::tempdir().unwrap();
            let root = StoreRoot::new(target.path().canonicalize().unwrap());
            let foreign_root = StoreRoot::new(foreign.path().canonicalize().unwrap());
            let mut foreign_draft = bootstrap_project_draft();
            foreign_draft.generation_id =
                GenerationId::new(format!("sha256:{}", "2".repeat(64))).unwrap();
            let (foreign_store, foreign_lease) =
                Store::initialize(foreign_root.clone(), foreign_draft).unwrap();
            let foreign_lease = held_foreign_lock.then_some(foreign_lease);
            drop(foreign_store);
            let before = filesystem_snapshot(&foreign_root.authority_path());
            // Even a substitution before first binding is rejected when it
            // contains authority data; no claim is made for an empty inode.
            let foreign_scope = crate::fsops::IoScope::open_project(foreign_root.as_path())
                .unwrap()
                .bind_authority()
                .unwrap();
            assert_eq!(
                foreign_scope.require_empty_authority().unwrap_err().code,
                StoreErrorCode::AlreadyInitializedDifferently
            );
            drop(foreign_scope);
            let barrier = Arc::new(Barrier::new(2));
            let hit = Arc::new(AtomicBool::new(false));
            let effects = Arc::new(AtomicUsize::new(0));
            let result = std::thread::scope(|threads| {
                let initializer = threads.spawn(|| {
                    Store::initialize_with_ops(
                        root.clone(),
                        bootstrap_project_draft(),
                        Box::new(TestOps {
                            inner: StdFileOps,
                            target: Some(FaultPoint::AfterAuthorityRootCreate),
                            hit: Arc::clone(&hit),
                            armed: Arc::new(AtomicBool::new(true)),
                            barrier: Some(Arc::clone(&barrier)),
                            effects: Some(Arc::clone(&effects)),
                        }),
                    )
                });
                barrier.wait();
                assert_eq!(effects.load(Ordering::SeqCst), 1, "only original mkdir");
                std::fs::rename(
                    root.authority_path(),
                    root.as_path().join("created-authority"),
                )
                .unwrap();
                std::fs::rename(foreign_root.authority_path(), root.authority_path()).unwrap();
                barrier.wait();
                initializer.join().unwrap()
            });
            assert_eq!(
                result.unwrap_err().code,
                StoreErrorCode::WriterLeaseMismatch
            );
            assert!(hit.load(Ordering::SeqCst));
            assert_eq!(
                effects.load(Ordering::SeqCst),
                1,
                "no fsync or later mutation"
            );
            assert_eq!(filesystem_snapshot(&root.authority_path()), before);
            assert_eq!(
                std::fs::read_dir(root.as_path().join("created-authority"))
                    .unwrap()
                    .count(),
                0
            );
            drop(foreign_lease);
        }

        // The original inode can gain contents without an identity change.
        // The empty check must also refuse that case before flock or fsync.
        let target = tempfile::tempdir().unwrap();
        let root = StoreRoot::new(target.path().canonicalize().unwrap());
        let barrier = Arc::new(Barrier::new(2));
        let effects = Arc::new(AtomicUsize::new(0));
        let (result, before) = std::thread::scope(|threads| {
            let initializer = threads.spawn(|| {
                Store::initialize_with_ops(
                    root.clone(),
                    bootstrap_project_draft(),
                    Box::new(TestOps {
                        inner: StdFileOps,
                        target: Some(FaultPoint::AfterAuthorityRootCreate),
                        hit: Arc::new(AtomicBool::new(false)),
                        armed: Arc::new(AtomicBool::new(true)),
                        barrier: Some(Arc::clone(&barrier)),
                        effects: Some(Arc::clone(&effects)),
                    }),
                )
            });
            barrier.wait();
            std::fs::write(root.authority_path().join("foreign-sentinel"), b"preserve").unwrap();
            let before = filesystem_snapshot(&root.authority_path());
            barrier.wait();
            (initializer.join().unwrap(), before)
        });
        assert_eq!(
            result.unwrap_err().code,
            StoreErrorCode::AlreadyInitializedDifferently
        );
        assert_eq!(effects.load(Ordering::SeqCst), 1);
        assert_eq!(filesystem_snapshot(&root.authority_path()), before);
    }

    #[test]
    fn scoped_file_operations_reject_linked_children_without_touching_other_root() {
        use std::os::unix::fs::symlink;
        let fixture = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let authority = fixture.path().join(".keelume");
        let foreign = other.path().join(".keelume");
        std::fs::create_dir_all(authority.join(".runtime/publish")).unwrap();
        std::fs::create_dir_all(foreign.join(".runtime/publish")).unwrap();
        std::fs::write(authority.join("events.jsonl"), b"").unwrap();
        std::fs::write(foreign.join("events.jsonl"), b"foreign ledger\n").unwrap();
        std::fs::write(
            foreign.join(".runtime/publish/sentinel"),
            b"foreign runtime\n",
        )
        .unwrap();
        symlink("sentinel", foreign.join(".runtime/publish/kept-link")).unwrap();
        let before = filesystem_snapshot(other.path());
        let scope = crate::fsops::IoScope::open_project(fixture.path())
            .unwrap()
            .bind_authority()
            .unwrap();

        std::fs::rename(
            authority.join("events.jsonl"),
            authority.join("saved-events"),
        )
        .unwrap();
        symlink(foreign.join("events.jsonl"), authority.join("events.jsonl")).unwrap();
        assert!(
            StdFileOps
                .read(&scope, &authority.join("events.jsonl"))
                .is_err()
        );
        assert!(
            StdFileOps
                .append(&scope, &authority.join("events.jsonl"), b"bad\n")
                .is_err()
        );
        assert!(
            StdFileOps
                .truncate(&scope, &authority.join("events.jsonl"), 0)
                .is_err()
        );
        assert!(
            StdFileOps
                .sync_file(&scope, &authority.join("events.jsonl"))
                .is_err()
        );

        let publish = authority.join(".runtime/publish");
        std::fs::rename(&publish, authority.join(".runtime/saved-publish")).unwrap();
        symlink(foreign.join(".runtime/publish"), &publish).unwrap();
        assert!(
            StdFileOps
                .write_no_clobber(&scope, &publish, &authority.join("new.md"), b"bad", false)
                .is_err()
        );
        assert!(
            StdFileOps
                .atomic_replace(&scope, &publish, &authority.join("index.json"), b"bad")
                .is_err()
        );
        assert!(
            StdFileOps
                .create_dir(&scope, &publish.join("bad-directory"))
                .is_err()
        );
        assert!(StdFileOps.sync_dir(&scope, &publish).is_err());
        assert_eq!(filesystem_snapshot(other.path()), before);
    }

    #[test]
    fn publication_retains_parent_descriptors_across_a_runtime_symlink_swap() {
        use std::os::unix::fs::symlink;
        let fixture = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let authority = fixture.path().join(".keelume");
        let publish = authority.join(".runtime/publish");
        let foreign = other.path().join(".keelume/.runtime/publish");
        std::fs::create_dir_all(&publish).unwrap();
        std::fs::create_dir_all(&foreign).unwrap();
        std::fs::write(foreign.join("sentinel"), b"foreign runtime\n").unwrap();
        let before = filesystem_snapshot(other.path());
        let io_scope = crate::fsops::IoScope::open_project(fixture.path())
            .unwrap()
            .bind_authority()
            .unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let ops = TestOps {
            inner: StdFileOps,
            target: Some(FaultPoint::BeforeNoClobberPersist),
            hit: Arc::new(AtomicBool::new(false)),
            armed: Arc::new(AtomicBool::new(true)),
            barrier: Some(Arc::clone(&barrier)),
            effects: None,
        };
        let final_path = authority.join("new.md");
        let result = std::thread::scope(|threads| {
            let publisher = threads.spawn(|| {
                ops.write_no_clobber(
                    &io_scope,
                    &publish,
                    &final_path,
                    b"bound publication",
                    false,
                )
            });
            barrier.wait();
            std::fs::rename(&publish, authority.join(".runtime/retained-publish")).unwrap();
            symlink(&foreign, &publish).unwrap();
            barrier.wait();
            publisher.join().unwrap().unwrap()
        });
        assert_eq!(result, NoClobber::Published);
        assert_eq!(std::fs::read(&final_path).unwrap(), b"bound publication");
        assert_eq!(filesystem_snapshot(other.path()), before);
        assert!(
            !authority
                .join(".runtime/retained-publish/.keelume-test-temp")
                .exists()
        );
    }

    #[test]
    fn bound_io_refuses_replacement_authority_and_mutable_hardlinks() {
        let fixture = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let authority = fixture.path().join(".keelume");
        let foreign = other.path().join("events.jsonl");
        std::fs::create_dir(&authority).unwrap();
        std::fs::write(&foreign, b"other generation\n").unwrap();
        std::fs::hard_link(&foreign, authority.join("events.jsonl")).unwrap();
        let scope = crate::fsops::IoScope::open_project(fixture.path())
            .unwrap()
            .bind_authority()
            .unwrap();
        let before = filesystem_snapshot(other.path());
        assert!(
            StdFileOps
                .append(&scope, &authority.join("events.jsonl"), b"bad")
                .is_err()
        );
        assert!(
            StdFileOps
                .truncate(&scope, &authority.join("events.jsonl"), 0)
                .is_err()
        );
        assert_eq!(filesystem_snapshot(other.path()), before);
        std::fs::rename(&authority, fixture.path().join("saved-authority")).unwrap();
        std::fs::create_dir(&authority).unwrap();
        std::fs::write(authority.join("events.jsonl"), b"replacement\n").unwrap();
        let replacement = filesystem_snapshot(&authority);
        assert!(
            StdFileOps
                .append(&scope, &authority.join("events.jsonl"), b"bad")
                .is_err()
        );
        assert!(
            StdFileOps
                .create_dir(&scope, &authority.join("bad-directory"))
                .is_err()
        );
        assert_eq!(filesystem_snapshot(&authority), replacement);
        assert_eq!(filesystem_snapshot(other.path()), before);
    }
}
