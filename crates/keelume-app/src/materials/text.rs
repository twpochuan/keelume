//! Typed material requests and checked observations of selected canonical text.
use crate::{
    AppOutput,
    error::{AppError, AppErrorSource},
    host_config::HostV1,
    installation::InstalledContext,
};
use keelume_engine::materials::{
    MaterialsErrorV1, material_read_kind, prepare_material_read, text_publication_footprint,
};
use keelume_git::PhysicalRoots;
use keelume_model::{
    NG_PROTOCOL, RepoRelativePath, Sha256Digest,
    canonical::{canonicalize_json_value_v1, parse_json_strict},
    materials::{
        MaterialGitReadV1, MaterialKindV1, MaterialWriteActionV1, MaterialWriteV1,
        TextPublicationFootprintV1, TextPublicationOwnerV1,
    },
};
use keelume_store::{lock::CanonicalRootGuard, text_publication::read_material_path_bytes};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

#[derive(Deserialize, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ProjectReadAuthorization {
    LocalProjectOwner {
        ordinary_checkout: std::path::PathBuf,
    },
}

/// The schema-2 reader returned by an explicit-root Project observation.
#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProjectMaterialRead {
    protocol: String,
    schema_version: u64,
    pub(crate) project_id: String,
    pub(crate) generation_id: String,
    authorization: ProjectReadAuthorization,
    pub(crate) path: String,
    #[serde(
        default,
        deserialize_with = "present_read_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) expected_content_sha256: Option<String>,
    #[serde(
        default,
        deserialize_with = "present_read_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) expected_workspace_sha256: Option<String>,
}

impl ProjectMaterialRead {
    pub(crate) fn from_json(bytes: &[u8]) -> Result<Self, AppError> {
        let request: Self =
            serde_json::from_value(parse_json_strict(bytes)?).map_err(invalid_shape)?;
        if request.protocol != NG_PROTOCOL || request.schema_version != 2 {
            return Err(AppError::cli(
                "invalid_request",
                "a Project material read requires keelume/1 schema 2",
            ));
        }
        Ok(request)
    }

    pub(crate) fn ordinary_roots(&self) -> crate::OpenRequest {
        let ProjectReadAuthorization::LocalProjectOwner { ordinary_checkout } = &self.authorization;
        crate::OpenRequest {
            canonical_root: ordinary_checkout.clone(),
            implementation_root: ordinary_checkout.clone(),
        }
    }
}

#[derive(Debug)]
pub struct MaterialsReadRequestV1 {
    pub(super) original_text_only: bool,
    pub(super) host: HostV1,
    pub(super) path: RepoRelativePath,
    pub(super) expected_canonical_root: Option<PathBuf>,
    pub(super) expected_implementation_root: Option<PathBuf>,
    pub(super) expected_content_sha256: Option<Sha256Digest>,
}

// A validated first-read selection has no installation or filesystem dependency.
pub(super) struct ReadSelection {
    pub(super) host: Option<HostV1>,
    original_text_only: bool,
    path: RepoRelativePath,
    pub(super) expected_canonical_root: Option<PathBuf>,
    pub(super) expected_implementation_root: Option<PathBuf>,
    expected_content_sha256: Option<Sha256Digest>,
}

impl ReadSelection {
    pub(super) fn decode(bytes: &[u8]) -> Result<Self, AppError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            #[serde(default)]
            original_text_only: bool,
            protocol: String,
            schema_version: u64,
            #[serde(default, deserialize_with = "present_read_value")]
            host: Option<HostV1>,
            path: String,
            #[serde(default, deserialize_with = "present_read_value")]
            expected_canonical_root: Option<PathBuf>,
            #[serde(default, deserialize_with = "present_read_value")]
            expected_implementation_root: Option<PathBuf>,
            #[serde(default, deserialize_with = "present_read_value")]
            expected_content_sha256: Option<String>,
        }

        let raw: Wire = serde_json::from_value(parse_json_strict(bytes)?).map_err(invalid_shape)?;
        require_schema(&raw.protocol, raw.schema_version)?;
        if raw.expected_implementation_root.is_some() && raw.expected_canonical_root.is_none() {
            return Err(AppError::cli(
                "invalid_request",
                "an implementation selector requires the original canonical root",
            ));
        }
        if raw
            .expected_canonical_root
            .iter()
            .chain(&raw.expected_implementation_root)
            .any(|path| !path.is_absolute() || path.to_str().is_none_or(|text| text.contains('\0')))
        {
            return Err(AppError::cli(
                "invalid_request",
                "each selected root must be an absolute UTF-8 path",
            ));
        }
        Ok(Self {
            original_text_only: raw.original_text_only,
            host: raw.host,
            path: RepoRelativePath::new(raw.path)?,
            expected_canonical_root: raw.expected_canonical_root,
            expected_implementation_root: raw.expected_implementation_root,
            expected_content_sha256: raw
                .expected_content_sha256
                .map(Sha256Digest::new)
                .transpose()?,
        })
    }

    pub(super) fn require_bound_original(&self) -> Result<(), AppError> {
        if self.expected_canonical_root.is_none() || self.expected_content_sha256.is_none() {
            return Err(AppError::cli(
                "materials_original_required",
                "use the original material reader with its canonical root and content digest, or use a Project material request",
            ));
        }
        Ok(())
    }

    pub(super) fn with_host(self, host: HostV1) -> MaterialsReadRequestV1 {
        MaterialsReadRequestV1 {
            original_text_only: self.original_text_only,
            host,
            path: self.path,
            expected_canonical_root: self.expected_canonical_root,
            expected_implementation_root: self.expected_implementation_root,
            expected_content_sha256: self.expected_content_sha256,
        }
    }
}

impl MaterialsReadRequestV1 {
    /// Embedded readers belong to an already-selected Project or commission.
    pub fn from_json_v1(bytes: &[u8]) -> Result<Self, AppError> {
        let selection = ReadSelection::decode(bytes)?;
        let host = selection.host.ok_or_else(|| {
            AppError::cli(
                "invalid_request",
                "a bound material reader requires its selected host",
            )
        })?;
        Ok(selection.with_host(host))
    }
    /// Return the exact selected text reader without expanding the Work's private handoff.
    pub(crate) fn opening_original(raw: &Value, root: &Path) -> Result<Value, AppError> {
        let r = Self::from_json_v1(&canonicalize_json_value_v1(raw)?)?;
        let kind = material_read_kind(&r.path).map_err(policy_error)?;
        if !matches!(
            kind,
            MaterialKindV1::Work | MaterialKindV1::Draft | MaterialKindV1::Report
        ) || r.expected_content_sha256.is_none()
            || r.expected_canonical_root.as_deref() != Some(root)
        {
            return Err(AppError::cli(
                "invalid_request",
                "use the original root- and content-bound Work, Draft or Report reader",
            ));
        }
        let mut request = raw.clone();
        request["original_text_only"] = json!(true);
        Ok(json!({"entry":{"group":"materials","action":"read"},"request":request}))
    }
    /// Consume a selected original in the already checked Project. This cannot change the selected roots.
    pub(crate) fn bound_text_in_project(
        &self,
        roots: &PhysicalRoots,
        kind: keelume_model::materials::MaterialKindV1,
    ) -> Result<Value, AppError> {
        if !self.matches_checkout(roots) {
            return Err(AppError::cli(
                "materials_installed_context_mismatch",
                "the bound material reader names another canonical root or omits it",
            ));
        }
        let expected = self.expected_content_sha256.as_ref().ok_or_else(|| {
            AppError::cli(
                "invalid_request",
                "a bound material reader requires the selected content digest",
            )
        })?;
        let (actual, _, text) = read_text_in_roots(roots, &self.path, Some(expected))?;
        if actual != kind {
            return Err(AppError::cli(
                "materials_kind_mismatch",
                "the bound material is not of the requested kind",
            ));
        }
        let request = self.next_read(roots, Some(expected));
        Ok(
            json!({"status":"available","entry":{"group":"materials","action":"read"},"request":request,"text":text}),
        )
    }

    pub(super) fn matches_checkout(&self, roots: &PhysicalRoots) -> bool {
        self.expected_canonical_root.as_deref() == Some(roots.canonical_root())
            && self
                .expected_implementation_root
                .as_deref()
                .is_none_or(|path| path == roots.implementation_root())
    }

    pub(super) fn next_read(&self, roots: &PhysicalRoots, content: Option<&Sha256Digest>) -> Value {
        let mut read = selected_read_request(
            self.host,
            roots.canonical_root(),
            self.path.as_str(),
            content,
        );
        if let Some(path) = &self.expected_implementation_root {
            read["expected_implementation_root"] = json!(path);
        }
        read
    }
}

// Omission is compatible; an explicit null is not a missing selection.
pub(super) fn present_read_value<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// A complete request, selected by the original producer or this reader. It
/// constrains the actual installed context; it never overrides that context.
pub(crate) fn selected_read_request(
    host: HostV1,
    canonical_root: &Path,
    path: &str,
    content_sha256: Option<&Sha256Digest>,
) -> Value {
    let mut request = json!({
        "protocol":NG_PROTOCOL,"schema_version":1,"host":host,"path":path,
        "expected_canonical_root":canonical_root,
    });
    if let Some(digest) = content_sha256 {
        request["expected_content_sha256"] = json!(digest);
    }
    request
}

pub(super) fn observe(
    context: &InstalledContext,
    request: &MaterialsReadRequestV1,
) -> Result<(MaterialKindV1, Value), AppError> {
    material_read_kind(&request.path).map_err(policy_error)?;
    let roots = context.physical_roots();
    if request
        .expected_canonical_root
        .as_deref()
        .is_some_and(|expected| expected != roots.canonical_root())
        || request
            .expected_implementation_root
            .as_deref()
            .is_some_and(|path| path != roots.implementation_root())
    {
        return Err(AppError::cli(
            "materials_installed_context_mismatch",
            "the selected canonical root differs from this installed executable",
        ));
    }
    let (kind, target, text) = read_text_in_roots(
        roots,
        &request.path,
        request.expected_content_sha256.as_ref(),
    )?;
    let keelume_model::workspace::TextTargetStateV1::Regular { content, .. } = &target.state else {
        unreachable!("read requires regular text")
    };
    let next_request = request.next_read(roots, Some(&content.sha256));
    let mut output = json!({
        "protocol":NG_PROTOCOL,"schema_version":1,"kind":"material_text_observation",
        "host":request.host,"root_source":"installed_canonical","canonical_root":roots.canonical_root(),
        "material_kind":kind,"target":target,"text":text,
        "next_requests":{"read":next_request},
        "next_request_binaries":{"read":context.executable()},
        "write_authorized":false,"canonical_receipt":false,
    });
    if kind == keelume_model::materials::MaterialKindV1::Work {
        // The stable work is the selected installed material. Its current
        // content is the subject, so a new edit cannot mint a new work ID.
        let locator = roots.canonical_root().join(request.path.as_str());
        output["work_sources"] = json!({
            "work_origin":{"kind":"file","locator":locator,"observed_digest":null},
            "subject_origin":{"kind":"file","locator":locator,"observed_digest":content.sha256},
        });
    }
    Ok((kind, output))
}

pub(crate) fn read_report(request: MaterialsReadRequestV1) -> Result<AppOutput, AppError> {
    let context = InstalledContext::for_material_read(
        Some(request.host),
        request.expected_canonical_root.as_deref(),
        request.expected_implementation_root.as_deref(),
    )?;
    if material_read_kind(&request.path).map_err(policy_error)? != MaterialKindV1::Report {
        return Err(AppError::cli(
            "materials_kind_mismatch",
            "select a Report returned by the original commission",
        ));
    }
    let (_, observed) = observe(&context, &request)?;
    context.revalidate()?;
    Ok(AppOutput::new(observed))
}

/// Read one exact text original against the caller's already selected Project roots.
pub(crate) fn read_text_in_roots(
    roots: &PhysicalRoots,
    path: &RepoRelativePath,
    expected_content_sha256: Option<&Sha256Digest>,
) -> Result<
    (
        keelume_model::materials::MaterialKindV1,
        keelume_model::workspace::TextTargetFactsV1,
        String,
    ),
    AppError,
> {
    material_read_kind(path).map_err(policy_error)?;
    let guard =
        CanonicalRootGuard::acquire(roots.canonical_root(), roots.canonical_root_identity())?;
    let git = roots.observe_material_paths(&[MaterialGitReadV1::Path { path: path.clone() }])?;
    let (target, bytes) = read_material_path_bytes(&guard, path)?;
    let kind = prepare_material_read(
        roots.canonical_root_identity(),
        path,
        &target,
        &git.facts()[0],
    )
    .map_err(policy_error)?;
    let keelume_model::workspace::TextTargetStateV1::Regular { content, .. } = &target.state else {
        return Err(AppError::cli(
            "materials_text_unavailable",
            "the observed target has no regular text content",
        ));
    };
    if expected_content_sha256.is_some_and(|expected| expected != &content.sha256) {
        return Err(AppError::cli(
            "materials_content_changed",
            "the selected material bytes differ from the previously observed version",
        ));
    }
    let bytes = bytes.ok_or_else(|| {
        AppError::cli(
            "materials_text_unavailable",
            "the observed target has no text bytes",
        )
    })?;
    let text = String::from_utf8(bytes).map_err(|_| {
        AppError::cli(
            "materials_text_unavailable",
            "the observed target is not UTF-8",
        )
    })?;
    git.revalidate(roots)?;
    guard.revalidate()?;
    Ok((kind, target, text))
}

#[derive(Debug)]
pub struct MaterialsWriteRequestV1 {
    pub(super) host: HostV1,
    pub(super) write: MaterialWriteV1,
    pub(super) project_work_scope: Option<Value>,
    pub(super) local_change: Option<Value>,
    pub(super) historical_report: bool,
    pub(super) original: Vec<u8>,
    pub(super) digest: Sha256Digest,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WriteWire {
    protocol: String,
    schema_version: u64,
    host: HostV1,
    operation_id: String,
    path: String,
    action: String,
    text: String,
    expected_content_sha256: Option<String>,
}

impl MaterialsWriteRequestV1 {
    pub fn from_json_v1(bytes: &[u8]) -> Result<Self, AppError> {
        Self::from_value_v1(parse_json_strict(bytes)?)
    }

    pub(super) fn from_value_v1(value: Value) -> Result<Self, AppError> {
        let original = canonicalize_json_value_v1(&value)?;
        let has_preimage = value.get("expected_content_sha256").is_some();
        let raw: WriteWire = serde_json::from_value(value).map_err(invalid_shape)?;
        require_schema(&raw.protocol, raw.schema_version)?;
        let action = match raw.action.as_str() {
            "create" if !has_preimage => MaterialWriteActionV1::Create,
            "replace" => MaterialWriteActionV1::Replace {
                expected_content_sha256: Sha256Digest::new(
                    raw.expected_content_sha256.ok_or_else(|| {
                        AppError::cli(
                            "invalid_request",
                            "replace requires expected_content_sha256",
                        )
                    })?,
                )?,
            },
            _ => {
                return Err(AppError::cli(
                    "invalid_request",
                    "create has no expected preimage; replace requires one",
                ));
            }
        };
        let write = MaterialWriteV1::new(
            Sha256Digest::new(raw.operation_id)?,
            RepoRelativePath::new(raw.path)?,
            action,
            raw.text,
        )?;
        Ok(Self {
            host: raw.host,
            write,
            project_work_scope: None,
            local_change: None,
            historical_report: false,
            digest: digest(&original),
            original,
        })
    }

    pub(super) fn check_bound_roots(&self, roots: &PhysicalRoots) -> Result<(), AppError> {
        if let Some(scope) = &self.project_work_scope
            && (scope["canonical_root"] != json!(roots.canonical_root())
                || scope["implementation_root"] != json!(roots.implementation_root()))
        {
            return Err(AppError::cli(
                "project_work_source_mismatch",
                "recover the material through the original installed roots",
            ));
        }
        Ok(())
    }

    pub(super) fn footprint(
        &self,
        roots: &PhysicalRoots,
    ) -> Result<TextPublicationFootprintV1, AppError> {
        text_publication_footprint(
            TextPublicationOwnerV1::Materials,
            roots.canonical_root_identity(),
            keelume_git::DurableDirectoryBinding::volume_uuid(
                roots.canonical_root(),
                roots.canonical_root_identity(),
            )?
            .as_deref(),
            self.write.operation_id(),
            &self.digest,
            self.write.path(),
        )
        .map_err(policy_error)
    }
}

pub(super) fn require_schema(protocol: &str, version: u64) -> Result<(), AppError> {
    if protocol != NG_PROTOCOL || version != 1 {
        return Err(AppError::cli(
            "invalid_request",
            "materials requires keelume/1 schema_version 1",
        ));
    }
    Ok(())
}
pub(super) fn invalid_shape(error: serde_json::Error) -> AppError {
    AppError::cli("invalid_request", error.to_string())
}
pub(crate) fn digest(bytes: &[u8]) -> Sha256Digest {
    Sha256Digest::new(format!("sha256:{:x}", Sha256::digest(bytes))).expect("SHA256 encoding")
}
pub(crate) fn policy_error(error: MaterialsErrorV1) -> AppError {
    let detail = error.to_string();
    AppError::new(
        AppErrorSource::Engine,
        error.code.as_str(),
        json!({"path":error.path,"next_step":error.next_step}),
        detail,
    )
}

/// Immediate entries only. The caller supplies a product-selected scope;
/// actual Report reads still validate the installed path and original bytes.
pub(crate) fn report_names(
    roots: &PhysicalRoots,
    directory: &RepoRelativePath,
) -> Result<Vec<std::ffi::OsString>, AppError> {
    let guard =
        CanonicalRootGuard::acquire(roots.canonical_root(), roots.canonical_root_identity())?;
    Ok(keelume_store::text_publication::report_directory_names(
        &guard, directory,
    )?)
}

pub(crate) fn local_research_change(
    roots: &PhysicalRoots,
    id: &Sha256Digest,
    bytes: Option<&[u8]>,
) -> Result<Vec<u8>, AppError> {
    roots.require_untracked_research()?;
    let selected = keelume_store::text_publication::project_research_change(
        roots.canonical_root(),
        roots.canonical_root_identity(),
        id,
        bytes,
    )?;
    roots.require_untracked_research()?;
    Ok(selected)
}
pub(crate) fn retain_local_research(
    context: &crate::installation::InstalledContext,
    value: &Value,
) -> Result<keelume_model::Sha256Digest, AppError> {
    if context.mode() != keelume_model::materials::HookModeV1::MaterialsTextV1 {
        return Err(AppError::cli(
            "materials_mode_required",
            "The selected installation does not allow local research writes.",
        ));
    }
    let installed = std::env::current_exe()
        .map_err(|e| AppError::cli("executable_unavailable", e.to_string()))?;
    let bytes = keelume_model::canonicalize_json_value_v1(
        &json!({"installation":installed,"original":value}),
    )?;
    let id = crate::materials::text::digest(&bytes);
    context.revalidate()?;
    local_research_change(context.physical_roots(), &id, Some(&bytes))?;
    Ok(id)
}

#[derive(Clone, Debug, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DisclosureSource {
    pub(super) report_read: Value,
    sections: Vec<keelume_engine::materials::DisclosureSection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    selected_sections: Option<Vec<usize>>,
}

pub(crate) fn material_workspace_digest(
    roots: &crate::OpenRequest,
    physical: &keelume_git::PhysicalRoots,
) -> Result<keelume_model::Sha256Digest, AppError> {
    // Retain the actual physical identities in a correlation digest. The
    // enrollment above supplies authority independently on every invocation.
    Ok(crate::materials::text::digest(
        &keelume_model::canonical::canonicalize_json_value_v1(&json!({
            "roots":roots,"canonical":physical.canonical_root_identity(),
            "implementation":physical.implementation_root_identity(),"repository":physical.repository(),
            "canonical_git":physical.canonical_git_dir_identity(),
            "implementation_git":physical.implementation_git_dir_identity(),
        }))?,
    ))
}

pub(super) struct SelectedDisclosureText {
    pub(super) text: String,
    pub(super) path: RepoRelativePath,
    pub(super) original: Sha256Digest,
}

impl DisclosureSource {
    pub(super) fn ordinary(&self) -> bool {
        self.report_read["schema_version"].as_u64() == Some(2)
    }

    pub(super) fn text(
        &self,
        private: &crate::project_preferences::PrivateProject,
    ) -> Result<SelectedDisclosureText, AppError> {
        let raw = canonicalize_json_value_v1(&self.report_read)?;
        let roots = &private.private_roots;
        let physical = PhysicalRoots::observe(&roots.canonical_root, &roots.implementation_root)?;
        let (path, original, full) = if self.ordinary() {
            let read = ProjectMaterialRead::from_json(&raw)?;
            let project = private.check_disclosure_owner()?;
            let expected_workspace = material_workspace_digest(roots, &physical)?;
            if read.ordinary_roots().canonical_root != private.ordinary_root
                || read.generation_id != private.generation.as_str()
                || read.project_id != project.as_str()
                || read.expected_workspace_sha256.as_deref() != Some(expected_workspace.as_str())
            {
                return Err(disclosure_error(
                    "use the original Report reader from this enrolled Project and checkout",
                ));
            }
            let path = RepoRelativePath::new(read.path)?;
            let digest = Sha256Digest::new(read.expected_content_sha256.ok_or_else(|| {
                disclosure_error("the Report reader must bind its original bytes")
            })?)?;
            if material_read_kind(&path).map_err(policy_error)? != MaterialKindV1::Report {
                return Err(disclosure_error("select a bound Report"));
            }
            let (_, _, text) = read_text_in_roots(&physical, &path, Some(&digest))?;
            private.check_disclosure_owner()?;
            physical.revalidate()?;
            (path, digest, text)
        } else {
            let read = MaterialsReadRequestV1::from_json_v1(&raw)?;
            let original = read.bound_text_in_project(&physical, MaterialKindV1::Report)?;
            let text = original["text"]
                .as_str()
                .ok_or_else(|| disclosure_error("the selected Report has no original text"))?
                .to_owned();
            let pin = read.expected_content_sha256.ok_or_else(|| {
                disclosure_error("the Report reader must bind its original bytes")
            })?;
            (read.path, pin, text)
        };
        let text = keelume_engine::materials::selected_disclosure_text(
            &full,
            &self.sections,
            self.selected_sections.as_deref(),
        )
        .map_err(disclosure_error)?;
        Ok(SelectedDisclosureText {
            text,
            path,
            original,
        })
    }
}

pub(super) fn disclosure_error(detail: &str) -> AppError {
    AppError::cli("disclosure_pending", detail)
}
pub(super) fn disclosure_digest(value: &Value) -> Result<Sha256Digest, AppError> {
    Ok(digest(&canonicalize_json_value_v1(value)?))
}

pub(super) struct DisclosurePreferences {
    pub(super) key: String,
    pub(super) path: keelume_model::RepoRelativePath,
    pub(super) original: String,
    pub(super) current: Option<Value>,
}

impl DisclosurePreferences {
    pub(super) fn read(
        private: &crate::project_preferences::PrivateProject,
        generation: &keelume_model::GenerationId,
        destination: &Value,
        purpose: &str,
    ) -> Result<Self, AppError> {
        let roots = &private.private_roots;
        let physical =
            keelume_git::PhysicalRoots::observe(&roots.canonical_root, &roots.implementation_root)?;
        let path = keelume_model::RepoRelativePath::new(".keelume/materials/preferences.toml")?;
        let (_, _, original) = read_text_in_roots(&physical, &path, None)?;
        let preferences =
            crate::project_preferences::ProjectPreferencesV1::from_toml(original.as_bytes())?;
        let key = disclosure_digest(&json!([generation, roots, destination, purpose]))?.as_str()
            [7..]
            .to_owned();
        let current = preferences
            .disclosure_choices
            .get(&key)
            .map(|s| parse_json_strict(s.as_bytes()))
            .transpose()?;
        Ok(Self {
            key,
            path,
            original,
            current,
        })
    }

    pub(super) fn current_digest(&self) -> Result<Option<Sha256Digest>, AppError> {
        self.current.as_ref().map(disclosure_digest).transpose()
    }
}

pub(crate) struct CheckedDisclosure {
    pub(crate) text: String,
    pub(crate) choice_digest: Sha256Digest,
    pub(crate) originals: [(keelume_model::RepoRelativePath, Sha256Digest); 2],
}

pub(super) fn checked_disclosure(
    private: &crate::project_preferences::PrivateProject,
    generation: &keelume_model::GenerationId,
    destination: &Value,
    purpose: &str,
) -> Result<CheckedDisclosure, AppError> {
    let preferences = DisclosurePreferences::read(private, generation, destination, purpose)?;
    let decision = preferences
        .current
        .ok_or_else(|| disclosure_error("preview and confirm for this recipient and purpose"))?;
    if decision["kind"] != "confirmed"
        || decision["generation_id"] != json!(generation)
        || decision["private_roots"] != json!(private.private_roots)
        || decision["destination"] != *destination
        || decision["purpose"] != purpose
    {
        return Err(disclosure_error(
            "no current choice covers this recipient and purpose",
        ));
    }
    let source: DisclosureSource =
        serde_json::from_value(decision["source"].clone()).map_err(invalid_shape)?;
    let selected = source.text(private)?;
    let text = selected.text;
    if text.is_empty() || decision["text_sha256"] != json!(digest(text.as_bytes())) {
        return Err(disclosure_error(
            "the confirmed excerpt or original has changed",
        ));
    }
    Ok(CheckedDisclosure {
        text,
        choice_digest: disclosure_digest(&decision)?,
        originals: [
            (preferences.path, digest(preferences.original.as_bytes())),
            (selected.path, selected.original),
        ],
    })
}

pub(crate) fn checked_recipient_text(
    private: &crate::project_preferences::PrivateProject,
    generation: &keelume_model::GenerationId,
    destination: &Value,
    purpose: &str,
    choice_digest: &str,
) -> Result<String, AppError> {
    let checked = checked_disclosure(private, generation, destination, purpose)?;
    if checked.choice_digest.as_str() != choice_digest {
        return Err(disclosure_error(
            "the prepared disclosure choice has changed; inspect the current excerpt",
        ));
    }
    Ok(checked.text)
}
