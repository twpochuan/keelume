//! Project preferences and the bootstrap owner's missing-default effect.

use std::collections::{BTreeMap, BTreeSet};

use keelume_engine::project_bootstrap::{BootstrapCurrentV2, PreparedProjectBootstrapV1};
use keelume_git::{RevalidationMode, WorkspaceAuthority};
use keelume_model::artifact::PublishedArtifact;
use keelume_model::{AssessmentMethod, DeclaredRef, GenerationId, OpaqueLocator, ProjectId};
use keelume_store::lock::CanonicalRootGuard;
use keelume_store::text_publication::{observe_text_publication, prepare_text_publication};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::OpenRequest;
use crate::error::AppError;

pub(crate) fn privacy_error(detail: &str) -> AppError {
    AppError::cli("project_privacy", detail)
}

pub(crate) struct PrivateProject {
    pub(crate) generation: keelume_model::GenerationId,
    pub(crate) git_directory: std::path::PathBuf,
    pub(crate) ordinary_root: std::path::PathBuf,
    pub(crate) private_roots: OpenRequest,
    pub(crate) private_evidence_roots: Vec<std::path::PathBuf>,
    pub(crate) account: Option<PrivateAccountAssociation>,
}

pub(crate) struct PrivateAccountAssociation {
    pub(crate) ordinary: keelume_git::PhysicalRoots,
    pub(crate) private: keelume_git::PhysicalRoots,
    pub(crate) directory: std::path::PathBuf,
    pub(crate) state_base: std::path::PathBuf,
    pub(crate) account_default: bool,
    pub(crate) checkout_key: keelume_model::Sha256Digest,
    pub(crate) project_id: ProjectId,
    pub(crate) original_digest: keelume_model::Sha256Digest,
}

/// Compare the process's physical working directory with already observed checkout roots.
pub(crate) fn material_caller_directory() -> Result<keelume_model::workspace::FileIdentity, AppError>
{
    use std::os::unix::fs::MetadataExt;
    let cwd = std::path::Path::new(".");
    let metadata =
        std::fs::metadata(cwd).map_err(|e| AppError::io("materials_working_directory", cwd, e))?;
    Ok(keelume_model::workspace::FileIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
    })
}

fn disjoint_public_paths<'a>(
    paths: impl IntoIterator<Item = &'a std::path::Path>,
    private: &std::path::Path,
) -> bool {
    paths
        .into_iter()
        .all(|public| !private.starts_with(public) && !public.starts_with(private))
}

impl PrivateProject {
    pub(crate) fn delivery_target(
        &self,
        root: &std::path::Path,
    ) -> Result<keelume_git::PhysicalRoots, AppError> {
        let location = keelume_git::PhysicalRoots::observe(root, root)?;
        let hidden = keelume_git::PhysicalRoots::observe(
            &self.private_roots.canonical_root,
            &self.private_roots.implementation_root,
        )?;
        hidden.require_separate_delivery(&location)?;
        self.require_delivery_location(&location)?;
        if root != self.ordinary_root {
            keelume_git::PhysicalRoots::observe(&self.ordinary_root, &self.ordinary_root)?
                .require_separate_delivery(&location)?;
        }
        Ok(location)
    }

    /// Reopen both originals selected by the ordinary Project entry.
    pub(crate) fn check_disclosure_owner(&self) -> Result<&ProjectId, AppError> {
        use keelume_store::text_publication::{private_canonical_binding, private_project_binding};
        let account = self
            .account
            .as_ref()
            .ok_or_else(|| privacy_error("select the enrolled ordinary Project"))?;
        account.ordinary.revalidate()?;
        account.private.revalidate()?;
        let record = private_project_binding(
            &account.state_base,
            account.account_default,
            &account.checkout_key,
            None,
        )?
        .ok_or_else(|| privacy_error("the original account enrollment is unavailable"))?;
        if local_choice_digest(&record) != account.original_digest.as_str()
            || private_canonical_binding(&self.private_roots.canonical_root, None)?.as_deref()
                != Some(record.as_slice())
        {
            return Err(privacy_error("the ordinary or private enrollment changed"));
        }
        Ok(&account.project_id)
    }

    pub(crate) fn require_disclosure_author_checkout(&self) -> Result<(), AppError> {
        let account = self
            .account
            .as_ref()
            .ok_or_else(|| privacy_error("select the enrolled ordinary Project"))?;
        if material_caller_directory()? != account.ordinary.canonical_root_identity() {
            return Err(privacy_error(
                "open the enrolled ordinary checkout to decide its disclosure",
            ));
        }
        self.check_disclosure_owner()?;
        Ok(())
    }

    pub(crate) fn location_guard(&self) -> Result<CanonicalRootGuard, AppError> {
        let roots = &self.private_roots;
        let physical =
            keelume_git::PhysicalRoots::observe(&roots.canonical_root, &roots.implementation_root)?;
        Ok(CanonicalRootGuard::acquire(
            physical.canonical_root(),
            physical.canonical_root_identity(),
        )?)
    }

    pub(crate) fn require_delivery_location(
        &self,
        public: &keelume_git::PhysicalRoots,
    ) -> Result<(), AppError> {
        let account = self
            .account
            .as_ref()
            .map(|account| &account.directory)
            .ok_or_else(|| {
                privacy_error("source delivery requires the original account association")
            })?;
        for private in self
            .private_evidence_roots
            .iter()
            .chain(std::iter::once(account))
        {
            if !disjoint_public_paths(public.delivery_paths(), private) {
                return Err(privacy_error(
                    "choose a delivery checkout separate from private storage",
                ));
            }
        }
        for kind in ["capture_location", "account_location"] {
            for bytes in self.location_originals(kind)? {
                let path: std::path::PathBuf = serde_json::from_slice(&bytes)
                    .map_err(|_| privacy_error("invalid retained private storage location"))?;
                if !disjoint_public_paths(public.delivery_paths(), &path) {
                    return Err(privacy_error(
                        "choose a delivery checkout separate from registered private storage",
                    ));
                }
            }
        }
        Ok(())
    }

    fn location_originals(&self, kind: &str) -> Result<Vec<Vec<u8>>, AppError> {
        Ok(keelume_store::text_publication::private_location_originals(
            &self.private_roots.canonical_root,
            &self.git_directory,
            &self.generation,
            kind,
        )?)
    }

    pub(crate) fn reserve_external_capture(
        &self,
        location: &std::path::Path,
    ) -> Result<(), AppError> {
        self.reserve_private_location("capture_location", location)
    }

    pub(crate) fn reserve_account_location(
        &self,
        location: &std::path::Path,
    ) -> Result<(), AppError> {
        self.reserve_private_location("account_location", location)
    }

    // Reserve the chosen private location before publishing its first original.
    // The public source-choice writer holds the same guard at admission.
    fn reserve_private_location(
        &self,
        kind: &str,
        location: &std::path::Path,
    ) -> Result<(), AppError> {
        use keelume_store::text_publication::private_operation_material;
        let bytes = keelume_model::canonical::canonicalize_json_value_v1(&json!(location))?;
        let id = keelume_model::Sha256Digest::new(format!("sha256:{:x}", Sha256::digest(&bytes)))?;
        let _guard = self.location_guard()?;
        let canonical = &self.private_roots.canonical_root;
        if private_operation_material(
            canonical,
            &self.git_directory,
            &self.generation,
            kind,
            &id,
            None,
        )?
        .is_some()
        {
            return Ok(());
        }
        for bytes in self.location_originals("source_choice")? {
            let record = keelume_model::canonical::parse_json_strict(&bytes)?;
            let destination = &record["destination"];
            let checkout: std::path::PathBuf = serde_json::from_value(destination["path"].clone())
                .map_err(|_| privacy_error("invalid retained source checkout"))?;
            let common: std::path::PathBuf =
                serde_json::from_value(destination["repository"]["common_dir"].clone())
                    .map_err(|_| privacy_error("invalid retained source repository"))?;
            if !disjoint_public_paths([checkout.as_path(), common.as_path()], location) {
                return Err(privacy_error(
                    "choose a private storage location separate from selected source checkouts",
                ));
            }
            let id =
                keelume_model::Sha256Digest::new(format!("sha256:{:x}", Sha256::digest(&bytes)))?;
            let checked = private_operation_material(
                canonical,
                &self.git_directory,
                &self.generation,
                "checked_delivery_location",
                &id,
                None,
            )?;
            let admin = match checked {
                Some(bytes) => serde_json::from_slice::<std::path::PathBuf>(&bytes)
                    .map_err(|_| privacy_error("invalid retained source Git directory"))?,
                None => keelume_git::PhysicalRoots::observe(&checkout, &checkout)?
                    .canonical_git_dir()
                    .to_owned(),
            };
            if !disjoint_public_paths([admin.as_path()], location) {
                return Err(privacy_error(
                    "choose a private storage location separate from selected Git administration",
                ));
            }
        }
        private_operation_material(
            canonical,
            &self.git_directory,
            &self.generation,
            kind,
            &id,
            Some(&bytes),
        )?;
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn public_and_private_locations_require_disjoint_component_paths() {
    use std::path::Path;
    let public = [
        Path::new("/example/public"),
        Path::new("/example/git/admin"),
        Path::new("/example/common"),
    ];
    for allowed in ["/example/public-other", "/example/private/raw"] {
        assert!(disjoint_public_paths(public, Path::new(allowed)));
    }
    for conflict in [
        "/example/public",
        "/example/public/raw",
        "/example",
        "/example/git",
        "/example/common/raw",
    ] {
        assert!(!disjoint_public_paths(public, Path::new(conflict)));
    }
}

pub(crate) fn private_directory_identity(
    path: &std::path::Path,
) -> Result<keelume_model::workspace::FileIdentity, AppError> {
    use std::{os::unix::fs::MetadataExt, path::Path};
    let absolute = path
        .strip_prefix("/")
        .map_err(|_| privacy_error("choose an absolute, private directory"))?;
    let directory = crate::evidence::originals::open_material_directory(Path::new("/"), absolute)?;
    keelume_store::text_publication::verify_private_directory(&directory, path)?;
    let metadata = directory
        .metadata()
        .map_err(|e| AppError::io("private_project_directory", path, e))?;
    Ok(keelume_model::workspace::FileIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
    })
}

/// Private writers use their original canonical root. The presence of this
/// choice cannot depend on which account state directory a later caller selects.
pub(crate) fn protected_project(
    canonical: &std::path::Path,
    generation_id: &keelume_model::GenerationId,
) -> Result<Option<PrivateProject>, AppError> {
    let Some(raw) = keelume_store::text_publication::private_canonical_binding(canonical, None)?
    else {
        return Ok(None);
    };
    let record = keelume_model::canonical::parse_json_strict(&raw)?;
    checked_private_project(canonical, generation_id, &record).map(Some)
}

pub(crate) fn protected_project_at(
    canonical: &std::path::Path,
) -> Result<Option<(PrivateProject, keelume_model::GenerationId)>, AppError> {
    let Some(raw) = keelume_store::text_publication::private_canonical_binding(canonical, None)?
    else {
        return Ok(None);
    };
    let record = keelume_model::canonical::parse_json_strict(&raw)?;
    let (store, cut) = keelume_store::Store::open_current_v2(
        keelume_store::StoreRoot::new(canonical.to_owned()),
        &keelume_model::current::profile::CurrentProfile::product(),
    )?;
    let generation = store.generation_id().clone();
    let project = checked_private_project(canonical, &generation, &record)?;
    store.check_current_v2(&cut)?;
    Ok(Some((project, generation)))
}

pub(crate) fn checked_private_project(
    canonical: &std::path::Path,
    generation_id: &keelume_model::GenerationId,
    record: &Value,
) -> Result<PrivateProject, AppError> {
    use std::path::PathBuf;
    let private_roots: OpenRequest = serde_json::from_value(record["private_roots"].clone())
        .map_err(|_| privacy_error("invalid private roots in the original binding"))?;
    if record["generation_id"] != json!(generation_id) || private_roots.canonical_root != canonical
    {
        return Err(privacy_error(
            "private binding does not cover this generation and canonical root",
        ));
    }
    let canonical_identity = private_directory_identity(canonical)?;
    if record["schema_version"] == 1
        && record["private_canonical_identity"] != json!(canonical_identity)
    {
        return Err(privacy_error(
            "private binding does not cover this generation and canonical root",
        ));
    }
    let ordinary_root: PathBuf = serde_json::from_value(record["source_root"].clone())
        .map_err(|_| privacy_error("invalid ordinary checkout in the original binding"))?;
    let evidence = record
        .get("private_evidence_roots")
        .map(|value| {
            value
                .as_array()
                .ok_or_else(|| privacy_error("invalid private Evidence selections"))
        })
        .transpose()?;
    let mut private_evidence_roots = Vec::new();
    for entry in evidence.into_iter().flatten() {
        let path: PathBuf = serde_json::from_value(entry["path"].clone())
            .map_err(|_| privacy_error("invalid private Evidence directory"))?;
        // Observe only the directory used by the caller at its effect boundary.
        private_evidence_roots.push(path);
    }
    let physical =
        keelume_git::PhysicalRoots::observe(canonical, &private_roots.implementation_root)?;
    let matched = match record["schema_version"].as_u64() {
        Some(1) => {
            record["private_repository"] == json!(physical.repository())
                && record["private_implementation_identity"]
                    == json!(physical.implementation_root_identity())
        }
        Some(2) => physical
            .durable_binding()?
            .is_some_and(|binding| record["private_binding"] == json!(binding)),
        _ => return Err(privacy_error("unsupported private association version")),
    };
    if !matched || canonical_identity != physical.canonical_root_identity() {
        return Err(privacy_error(
            "the enrolled private Git repository or implementation root was replaced",
        ));
    }
    physical.revalidate()?;
    Ok(PrivateProject {
        generation: generation_id.clone(),
        git_directory: physical.canonical_git_dir().to_owned(),
        ordinary_root,
        private_roots,
        private_evidence_roots,
        account: None,
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorksetPreferencesV2 {
    auxiliary_directories: Vec<String>,
}

#[derive(Debug, Clone, Copy, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AssessmentTrigger {
    PolicyNodes,
    PrimaryInitiated,
}

impl AssessmentTrigger {
    pub(crate) const fn key(self) -> &'static str {
        match self {
            Self::PolicyNodes => "policy_nodes",
            Self::PrimaryInitiated => "primary_initiated",
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum ProjectTriggerChange {
    Enable { consent: Value },
    Disable {},
    Inherit {},
}

impl ProjectTriggerChange {
    pub(crate) fn edited_text(
        self,
        original: &str,
        field: AssessmentTrigger,
        scope: ProjectConsentScope,
    ) -> Result<Option<String>, AppError> {
        let preferences = ProjectPreferencesV1::from_toml(original.as_bytes())?;
        let prior = preferences.stored_project_consent(field)?;
        let (choice, consent) = match self {
            Self::Enable { consent } => {
                let declaration = keelume_model::AssessmentDeclarationV1::from_consent(&consent)?;
                (
                    Some(true),
                    Some(ProjectWorkConsent {
                        scope,
                        decided_by: declaration.decided_by,
                        source_locator: declaration.source_locator,
                        original_text: declaration.original_text,
                        project_opening: declaration.project_opening,
                    }),
                )
            }
            Self::Disable {} => (Some(false), None),
            Self::Inherit {} => (None, None),
        };
        if preferences.assessment_trigger(field) == choice && prior == consent {
            return Ok(None);
        }
        use toml_edit::{Item, Table};
        let mut document = parse_document(original)?;
        let declaration = consent
            .map(|record| {
                let text = toml::to_string(&record).map_err(|e| invalid(e.to_string()))?;
                Ok::<_, AppError>(toml_edit::value(
                    parse_document(&text)?.into_table().into_inline_table(),
                ))
            })
            .transpose()?;
        for (group, value) in [
            ("assessment_triggers", choice.map(toml_edit::value)),
            ("assessment_trigger_consents", declaration),
        ] {
            if let Some(value) = value {
                let parent = document
                    .entry(group)
                    .or_insert(Item::Table(Table::new()))
                    .as_table_like_mut()
                    .ok_or_else(|| invalid(format!("{group} requires a table")))?;
                set_value(parent, field.key(), value);
            } else if let Some(parent) = document.get_mut(group).and_then(Item::as_table_like_mut) {
                parent.remove(field.key());
            }
        }
        Ok(Some(render_document(document, original)))
    }
}

pub(crate) fn edit_disclosure_choice(
    original: &str,
    key: &str,
    choice: &str,
) -> Result<String, AppError> {
    ProjectPreferencesV1::from_toml(original.as_bytes())?;
    let mut document = parse_document(original)?;
    let map = document
        .entry("disclosure_choices")
        .or_insert_with(|| toml_edit::Item::Table(toml_edit::Table::new()));
    let table = map
        .as_table_like_mut()
        .ok_or_else(|| invalid("invalid disclosure_choices table"))?;
    set_value(table, key, toml_edit::value(choice));
    Ok(render_document(document, original))
}

fn parse_document(text: &str) -> Result<toml_edit::DocumentMut, AppError> {
    text.parse::<toml_edit::DocumentMut>()
        .map_err(|e| invalid(e.to_string()))
}

fn render_document(document: toml_edit::DocumentMut, original: &str) -> String {
    let mut edited = document.to_string();
    if !original.ends_with('\n')
        && let Some(last_line) = edited
            .strip_suffix("\r\n")
            .or_else(|| edited.strip_suffix('\n'))
    {
        edited.truncate(last_line.len());
    }
    edited
}

fn set_value(parent: &mut dyn toml_edit::TableLike, key: &str, mut value: toml_edit::Item) {
    use toml_edit::Item;
    if let (Some(existing), Some(new_value)) = (
        parent.get_mut(key).and_then(Item::as_value_mut),
        value.as_value_mut(),
    ) {
        *new_value.decor_mut() = existing.decor().clone();
        *existing = new_value.clone();
    } else {
        parent.insert(key, value);
    }
}

/// Edit only the Project method, keeping the existing table form and surviving key decorations.
pub(crate) fn edit_assessment_method(
    original: &str,
    method: Option<&AssessmentMethod>,
) -> Result<Option<String>, AppError> {
    use toml_edit::{Item, Table};
    let preferences = ProjectPreferencesV1::from_toml(original.as_bytes())?;
    if preferences.assessment_method.as_ref() == method {
        return Ok(None);
    }
    let mut document = parse_document(original)?;
    if let Some(method) = method {
        let fields = parse_document(&toml::to_string(method).map_err(|e| invalid(e.to_string()))?)?
            .into_table();
        let existing = document
            .entry("assessment_method")
            .or_insert(Item::Table(Table::new()))
            .as_table_like_mut()
            .ok_or_else(|| invalid("assessment_method requires a table"))?;
        let removed: Vec<_> = existing
            .iter()
            .filter(|(key, _)| !fields.contains_key(key))
            .map(|(key, _)| key.to_owned())
            .collect();
        for key in removed {
            existing.remove(&key);
        }
        for (key, value) in fields {
            set_value(existing, &key, value);
        }
    } else {
        document.remove("assessment_method");
    }
    Ok(Some(render_document(document, original)))
}

/// A declared original held by one selected mode in its own settings document.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkConsent<S> {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) project_opening: Option<keelume_model::AssessmentProjectOpening>,
    pub(crate) scope: S,
    #[serde(deserialize_with = "consent_reference")]
    pub(crate) decided_by: DeclaredRef,
    #[serde(deserialize_with = "consent_reference")]
    pub(crate) source_locator: OpaqueLocator,
    #[serde(deserialize_with = "original_consent_text")]
    pub(crate) original_text: String,
}

fn consent_reference<'de, D, T>(decoder: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: TryFrom<String>,
    T::Error: std::fmt::Display,
{
    T::try_from(String::deserialize(decoder)?).map_err(serde::de::Error::custom)
}

fn original_consent_text<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<String, D::Error> {
    let text = String::deserialize(decoder)?;
    if text.trim().is_empty() {
        return Err(serde::de::Error::custom(
            "original_text requires the complete nonblank original statement",
        ));
    }
    Ok(text)
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum ProjectConsentScope {
    ProjectWork {
        #[serde(deserialize_with = "consent_reference")]
        project_id: ProjectId,
        #[serde(deserialize_with = "consent_generation")]
        generation_id: GenerationId,
    },
}

fn consent_generation<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<GenerationId, D::Error> {
    GenerationId::new(String::deserialize(decoder)?).map_err(serde::de::Error::custom)
}

pub(crate) type ProjectWorkConsent = WorkConsent<ProjectConsentScope>;

#[derive(Debug)]
pub(crate) enum ProjectConsentForWork {
    NoOriginal,
    Applicable(ProjectWorkConsent),
    OutsideScope(ProjectWorkConsent),
}

/// Keep the established settings diagnostics when validating the shared method choice.
pub(crate) fn validate_assessment_method(method: &AssessmentMethod) -> Result<(), AppError> {
    method.validate().map_err(|error| match error.code {
        keelume_model::ErrorCode::InvalidWireShape => invalid(error.detail),
        _ => error.into(),
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    schema_version: u64,
    // Existing schema-3 files may contain client settings that no current operation uses.
    #[serde(default, rename = "roles")]
    _legacy_roles: serde::de::IgnoredAny,
    workset: Option<WorksetPreferencesV2>,
    assessment_method: Option<AssessmentMethod>,
    #[serde(default)]
    assessment_triggers: BTreeMap<AssessmentTrigger, bool>,
    assessment_trigger_consents: Option<toml::Value>,
    #[serde(default)]
    disclosure_choices: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default)]
pub struct ProjectPreferencesV1 {
    pub(crate) disclosure_choices: BTreeMap<String, String>,
    auxiliary_directories: Vec<String>,
    pub(crate) assessment_method: Option<AssessmentMethod>,
    assessment_triggers: BTreeMap<AssessmentTrigger, bool>,
    assessment_trigger_consents: Option<toml::Value>,
}

impl ProjectPreferencesV1 {
    pub(crate) fn assessment_trigger(&self, field: AssessmentTrigger) -> Option<bool> {
        self.assessment_triggers.get(&field).copied()
    }

    /// Inspect consent for this field only. A malformed original does not
    /// change the other field or workset defaults.
    fn stored_project_consent(
        &self,
        field: AssessmentTrigger,
    ) -> Result<Option<ProjectWorkConsent>, AppError> {
        let Some(group) = &self.assessment_trigger_consents else {
            return Ok(None);
        };
        let error = |detail: &str| {
            AppError::cli(
                "project_trigger_consent_invalid",
                format!("assessment_trigger_consents.{}: {detail}", field.key()),
            )
        };
        let fields = group
            .as_table()
            .ok_or_else(|| error("expected a TOML table keyed by mode"))?;
        if let Some(key) = fields
            .keys()
            .find(|key| !matches!(key.as_str(), "policy_nodes" | "primary_initiated"))
        {
            return Err(error(&format!("unknown trigger key {key}")));
        }
        let Some(raw) = fields.get(field.key()) else {
            return Ok(None);
        };
        if !raw.is_table() {
            return Err(error("the declaration must be a named TOML table"));
        }
        raw.clone()
            .try_into()
            .map(Some)
            .map_err(|e: toml::de::Error| error(&e.to_string()))
    }

    pub(crate) fn project_work_consent(
        &self,
        field: AssessmentTrigger,
        project: &ProjectId,
        generation: &GenerationId,
    ) -> Result<ProjectConsentForWork, AppError> {
        if self.assessment_trigger(field) != Some(true) {
            return Ok(ProjectConsentForWork::NoOriginal);
        }
        let Some(record) = self.stored_project_consent(field)? else {
            return Ok(ProjectConsentForWork::NoOriginal);
        };
        let ProjectConsentScope::ProjectWork {
            project_id,
            generation_id,
        } = &record.scope;
        if project_id == project && generation_id == generation {
            Ok(ProjectConsentForWork::Applicable(record))
        } else {
            Ok(ProjectConsentForWork::OutsideScope(record))
        }
    }

    fn consent_diagnostics(&self) -> Value {
        let mut declarations = serde_json::Map::new();
        for field in [
            AssessmentTrigger::PolicyNodes,
            AssessmentTrigger::PrimaryInitiated,
        ] {
            let result = match self.stored_project_consent(field) {
                Ok(None) => continue,
                Ok(Some(record)) => {
                    json!({"status":if self.assessment_trigger(field) == Some(true) {
                    "declared" } else { "inactive" }, "original":record})
                }
                Err(error) => json!({"status":"invalid","diagnostic":error}),
            };
            declarations.insert(field.key().to_owned(), result);
        }
        Value::Object(declarations)
    }

    pub fn from_toml(bytes: &[u8]) -> Result<Self, AppError> {
        let text = std::str::from_utf8(bytes).map_err(|error| invalid(error.to_string()))?;
        let wire: Wire = toml::from_str(text).map_err(|error| invalid(error.to_string()))?;
        if wire.schema_version != 3 {
            return Err(invalid(format!(
                "unsupported Project preferences schema_version {}; use materials write with a schema_version 3 preferences.toml",
                wire.schema_version
            )));
        }
        if let Some(method) = &wire.assessment_method {
            validate_assessment_method(method)?;
        }
        if let Some(workset) = &wire.workset {
            let mut directories = BTreeSet::new();
            if workset
                .auxiliary_directories
                .iter()
                .any(|path| !directories.insert(path))
            {
                return Err(invalid("auxiliary_directories must not repeat a directory"));
            }
        }
        Ok(Self {
            disclosure_choices: wire.disclosure_choices,
            assessment_method: wire.assessment_method,
            assessment_triggers: wire.assessment_triggers,
            assessment_trigger_consents: wire.assessment_trigger_consents,
            auxiliary_directories: wire
                .workset
                .map_or_else(Vec::new, |workset| workset.auxiliary_directories),
        })
    }
}

fn invalid(detail: impl Into<String>) -> AppError {
    AppError::cli("project_preferences_invalid", detail)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolDirectoryRequest {
    protocol: String,
    schema_version: u32,
    project_id: String,
    generation_id: String,
    action: ToolDirectoryAction,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ToolDirectoryAction {
    Inspect {
        path: Option<String>,
    },
    Set {
        expected_choice: String,
        directories: Vec<String>,
        decision: LocalDeveloperDecision,
    },
    Authorize {
        expected_choice: String,
        directories: Vec<String>,
        beneficiary: String,
        decision: LocalDeveloperDecision,
    },
    Withdraw {
        expected_choice: String,
        decision: LocalDeveloperDecision,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LocalDeveloperDecision {
    developer_reference: String,
    source_locator: String,
    original_text: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ToolDirectoryChoice {
    schema_version: u32,
    workspace_scope: String,
    previous_choice: String,
    directories: Vec<String>,
    decision: LocalDeveloperDecision,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    beneficiary: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    retired_files: BTreeMap<String, keelume_model::workspace::TextFileStampV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retirement_observation: Option<String>,
}

impl ToolDirectoryChoice {
    fn validate(&self, scope: &str) -> Result<Vec<keelume_model::RepoRelativePath>, AppError> {
        if self.workspace_scope != scope
            || !(self.schema_version == 2
                || self.schema_version == 1
                    && self.beneficiary.is_none()
                    && self.retired_files.is_empty()
                    && self.retirement_observation.is_none())
        {
            return Err(invalid(
                "tool directory choice belongs to a different physical workspace or generation",
            ));
        }
        keelume_model::Sha256Digest::new(self.previous_choice.clone())?;
        DeclaredRef::new(self.decision.developer_reference.clone())?;
        OpaqueLocator::new(self.decision.source_locator.clone())?;
        keelume_model::ValidatedText::new(self.decision.original_text.clone())?;
        if let Some(actor) = &self.beneficiary {
            DeclaredRef::new(actor.clone())?;
        }
        if self
            .beneficiary
            .as_ref()
            .is_some_and(|actor| actor == &self.decision.developer_reference)
            || (self.beneficiary.is_some() && self.directories.is_empty())
        {
            return Err(invalid(
                "a developer grant requires a distinct beneficiary and at least one directory",
            ));
        }
        let mut paths = BTreeSet::new();
        for directory in &self.directories {
            let path = keelume_model::RepoRelativePath::new(directory)?;
            let protected = [".git", ".keelume", ".keelume-local", ".cpb", ".runtime"];
            if directory
                .chars()
                .any(|c| c.is_control() || "*?[]{}".contains(c))
                || directory
                    .split('/')
                    .any(|part| protected.iter().any(|name| part.eq_ignore_ascii_case(name)))
                || !paths.insert(path)
            {
                return Err(invalid(
                    "choose distinct literal repository-relative tool directories outside protected namespaces",
                ));
            }
        }
        Ok(paths.into_iter().collect())
    }
}

fn local_choice_digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

pub(crate) fn declared_tool_exclusions(
    store: &keelume_store::Store,
    source: &keelume_store::current_state::CurrentAcquisitionV2,
    owners: &crate::read_view::acquisition::CurrentOwnersV2,
) -> Result<Vec<keelume_model::RepoRelativePath>, AppError> {
    use keelume_model::declaration::DeclarationPayload;
    let mut paths = std::collections::BTreeSet::new();
    let mut extra = Vec::new();
    for head in owners.work_package.current_records() {
        paths.extend(head.candidate().allowed_paths.iter().cloned());
        if let Some(approved) = owners
            .work_package
            .latest_approved(&head.reference().work_package_id)
            && approved.reference() != head.reference()
        {
            extra.push(approved.artifact_reference().clone());
        }
    }
    if !extra.is_empty() {
        for item in store.inspect_current_artifacts_v2(source, &extra)? {
            let item = item?;
            let Some(DeclarationPayload::WorkPackageSpec(package)) =
                item.artifact().map(|item| &item.payload)
            else {
                return Err(AppError::cli(
                    "tool_scope_unknown",
                    "the original approved product scope is unavailable",
                ));
            };
            paths.extend(package.allowed_paths.iter().cloned());
        }
    }
    for record in owners.attempt.current_records() {
        paths.extend(record.recorded_delivery_paths().cloned());
        for predecessor in record
            .lineage_attempt_ids()
            .iter()
            .filter(|id| *id != record.id())
        {
            let previous = owners.attempt.record(predecessor).ok_or_else(|| {
                AppError::cli(
                    "tool_scope_unknown",
                    "the recorded product scope of a retained predecessor is unavailable",
                )
            })?;
            paths.extend(previous.recorded_delivery_paths().cloned());
        }
    }
    Ok(paths.into_iter().collect())
}

pub(crate) struct LocalToolSelection {
    scope: String,
    root: std::path::PathBuf,
    root_identity: keelume_model::workspace::FileIdentity,
    raw: Option<Vec<u8>>,
    token: String,
    choice: Option<ToolDirectoryChoice>,
}

impl LocalToolSelection {
    pub(crate) fn choice_token(&self) -> &str {
        &self.token
    }

    pub(crate) fn classified_directories(
        &self,
    ) -> Result<Vec<keelume_model::RepoRelativePath>, AppError> {
        self.choice
            .as_ref()
            .map(|choice| choice.validate(&self.scope))
            .transpose()
            .map(Option::unwrap_or_default)
    }

    pub(crate) fn retained_private_paths(
        &self,
    ) -> Result<Vec<keelume_model::RepoRelativePath>, AppError> {
        let Some(choice) = &self.choice else {
            return Ok(Vec::new());
        };
        let names = choice
            .retired_files
            .keys()
            .map(keelume_model::RepoRelativePath::new)
            .collect::<Result<Vec<_>, _>>()?;
        let observed = keelume_store::text_publication::local_tool_file_stamps(
            &self.root,
            self.root_identity,
            &names,
        )?;
        Ok(names
            .into_iter()
            .filter(|path| {
                choice
                    .retired_files
                    .get(path.as_str())
                    .zip(observed.get(path.as_str()))
                    .is_some_and(|(prior, current)| prior == current)
            })
            .collect())
    }

    pub(crate) fn authorized_directories(
        &self,
        expected: &keelume_model::Sha256Digest,
        actor: &DeclaredRef,
    ) -> Result<Vec<keelume_model::RepoRelativePath>, AppError> {
        let choice = self
            .choice
            .as_ref()
            .filter(|choice| {
                self.token == expected.as_str()
                    && choice.beneficiary.as_deref() == Some(actor.as_str())
            })
            .ok_or_else(|| {
                invalid(
                    "the current local developer grant does not cover this caller and selection",
                )
            })?;
        choice.validate(&self.scope)
    }
}

pub(crate) fn local_tool_selection(
    roots: &keelume_git::PhysicalRoots,
    project: &ProjectId,
    generation: &GenerationId,
) -> Result<LocalToolSelection, AppError> {
    use keelume_model::canonical::{canonicalize_json_value_v1, parse_json_strict};
    let binding = match roots.durable_binding()? {
        Some(binding) => json!({"durable":binding}),
        None => {
            json!({"canonical":roots.canonical_root(),"canonical_identity":roots.canonical_root_identity(),
            "workspace":roots.implementation_root(),"workspace_identity":roots.implementation_root_identity(),
            "canonical_git":roots.canonical_git_dir(),"canonical_git_identity":roots.canonical_git_dir_identity(),
            "worktree_git":roots.implementation_git_dir(),"worktree_git_identity":roots.implementation_git_dir_identity(),
            "repository":roots.repository()})
        }
    };
    let scope = local_choice_digest(&canonicalize_json_value_v1(&json!({
        "kind":"worktree_tool_directories","schema_version":1,"project_id":project,"generation_id":generation,"binding":binding
    }))?);
    let prior = keelume_store::text_publication::worktree_tool_choice(
        roots.implementation_git_dir(),
        roots.implementation_git_dir_identity(),
        generation,
        None,
        None,
    )?;
    let empty = canonicalize_json_value_v1(&json!({"workspace_scope":scope,"selection":null}))?;
    let token = local_choice_digest(prior.as_deref().unwrap_or(&empty));
    let current: Option<ToolDirectoryChoice> = prior
        .as_ref()
        .map(|raw| -> Result<_, AppError> {
            let choice: ToolDirectoryChoice = serde_json::from_value(parse_json_strict(raw)?)
                .map_err(|error| invalid(error.to_string()))?;
            choice.validate(&scope)?;
            Ok(choice)
        })
        .transpose()?;
    Ok(LocalToolSelection {
        scope,
        root: roots.implementation_root().to_owned(),
        root_identity: roots.implementation_root_identity(),
        raw: prior,
        token,
        choice: current,
    })
}

/// A developer's exact choices live with this physical worktree. Matching a
/// choice only describes that local setting. Each writer evaluates its own authority.
pub fn worktree_tool_directories(
    open: OpenRequest,
    bytes: &[u8],
) -> Result<crate::AppOutput, AppError> {
    use keelume_model::canonical::{canonicalize_json_value_v1, parse_json_strict};
    use keelume_store::text_publication::{check_workspace_directories, worktree_tool_choice};

    let request: ToolDirectoryRequest = serde_json::from_value(parse_json_strict(bytes)?)
        .map_err(|error| invalid(error.to_string()))?;
    if request.protocol != keelume_model::NG_PROTOCOL || request.schema_version != 1 {
        return Err(invalid(
            "workspace tool-directories requires keelume/1 schema_version 1",
        ));
    }
    let roots =
        keelume_git::PhysicalRoots::observe(&open.canonical_root, &open.implementation_root)?;
    let (store, view) = crate::read_view::acquisition::open_current_source(roots.canonical_root())?;
    let project = &view.initialized()?.bootstrap.project().id;
    let generation = store.generation_id();
    if project.as_str() != request.project_id || generation.as_str() != request.generation_id {
        return Err(invalid(
            "tool directory request does not select the current Project and generation",
        ));
    }
    let guard = keelume_store::lock::ImplementationRootGuard::acquire(
        roots.implementation_root(),
        roots.implementation_root_identity(),
    )?;
    let LocalToolSelection {
        scope,
        raw: prior,
        mut token,
        choice: mut current,
        ..
    } = local_tool_selection(&roots, project, generation)?;
    let mut probe = None;
    let change = match request.action {
        ToolDirectoryAction::Inspect { path } => {
            probe = path.map(keelume_model::RepoRelativePath::new).transpose()?;
            None
        }
        ToolDirectoryAction::Set {
            expected_choice,
            directories,
            decision,
        } => {
            if directories.is_empty() {
                return Err(invalid(
                    "select at least one tool directory or use withdraw",
                ));
            }
            Some((expected_choice, directories, decision, None))
        }
        ToolDirectoryAction::Authorize {
            expected_choice,
            directories,
            beneficiary,
            decision,
        } => Some((expected_choice, directories, decision, Some(beneficiary))),
        ToolDirectoryAction::Withdraw {
            expected_choice,
            decision,
        } => Some((expected_choice, Vec::new(), decision, None)),
    };
    if let Some((previous_choice, mut directories, decision, beneficiary)) = change {
        directories.sort();
        let mut retired_files = current
            .as_ref()
            .map(|choice| choice.retired_files.clone())
            .unwrap_or_default();
        let mut retirement_observation = current
            .as_ref()
            .and_then(|choice| choice.retirement_observation.clone());
        if let Some(old) = &current {
            let retiring = old
                .directories
                .iter()
                .filter(|dir| !directories.contains(dir))
                .collect::<Vec<_>>();
            if !retiring.is_empty() {
                let collect = || -> Result<_, AppError> {
                    let authority = crate::binding::bind(project.clone(), &open)?;
                    let inventory = authority.scan_path_universe(RevalidationMode::PinnedHead)?;
                    let leftovers = inventory
                        .untracked()
                        .union(inventory.ignored())
                        .filter(|path| {
                            let path = std::path::Path::new(path.as_str());
                            retiring.iter().any(|dir| path.starts_with(dir.as_str()))
                                && !directories.iter().any(|dir| path.starts_with(dir))
                        })
                        .cloned()
                        .collect::<Vec<_>>();
                    let observed = keelume_store::text_publication::local_tool_file_stamps(
                        roots.implementation_root(),
                        roots.implementation_root_identity(),
                        &leftovers,
                    )?;
                    authority.revalidate(RevalidationMode::PinnedHead)?;
                    Ok(observed)
                };
                match collect() {
                    Ok(observed) => retired_files.extend(observed),
                    Err(failure) => {
                        retirement_observation = Some(format!(
                            "Some old outputs could not be classified ({}) and receive no local exclusion from this change.",
                            failure.code()
                        ));
                    }
                }
            }
        }
        let choice = ToolDirectoryChoice {
            schema_version: if beneficiary.is_some()
                || !retired_files.is_empty()
                || retirement_observation.is_some()
            {
                2
            } else {
                1
            },
            retired_files,
            retirement_observation,
            beneficiary,
            workspace_scope: scope.clone(),
            previous_choice,
            directories,
            decision,
        };
        let paths = choice.validate(&scope)?;
        let next = canonicalize_json_value_v1(&json!(&choice))?;
        if choice.previous_choice != token && prior.as_deref() != Some(next.as_slice()) {
            return Err(invalid(
                "stale or foreign tool directory choice; inspect this workspace again",
            ));
        }
        for path in &paths {
            let target = roots.implementation_root().join(path.as_str());
            if roots.canonical_root() != roots.implementation_root()
                && (target.starts_with(roots.canonical_root())
                    || roots.canonical_root().starts_with(&target))
                || [
                    roots.canonical_git_dir(),
                    roots.implementation_git_dir(),
                    roots.repository().common_dir.as_path(),
                ]
                .into_iter()
                .any(|root| target.starts_with(root) || root.starts_with(&target))
                || keelume_git::observe_keelume_namespace_case(roots.implementation_root(), path)?
                    .aliases_keelume_namespace()
            {
                return Err(invalid(
                    "tool directory overlaps protected Project or Git storage",
                ));
            }
        }
        check_workspace_directories(&guard, &paths)?;
        view.check(&store)?;
        roots.revalidate()?;
        guard.revalidate()?;
        worktree_tool_choice(
            roots.implementation_git_dir(),
            roots.implementation_git_dir_identity(),
            generation,
            Some(&next),
            prior.as_deref(),
        )?;
        token = local_choice_digest(&next);
        current = Some(choice);
    } else {
        view.check(&store)?;
    }
    roots.revalidate()?;
    guard.revalidate()?;
    let directories = current
        .as_ref()
        .map_or(&[][..], |choice| choice.directories.as_slice());
    let matches_choice = probe.as_ref().map(|path| {
        directories
            .iter()
            .any(|dir| std::path::Path::new(path.as_str()).starts_with(dir))
    });
    Ok(crate::AppOutput::new(json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"project_id":project,
        "generation_id":generation,"workspace":roots.implementation_root(),"choice_token":token,
        "directories":directories,"decision":current.as_ref().map(|choice| &choice.decision),
        "beneficiary":current.as_ref().and_then(|choice| choice.beneficiary.as_ref()),
        "retirement_observation":current.as_ref().and_then(|choice| choice.retirement_observation.as_ref()),
        "path":probe,"matches_personal_choice":matches_choice,"write_authority":"not_evaluated","canonical_receipt":false
    })))
}

pub fn diagnose(bytes: &[u8]) -> Value {
    match ProjectPreferencesV1::from_toml(bytes) {
        Ok(preferences) => json!({
            "status":"parsed",
            "project_assessment_trigger_overrides":preferences.assessment_triggers,
            "project_assessment_trigger_consents":preferences.consent_diagnostics()
        }),
        Err(error) => json!({"status":"invalid","error":error}),
    }
}

pub(crate) fn work_package_preferences(
    authority: &WorkspaceAuthority,
) -> (Value, Result<ProjectPreferencesV1, AppError>) {
    let observed = keelume_store::read_preferences(
        authority.canonical_root(),
        authority.canonical_root_identity(),
    )
    .map_err(AppError::from);
    preference_observation(authority.canonical_root(), observed)
}

fn preference_observation(
    canonical_root: &std::path::Path,
    observed: Result<Option<Vec<u8>>, AppError>,
) -> (Value, Result<ProjectPreferencesV1, AppError>) {
    let mut source = json!({
        "path":canonical_root.join(".keelume/materials/preferences.toml"),
        "sha256":null,"byte_length":null,
    });
    let preferences = match observed {
        Ok(Some(bytes)) => {
            source["sha256"] = json!(format!("sha256:{:x}", Sha256::digest(&bytes)));
            source["byte_length"] = json!(bytes.len());
            match ProjectPreferencesV1::from_toml(&bytes) {
                Ok(preferences) => {
                    source["status"] = json!("parsed");
                    Ok(preferences)
                }
                Err(error) => {
                    source["status"] = json!("invalid");
                    source["diagnostic"] = json!(error);
                    Err(error)
                }
            }
        }
        Ok(None) => {
            source["status"] = json!("missing");
            Ok(ProjectPreferencesV1::default())
        }
        Err(error) => {
            source["status"] = json!("unavailable");
            source["diagnostic"] = json!(error);
            Err(error)
        }
    };
    (source, preferences)
}

/// A new candidate may depend on these choices. Missing uses the documented
/// defaults; invalid or unavailable preferences are errors, never empty advice.
/// The WorkPackage owner normalizes and validates the resulting selectors.
pub(crate) fn workset_defaults(
    authority: &WorkspaceAuthority,
    preferences: &ProjectPreferencesV1,
    original: &Value,
) -> Result<(Value, keelume_model::WorksetPolicyV1), AppError> {
    use keelume_model::{
        CanonicalProjectionV1, ModelSchemaVersion, RepoRelativePath, WorksetPolicyV1,
        WorksetProfileV1, WorksetSelectorV1,
    };
    let mut effective_rules = preferences
        .auxiliary_directories
        .iter()
        .map(|directory| {
            RepoRelativePath::new(directory.clone())
                .map(|path| WorksetSelectorV1::Directory { path })
                .map_err(|error| invalid(error.to_string()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let same_root = authority.binding().canonical_root == authority.binding().implementation_root;
    if same_root {
        for directory in [
            ".keelume-local",
            ".keelume/materials/reports/reviews",
            ".keelume/materials/evidence/runs",
        ] {
            effective_rules.push(WorksetSelectorV1::Directory {
                path: RepoRelativePath::new(directory).expect("fixed relative directory"),
            });
        }
    }
    let mut source = original.clone();
    source["auxiliary_directories"] = json!(preferences.auxiliary_directories);
    source["limitations"] = json!([
        "Preferences select this candidate only; the complete returned request fixes its policy.",
        "This observation is not a freshness authority, direct-write permission or Evidence input exemption."
    ]);
    Ok((
        source,
        WorksetPolicyV1 {
            version: ModelSchemaVersion::V1,
            profile: WorksetProfileV1::None,
            effective_rules,
            canonical_projection: same_root.then_some(CanonicalProjectionV1::VerifiedAuthorityV1),
        },
    ))
}

/// Called only on genuine Missing bootstrap, after the canonical and Store
/// locks have been acquired. Existing preference bytes remain user-owned.
pub(crate) fn initialize_defaults(
    authority: &WorkspaceAuthority,
    prepared: &PreparedProjectBootstrapV1,
    current: Option<&BootstrapCurrentV2>,
    project: &PublishedArtifact,
    guard: &CanonicalRootGuard,
) -> Result<(), AppError> {
    // Presence is a no-follow structural observation. Existing bytes and their
    // decoding diagnostics are separate from bootstrap eligibility.
    if guard.preferences_present()? {
        return Ok(());
    }
    let footprint = prepared.default_preferences_footprint(
        guard.identity(),
        keelume_git::DurableDirectoryBinding::volume_uuid(
            authority.canonical_root(),
            authority.canonical_root_identity(),
        )?
        .as_deref(),
    )?;
    let observed = observe_text_publication(guard, authority.canonical_root(), &footprint)?;
    let Some(effect) = prepared.prepare_default_preferences(current, project, observed.facts())?
    else {
        return Ok(());
    };
    let original = prepared.canonical_initialization_request()?;
    let publication = prepare_text_publication(
        effect,
        original.as_bytes(),
        PreparedProjectBootstrapV1::default_preferences_text().as_bytes(),
        observed,
    )?;
    #[cfg(test)]
    if INTERRUPT_AFTER_DEFAULT_PREPARE.with(|selected| selected.replace(false)) {
        return Err(AppError::cli(
            "bootstrap_preferences_injected",
            "default prepared before publication",
        )
        .with_write_observation(crate::error::WriteObservation::MayHaveWritten));
    }
    authority
        .revalidate(RevalidationMode::PinnedHead)
        .map_err(AppError::from)
        .map_err(|error| {
            error
                .with_stage("bootstrap_preferences_pre_publish")
                .with_write_observation(crate::error::WriteObservation::MayHaveWritten)
        })?;
    publication.publish(guard)?;
    Ok(())
}

#[cfg(test)]
thread_local! {
    pub(crate) static INTERRUPT_AFTER_DEFAULT_PREPARE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
mod tests;

#[derive(Debug, Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum LocalMaterialAction {
    Create,
    Replace,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct MaterialPermissionChoice {
    beneficiary: String,
    decision: LocalDeveloperDecision,
    permissions: BTreeMap<String, BTreeSet<LocalMaterialAction>>,
}

impl MaterialPermissionChoice {
    fn validate(&self) -> Result<(), AppError> {
        use keelume_model::{RepoRelativePath, ValidatedText, materials::MaterialKindV1};
        DeclaredRef::new(&self.beneficiary)?;
        DeclaredRef::new(&self.decision.developer_reference)?;
        OpaqueLocator::new(&self.decision.source_locator)?;
        ValidatedText::new(&self.decision.original_text)?;
        if self.permissions.is_empty() {
            return Err(privacy_error("select at least one Work or Report path"));
        }
        for (name, actions) in &self.permissions {
            let path = RepoRelativePath::new(name)?;
            let kind = keelume_engine::materials::material_read_kind(&path)
                .map_err(|_| privacy_error("select an ordinary Work or Report material"))?;
            if actions.is_empty()
                || match kind {
                    MaterialKindV1::Work => false,
                    MaterialKindV1::Report => {
                        actions.iter().any(|a| *a != LocalMaterialAction::Create)
                    }
                    _ => true,
                }
            {
                return Err(privacy_error("select Work create/replace or Report create"));
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum MaterialPermissionAction {
    Authorize {
        retain: bool,
        choice: MaterialPermissionChoice,
    },
    Withdraw {
        owner_decision_ref: String,
        decision: LocalDeveloperDecision,
    },
    Inspect {
        owner_decision_ref: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MaterialPermissionRequest {
    protocol: String,
    schema_version: u64,
    project_id: String,
    generation_id: String,
    ordinary_root: std::path::PathBuf,
    action: MaterialPermissionAction,
}

struct MaterialPermissionOwner {
    project: ProjectId,
    generation: GenerationId,
    physical: keelume_git::PhysicalRoots,
    enrollment: keelume_model::Sha256Digest,
}

impl MaterialPermissionOwner {
    fn open(
        selected: &OpenRequest,
        project: &ProjectId,
        generation: &GenerationId,
    ) -> Result<Self, AppError> {
        let physical = keelume_git::PhysicalRoots::observe(
            &selected.canonical_root,
            &selected.implementation_root,
        )?;
        let enrollment = Self::enrollment(&physical)?;
        Ok(Self {
            project: project.clone(),
            generation: generation.clone(),
            physical,
            enrollment,
        })
    }

    fn enrollment(
        physical: &keelume_git::PhysicalRoots,
    ) -> Result<keelume_model::Sha256Digest, AppError> {
        let original = keelume_store::text_publication::private_canonical_binding(
            physical.canonical_root(),
            None,
        )?
        .ok_or_else(|| privacy_error("the original private Project enrollment is unavailable"))?;
        Ok(keelume_model::Sha256Digest::new(local_choice_digest(
            &original,
        ))?)
    }

    fn revalidate(&self) -> Result<(), AppError> {
        self.physical.revalidate()?;
        if Self::enrollment(&self.physical)? != self.enrollment {
            return Err(privacy_error("the private Project enrollment changed"));
        }
        Ok(())
    }

    fn record(
        &self,
        kind: &str,
        id: &keelume_model::Sha256Digest,
        bytes: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>, AppError> {
        Ok(keelume_store::text_publication::private_operation_material(
            self.physical.canonical_root(),
            self.physical.canonical_git_dir(),
            &self.generation,
            kind,
            id,
            bytes,
        )?)
    }

    fn require_material_path(
        &self,
        path: &keelume_model::RepoRelativePath,
    ) -> Result<(), AppError> {
        if keelume_store::text_publication::is_private_association_work(
            self.physical.canonical_root(),
            path,
        )? {
            Err(privacy_error("the Project enrollment original is reserved"))
        } else {
            Ok(())
        }
    }

    fn choice(
        &self,
        id: &keelume_model::Sha256Digest,
    ) -> Result<(MaterialPermissionChoice, bool), AppError> {
        let original = self
            .record("material_permission", id, None)?
            .ok_or_else(|| privacy_error("the named materials permission is unavailable"))?;
        let rec = keelume_model::canonical::parse_json_strict(&original)?;
        if local_choice_digest(&original) != id.as_str()
            || rec["kind"] != "local_material_permission"
            || rec["schema_version"] != 1
            || rec["generation_id"] != json!(self.generation)
            || rec["project_id"] != json!(self.project)
            || rec["enrollment_digest"] != json!(self.enrollment)
        {
            return Err(privacy_error(
                "the materials permission belongs to another enrolled Project or generation",
            ));
        }
        let choice: MaterialPermissionChoice =
            serde_json::from_value(rec["choice"].clone()).map_err(|e| invalid(e.to_string()))?;
        choice.validate()?;
        let withdrawn = self
            .record("material_permission_withdrawal", id, None)?
            .is_some();
        Ok((choice, withdrawn))
    }
}

/// Bind the actual requested material effect to a retained local decision.
/// The current publication owner rechecks this fact while holding the same
/// canonical guard used to withdraw a choice.
pub(crate) struct MaterialGrantScope {
    owner: MaterialPermissionOwner,
    decision: keelume_model::Sha256Digest,
    applicant: DeclaredRef,
    path: keelume_model::RepoRelativePath,
    action: LocalMaterialAction,
}

impl MaterialGrantScope {
    pub(crate) fn acquire(
        selected: &OpenRequest,
        project: &ProjectId,
        generation: &GenerationId,
        applicant: &DeclaredRef,
        decision: &keelume_model::Sha256Digest,
        write: &keelume_model::materials::MaterialWriteV1,
    ) -> Result<Self, AppError> {
        let owner = MaterialPermissionOwner::open(selected, project, generation)?;
        let action = match write.action() {
            keelume_model::materials::MaterialWriteActionV1::Create => LocalMaterialAction::Create,
            keelume_model::materials::MaterialWriteActionV1::Replace { .. } => {
                LocalMaterialAction::Replace
            }
        };
        let grant = Self {
            owner,
            decision: decision.clone(),
            applicant: applicant.clone(),
            path: write.path().clone(),
            action,
        };
        grant.require_scope()?;
        Ok(grant)
    }

    pub(crate) fn physical_roots(&self) -> &keelume_git::PhysicalRoots {
        &self.owner.physical
    }

    fn require_scope(&self) -> Result<(), AppError> {
        let (choice, withdrawn) = self.owner.choice(&self.decision)?;
        if withdrawn
            || choice.beneficiary != self.applicant.as_str()
            || !choice
                .permissions
                .get(self.path.as_str())
                .is_some_and(|actions| actions.contains(&self.action))
        {
            return Err(privacy_error(
                "the current local materials permission does not cover this applicant, path and action",
            ));
        }
        self.owner.require_material_path(&self.path)
    }

    pub(crate) fn revalidate(&self) -> Result<(), AppError> {
        self.owner.revalidate()?;
        self.require_scope()
    }
}

pub(crate) struct MaterialPermissionCommand {
    pub(crate) ordinary: OpenRequest,
    pub(crate) project: ProjectId,
    pub(crate) generation: GenerationId,
    action: MaterialPermissionAction,
}

pub(crate) struct MaterialPermissionTransaction {
    pub(crate) command: MaterialPermissionCommand,
    owner: MaterialPermissionOwner,
    _guard: Option<CanonicalRootGuard>,
}

impl MaterialPermissionCommand {
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, AppError> {
        let req: MaterialPermissionRequest =
            serde_json::from_value(keelume_model::canonical::parse_json_strict(bytes)?)
                .map_err(|e| invalid(e.to_string()))?;
        if req.protocol != keelume_model::NG_PROTOCOL || req.schema_version != 1 {
            return Err(privacy_error(
                "materials permission requires keelume/1 schema version 1",
            ));
        }
        let ordinary = OpenRequest {
            canonical_root: req.ordinary_root.clone(),
            implementation_root: req.ordinary_root,
        };
        Ok(Self {
            ordinary,
            project: ProjectId::new(req.project_id)?,
            generation: GenerationId::new(req.generation_id)?,
            action: req.action,
        })
    }

    /// Called after Project has checked the ordinary-to-private association.
    /// Keep this exact transaction through Project's final same-owner check.
    pub(crate) fn lock(
        self,
        selected: &OpenRequest,
    ) -> Result<MaterialPermissionTransaction, AppError> {
        let owner = MaterialPermissionOwner::open(selected, &self.project, &self.generation)?;
        let guard = match &self.action {
            MaterialPermissionAction::Authorize { retain: true, .. }
            | MaterialPermissionAction::Withdraw { .. } => Some(CanonicalRootGuard::acquire(
                owner.physical.canonical_root(),
                owner.physical.canonical_root_identity(),
            )?),
            _ => None,
        };
        Ok(MaterialPermissionTransaction {
            command: self,
            owner,
            _guard: guard,
        })
    }
}

impl MaterialPermissionTransaction {
    pub(crate) fn execute(self) -> Result<crate::AppOutput, AppError> {
        use keelume_model::{Sha256Digest, ValidatedText, canonical::canonicalize_json_value_v1};
        let owner = &self.owner;
        owner.revalidate()?;
        let response = match self.command.action {
            MaterialPermissionAction::Authorize { retain: false, .. } => json!({"state":"pending"}),
            MaterialPermissionAction::Authorize {
                retain: true,
                choice,
            } => {
                choice.validate()?;
                let body = canonicalize_json_value_v1(
                    &json!({"kind":"local_material_permission","schema_version":1,"project_id":owner.project,"generation_id":owner.generation,"enrollment_digest":owner.enrollment,"choice":choice}),
                )?;
                let id = Sha256Digest::new(local_choice_digest(&body))?;
                for name in choice.permissions.keys() {
                    owner.require_material_path(&keelume_model::RepoRelativePath::new(name)?)?;
                }
                if owner
                    .record("material_permission_withdrawal", &id, None)?
                    .is_some()
                {
                    return Err(privacy_error("the named materials decision was withdrawn"));
                }
                owner.record("material_permission", &id, Some(&body))?;
                json!({"state":"selected","owner_decision_ref":id,"beneficiary":choice.beneficiary,"permissions":choice.permissions})
            }
            MaterialPermissionAction::Withdraw {
                owner_decision_ref,
                decision,
            } => {
                let id = Sha256Digest::new(owner_decision_ref)?;
                let (prior, _) = owner.choice(&id)?;
                if decision.developer_reference != prior.decision.developer_reference {
                    return Err(privacy_error(
                        "select the developer who issued the materials decision",
                    ));
                }
                OpaqueLocator::new(&decision.source_locator)?;
                ValidatedText::new(&decision.original_text)?;
                let body = canonicalize_json_value_v1(
                    &json!({"kind":"local_material_permission_withdrawal","owner_decision_ref":id,"decision":decision}),
                )?;
                owner.record("material_permission_withdrawal", &id, Some(&body))?;
                json!({"state":"withdrawn","owner_decision_ref":id})
            }
            MaterialPermissionAction::Inspect { owner_decision_ref } => {
                let id = Sha256Digest::new(owner_decision_ref)?;
                let (choice, withdrawn) = owner.choice(&id)?;
                json!({"state":if withdrawn {"withdrawn"} else {"selected"},"owner_decision_ref":id,"beneficiary":choice.beneficiary,"permissions":choice.permissions})
            }
        };
        let mut output = response;
        output["kind"] = json!("local_material_permission");
        output["write_authorized"] = json!(false);
        output["canonical_receipt"] = json!(false);
        Ok(crate::AppOutput::new(output))
    }
}
