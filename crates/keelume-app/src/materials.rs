//! Installed canonical material reading, typed writes and exact inspection/discard.

pub mod project_work;
pub(crate) mod rework;
pub(crate) mod runner_rework;
pub(crate) mod text;
pub use text::{MaterialsReadRequestV1, MaterialsWriteRequestV1};
use text::{invalid_shape, policy_error, require_schema, selected_read_request};

use crate::{
    AppOutput,
    error::{AppError, WriteObservation},
    installation::InstalledContext,
};
use keelume_engine::materials::{
    material_read_kind, material_write_kind, prepare_material_discard, prepare_material_write,
};
use keelume_model::{
    NG_PROTOCOL, Sha256Digest,
    canonical::{canonicalize_json_value_v1, parse_json_strict},
    materials::{
        MaterialDiscardFactsV1, MaterialGitReadV1, MaterialKindV1, MaterialWriteActionV1,
        MaterialWriteFactsV1,
    },
};
use keelume_store::{
    lock::CanonicalRootGuard,
    text_publication::{
        discard_observed_text_publication, inspect_text_publication,
        inspect_text_publication_with_guard, observe_text_publication, prepare_text_publication,
    },
};
use serde::Deserialize;
use serde_json::{Value, json};
use text::{
    CheckedDisclosure, DisclosurePreferences, DisclosureSource, checked_disclosure,
    checked_recipient_text, disclosure_digest, disclosure_error,
};

impl MaterialsWriteRequestV1 {
    /// Decode the publication envelope before sharing the same request with write or recovery.
    pub fn from_json(bytes: &[u8]) -> Result<Self, AppError> {
        let mut value = parse_json_strict(bytes)?;
        if value["schema_version"] == 7 {
            // A selection accompanies an original request. The publisher and
            // inspection continue to derive the same original bytes and footprint.
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Selection {
                protocol: String,
                schema_version: u64,
                project: Value,
                original_request: Value,
            }
            let bound: Selection = serde_json::from_value(value).map_err(invalid_shape)?;
            if bound.protocol != NG_PROTOCOL
                || bound.schema_version != 7
                || bound.original_request["schema_version"] != 1
                || bound
                    .project
                    .as_object()
                    .is_none_or(|fields| fields.len() != 4)
            {
                return Err(AppError::cli(
                    "invalid_request",
                    "select one Project for an original version-1 material operation",
                ));
            }
            let (Some(canonical), Some(implementation), Some((project, generation))) =
                project_work::original_selection(Some(&bound.project))
            else {
                return Err(AppError::cli(
                    "invalid_request",
                    "a material selection requires both roots, Project and generation",
                ));
            };
            if !canonical.is_absolute() || !implementation.is_absolute() {
                return Err(AppError::cli(
                    "invalid_request",
                    "select the full original project roots",
                ));
            }
            keelume_model::ProjectId::new(project.to_owned())?;
            keelume_model::GenerationId::new(generation.to_owned())?;
            let mut request = Self::from_value_v1(bound.original_request)?;
            request.project_work_scope = Some(bound.project);
            return Ok(request);
        }
        if let Some(version @ (5 | 6)) = value["schema_version"].as_u64() {
            let field = if version == 5 {
                "project_work_report"
            } else {
                "assessment_source"
            };
            value
                .as_object_mut()
                .and_then(|fields| fields.remove(field))
                .ok_or_else(|| {
                    AppError::cli(
                        "invalid_request",
                        format!("the Report requires its selected {field}"),
                    )
                })?;
            // Only the bound public request belongs in publication and recovery.
            value["schema_version"] = json!(2);
            let mut request = Self::from_json(&canonicalize_json_value_v1(&value)?)?;
            request.historical_report = true;
            return Ok(request);
        }
        if value["schema_version"] == 4 {
            return project_work::local_write_request(value);
        }
        let (scope_key, kind) = match value["schema_version"].as_u64() {
            Some(2) => ("project_work_scope", MaterialKindV1::Report),
            Some(3) => ("project_preferences_scope", MaterialKindV1::Preferences),
            _ => return Self::from_value_v1(value),
        };
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Bound {
            protocol: String,
            schema_version: u64,
            original_request: Value,
        }
        let original = canonicalize_json_value_v1(&value)?;
        let scope = value
            .as_object_mut()
            .and_then(|v| v.remove(scope_key))
            .ok_or_else(|| {
                AppError::cli(
                    "invalid_request",
                    format!("bound writer requires {scope_key}"),
                )
            })?;
        let bound: Bound = serde_json::from_value(value).map_err(invalid_shape)?;
        if bound.protocol != NG_PROTOCOL {
            return Err(AppError::cli(
                "invalid_request",
                "bound materials publication requires keelume/1",
            ));
        }
        let mut request = Self::from_value_v1(bound.original_request)?;
        if material_read_kind(request.write.path()).map_err(policy_error)? != kind
            || !matches!(
                (bound.schema_version, request.write.action()),
                (2, MaterialWriteActionV1::Create) | (3, MaterialWriteActionV1::Replace { .. })
            )
        {
            return Err(AppError::cli(
                "invalid_request",
                "bound schema 2 selects a create-only Report; schema 3 selects a preferences replacement",
            ));
        }
        request.digest = text::digest(&original);
        request.original = original;
        request.project_work_scope = Some(scope);
        Ok(request)
    }
}

/// Reopen a retained version-1 original through its compatible installation.
pub fn read_from_json(bytes: &[u8]) -> Result<AppOutput, AppError> {
    let selection = text::ReadSelection::decode(bytes)?;
    selection.require_bound_original()?;
    let context = InstalledContext::for_material_read(
        selection.host,
        selection.expected_canonical_root.as_deref(),
        selection.expected_implementation_root.as_deref(),
    )?;
    read_in_context(&context, &selection.with_host(context.host()))
}

fn read_in_context(
    context: &InstalledContext,
    request: &MaterialsReadRequestV1,
) -> Result<AppOutput, AppError> {
    let (kind, mut output) = text::observe(context, request)?;
    if request.original_text_only {
        output["next_requests"]["read"]["original_text_only"] = json!(true);
    }
    if !request.original_text_only
        && kind == keelume_model::materials::MaterialKindV1::Work
        && let Some(original) = output["text"]
            .as_str()
            .filter(|v| v.starts_with(project_work::VERSION_PREFIX))
    {
        let project = project_work::scope(context)?;
        output["work_handoff"] = project_work::historical_work(
            &request.path,
            original,
            &project,
            &output["next_requests"]["read"],
        )
        .unwrap_or_else(|diagnostic| json!({"diagnostic":diagnostic}));
    }
    context.revalidate()?;
    Ok(AppOutput::new(output))
}

#[derive(Debug)]
pub struct MaterialsDiscardRequestV1 {
    original: MaterialsWriteRequestV1,
    observed_binding: Sha256Digest,
}

impl MaterialsDiscardRequestV1 {
    pub fn from_json_v1(bytes: &[u8]) -> Result<Self, AppError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            protocol: String,
            schema_version: u64,
            original_request: Value,
            observed_binding: String,
        }
        let raw: Wire = serde_json::from_value(parse_json_strict(bytes)?).map_err(invalid_shape)?;
        require_schema(&raw.protocol, raw.schema_version)?;
        let original = MaterialsWriteRequestV1::from_json(&canonicalize_json_value_v1(
            &raw.original_request,
        )?)?;
        Ok(Self {
            original,
            observed_binding: Sha256Digest::new(raw.observed_binding)?,
        })
    }
}

fn write(request: MaterialsWriteRequestV1) -> Result<AppOutput, AppError> {
    write_inner(&request)
        .map_err(|error| error.with_operation(request.write.operation_id().as_str()))
}

fn bound_write_context(request: &MaterialsWriteRequestV1) -> Result<InstalledContext, AppError> {
    let scope = request.project_work_scope.as_ref();
    let (canonical, implementation, project) = project_work::original_selection(scope);
    InstalledContext::for_project(Some(request.host), canonical, implementation, project)
}

fn write_inner(request: &MaterialsWriteRequestV1) -> Result<AppOutput, AppError> {
    let context = bound_write_context(request)?;
    let kind = material_write_kind(context.mode(), &request.write).map_err(policy_error)?;
    if let Some(expected) = &request.project_work_scope {
        if expected != &project_work::scope(&context)? {
            return Err(AppError::cli(
                "project_work_source_mismatch",
                "the selected material belongs to another Project, generation or installed roots",
            ));
        }
    }
    if request.historical_report
        || request.local_change.is_some()
        || (kind == keelume_model::materials::MaterialKindV1::Work
            && request
                .write
                .text()
                .starts_with(project_work::VERSION_PREFIX))
    {
        return Err(AppError::cli(
            "historical_material_operation",
            "inspect a retained publication with its complete original. Use an authorized local Work or Report for a new publication",
        ));
    }
    let roots = context.physical_roots();
    let guard =
        CanonicalRootGuard::acquire(roots.canonical_root(), roots.canonical_root_identity())?;
    let footprint = request.footprint(roots)?;
    let observed = observe_text_publication(&guard, roots.canonical_root(), &footprint)?;
    let read = match kind {
        keelume_model::materials::MaterialKindV1::Report => MaterialGitReadV1::ReportName {
            path: request.write.path().clone(),
        },
        _ => MaterialGitReadV1::Path {
            path: request.write.path().clone(),
        },
    };
    let git = roots.observe_material_paths(&[read])?;
    let effect = prepare_material_write(
        context.mode(),
        &request.write,
        &request.digest,
        &MaterialWriteFactsV1 {
            canonical_root_identity: roots.canonical_root_identity(),
            publication: observed.facts().clone(),
            git: git.facts()[0].clone(),
        },
    )
    .map_err(policy_error)?;
    let prepared = prepare_text_publication(
        effect,
        &request.original,
        request.write.text().as_bytes(),
        observed,
    )
    .map_err(AppError::from)?;
    // All payload/metadata preparation precedes the final source checks.
    context
        .revalidate()
        .and_then(|()| git.revalidate(roots).map_err(AppError::from))
        .map_err(|error| {
            error
                .with_stage("materials_pre_publish")
                .with_write_observation(WriteObservation::MayHaveWritten)
        })?;
    let outcome = prepared.publish(&guard).map_err(AppError::from)?;
    let keelume_model::workspace::TextTargetStateV1::Regular { content, .. } =
        &outcome.target.state
    else {
        return Err(AppError::cli(
            "materials_text_unavailable",
            "the published target has no regular text content",
        )
        .with_stage("materials_post_publish")
        .with_write_observation(WriteObservation::MayHaveWritten));
    };
    let mut next_request = selected_read_request(
        request.host,
        roots.canonical_root(),
        outcome.target.path.as_str(),
        Some(&content.sha256),
    );
    if roots.implementation_root() != roots.canonical_root() {
        next_request["expected_implementation_root"] = json!(roots.implementation_root());
    }
    Ok(AppOutput::new(json!({
        "protocol":NG_PROTOCOL,"schema_version":1,"operation_id":request.write.operation_id(),
        "request_digest":request.digest,"path":request.write.path(),"result":outcome,
        "next_requests":{"read":next_request},
        "next_request_commands":{"read":["materials","read"]},
        "next_request_binaries":{"read":context.executable()},
        "canonical_receipt":false,
        "preferences_diagnostic":if kind == keelume_model::materials::MaterialKindV1::Preferences {
            Some(crate::project_preferences::diagnose(request.write.text().as_bytes()))
        } else { None },
    })))
}

pub fn inspect(request: MaterialsWriteRequestV1) -> Result<AppOutput, AppError> {
    let (canonical, implementation, project) =
        project_work::original_selection(request.project_work_scope.as_ref());
    let roots =
        InstalledContext::inspection_roots(request.host, canonical, implementation, project)?;
    request.check_bound_roots(&roots)?;
    let footprint = request.footprint(&roots)?;
    let inspection = inspect_text_publication(
        roots.canonical_root(),
        roots.canonical_root_identity(),
        roots.canonical_root(),
        &footprint,
        &request.original,
    )?;
    roots.revalidate()?;
    Ok(AppOutput::new(json!({
        "protocol":NG_PROTOCOL,"schema_version":1,"operation_id":request.write.operation_id(),
        "request_digest":request.digest,"observed_binding":inspection.facts().observed_binding,"inspection":inspection,
        "write_authorized":false,"canonical_receipt":false,
    })))
}

pub fn discard(request: MaterialsDiscardRequestV1) -> Result<AppOutput, AppError> {
    discard_inner(&request)
        .map_err(|error| error.with_operation(request.original.write.operation_id().as_str()))
}

fn discard_inner(request: &MaterialsDiscardRequestV1) -> Result<AppOutput, AppError> {
    let original = &request.original;
    let context = bound_write_context(original)?;
    material_write_kind(context.mode(), &original.write).map_err(policy_error)?;
    let roots = context.physical_roots();
    original.check_bound_roots(roots)?;
    let guard =
        CanonicalRootGuard::acquire(roots.canonical_root(), roots.canonical_root_identity())?;
    let footprint = original.footprint(roots)?;
    let observed = inspect_text_publication_with_guard(
        &guard,
        roots.canonical_root(),
        &footprint,
        &original.original,
    )?;
    let inspection = observed.inspection();
    if inspection.facts().observed_binding != request.observed_binding {
        return Err(AppError::cli(
            "materials_inspection_changed",
            "discard requires the exact current inspection binding",
        ));
    }
    let effect = prepare_material_discard(
        context.mode(),
        &original.write,
        &original.digest,
        &MaterialDiscardFactsV1 {
            canonical_root_identity: roots.canonical_root_identity(),
            publication: inspection.facts().clone(),
        },
    )
    .map_err(policy_error)?;
    context.revalidate()?;
    let outcome = discard_observed_text_publication(&effect, observed).map_err(AppError::from)?;
    Ok(AppOutput::new(json!({
        "protocol":NG_PROTOCOL,"schema_version":1,"operation_id":original.write.operation_id(),
        "request_digest":original.digest,"result":outcome,"canonical_receipt":false,
    })))
}

// Ordinary entry confirmations retain their original address. An alternate
// confirmation also binds its actual checkout identity and intended recipient.
fn public_excerpt_destination(
    path: &keelume_model::RepoRelativePath,
    ordinary: &std::path::Path,
    selected: Option<(&keelume_git::PhysicalRoots, &str)>,
) -> Result<Value, AppError> {
    if keelume_engine::materials::is_git_control_path(path)
        || path.as_str().split('/').any(|part| {
            matches!(
                part.to_ascii_lowercase().as_str(),
                ".git" | ".keelume" | ".keelume-local" | ".cpb"
            )
        })
    {
        return Err(disclosure_error(
            "select an ordinary public excerpt filename",
        ));
    }
    let Some((public, recipient)) = selected else {
        return Ok(
            json!({"kind":"public","path":ordinary.join(path.as_str()),"relative_path":path}),
        );
    };
    if recipient.trim().is_empty() {
        return Err(disclosure_error(
            "name the intended public checkout recipient",
        ));
    }
    Ok(
        json!({"kind":"public","path":public.canonical_root().join(path.as_str()),"relative_path":path,
        "checkout":{"delivery_root":public.canonical_root(),"directory":public.canonical_root_identity(),
        "repository":public.repository(),"recipient":recipient}}),
    )
}

#[derive(Clone, Debug, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct PublicExcerptCheckout {
    delivery_root: std::path::PathBuf,
    recipient: String,
}

#[derive(Clone, Debug, Deserialize, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum DisclosureDestination {
    Public {
        relative_path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        checkout: Option<PublicExcerptCheckout>,
    },
}

impl DisclosureDestination {
    fn bound(
        &self,
        private: &crate::project_preferences::PrivateProject,
        purpose: &str,
    ) -> Result<Value, AppError> {
        keelume_model::OpaqueLocator::new(purpose)?;
        match self {
            Self::Public {
                relative_path,
                checkout,
            } => {
                let path = keelume_model::RepoRelativePath::new(relative_path.as_str())?;
                let Some(checkout) = checkout else {
                    return public_excerpt_destination(&path, &private.ordinary_root, None);
                };
                let dest = private.delivery_target(&checkout.delivery_root)?;
                if dest.canonical_root() == private.ordinary_root {
                    return Err(disclosure_error(
                        "use the enrolled public destination without an alternate checkout",
                    ));
                }
                public_excerpt_destination(
                    &path,
                    &private.ordinary_root,
                    Some((&dest, &checkout.recipient)),
                )
            }
        }
    }
}

#[derive(serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecipientExcerpt {
    generation_id: String,
    relative_path: String,
    recipient: String,
    purpose: String,
    choice_digest: String,
}

/// Adapt only the read selection to the ordinary Project privacy entry.
pub fn recipient_read_intent(bytes: &[u8]) -> Result<Vec<u8>, AppError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        protocol: String,
        schema_version: u64,
        recipient_excerpt: RecipientExcerpt,
    }
    let request: Request =
        serde_json::from_value(parse_json_strict(bytes)?).map_err(invalid_shape)?;
    if request.protocol != NG_PROTOCOL || request.schema_version != 3 {
        return Err(AppError::cli(
            "invalid_request",
            "use a version-3 recipient excerpt selection",
        ));
    }
    let action = json!({"kind":"disclosure","request":{
        "kind":"read_recipient","selection":request.recipient_excerpt}});
    Ok(canonicalize_json_value_v1(&json!({
        "protocol":NG_PROTOCOL,"schema_version":1,"action":action
    }))?)
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum DisclosureAction {
    ReadRecipient {
        selection: RecipientExcerpt,
    },
    Preview {
        destination: DisclosureDestination,
        purpose: String,
        source: DisclosureSource,
    },
    Confirm {
        destination: DisclosureDestination,
        purpose: String,
        source: DisclosureSource,
        preview_digest: String,
        previous_choice: Option<String>,
        retain_choice: bool,
        actor_reference: String,
    },
    Revoke {
        destination: DisclosureDestination,
        purpose: String,
        choice_digest: String,
        #[serde(default, deserialize_with = "text::present_read_value")]
        host: Option<crate::host_config::HostV1>,
        actor_reference: String,
    },
    Cancel,
    Deliver {
        destination: DisclosureDestination,
        purpose: String,
        choice_digest: String,
        // Older public requests may carry this provider-only choice.
        #[serde(default, rename = "retain_preparation")]
        _historical_preparation: bool,
    },
}

impl DisclosurePreferences {
    fn persist_installed(
        self,
        private: &crate::project_preferences::PrivateProject,
        host: crate::host_config::HostV1,
        generation: &keelume_model::GenerationId,
        decision: &Value,
    ) -> Result<(), AppError> {
        let context = InstalledContext::for_material_read(
            Some(host),
            Some(&private.private_roots.canonical_root),
            Some(&private.private_roots.implementation_root),
        )?;
        if context.roots() != &private.private_roots {
            return Err(disclosure_error(
                "choose the installed materials writer for these private roots",
            ));
        }
        let project = project_work::scope(&context)?;
        if project["generation_id"] != json!(generation) {
            return Err(disclosure_error("the private Project generation changed"));
        }
        let choice =
            String::from_utf8(canonicalize_json_value_v1(decision)?).expect("canonical UTF-8");
        let edited =
            crate::project_preferences::edit_disclosure_choice(&self.original, &self.key, &choice)?;
        let before = text::digest(self.original.as_bytes());
        let operation = disclosure_digest(&json!([
            "disclosure_choice",
            project,
            self.key,
            before,
            decision
        ]))?;
        let original = json!({"protocol":NG_PROTOCOL,"schema_version":3,"project_preferences_scope":project,"original_request":{
            "protocol":NG_PROTOCOL,"schema_version":1,"operation_id":operation,"host":host,"path":self.path,"action":"replace","text":edited,"expected_content_sha256":before}});
        write(MaterialsWriteRequestV1::from_json(
            &canonicalize_json_value_v1(&original)?,
        )?)?;
        Ok(())
    }

    fn persist_ordinary(
        self,
        private: &crate::project_preferences::PrivateProject,
        decision: &Value,
        report: Option<&text::SelectedDisclosureText>,
    ) -> Result<(), AppError> {
        use keelume_engine::materials::text_publication_footprint;
        use keelume_model::materials::{HookModeV1, MaterialWriteV1, TextPublicationOwnerV1};
        use keelume_store::text_publication::{
            read_material_path_bytes, stage_text_publication, validate_text_publication,
        };
        private.require_disclosure_author_checkout()?;
        let project = private.check_disclosure_owner()?;
        let choice =
            String::from_utf8(canonicalize_json_value_v1(decision)?).expect("canonical UTF-8");
        let edited =
            crate::project_preferences::edit_disclosure_choice(&self.original, &self.key, &choice)?;
        let before = text::digest(self.original.as_bytes());
        let roots = &private.private_roots;
        let physical =
            keelume_git::PhysicalRoots::observe(&roots.canonical_root, &roots.implementation_root)?;
        let original = canonicalize_json_value_v1(&json!({
            "protocol":NG_PROTOCOL,"schema_version":1,"kind":"ordinary_disclosure_choice","project_id":project,
            "generation_id":private.generation,"private_roots":roots,"key":self.key,"expected_content_sha256":before,"decision":decision
        }))?;
        let request_digest = text::digest(&original);
        let operation = disclosure_digest(&json!(["ordinary_disclosure_choice", request_digest]))?;
        let write = MaterialWriteV1::new(
            operation.clone(),
            self.path.clone(),
            MaterialWriteActionV1::Replace {
                expected_content_sha256: before,
            },
            edited,
        )?;
        let footprint = text_publication_footprint(
            TextPublicationOwnerV1::Materials,
            physical.canonical_root_identity(),
            keelume_git::DurableDirectoryBinding::volume_uuid(
                physical.canonical_root(),
                physical.canonical_root_identity(),
            )?
            .as_deref(),
            &operation,
            &request_digest,
            &self.path,
        )
        .map_err(policy_error)?;
        let guard = CanonicalRootGuard::acquire(
            physical.canonical_root(),
            physical.canonical_root_identity(),
        )?;
        let observed = observe_text_publication(&guard, physical.canonical_root(), &footprint)?;
        let git =
            physical.observe_material_paths(&[MaterialGitReadV1::Path { path: self.path }])?;
        // The ordinary enrollment and explicit consent authorize this exact preferences edit.
        let effect = prepare_material_write(
            HookModeV1::MaterialsTextV1,
            &write,
            &request_digest,
            &MaterialWriteFactsV1 {
                canonical_root_identity: physical.canonical_root_identity(),
                publication: observed.facts().clone(),
                git: git.facts()[0].clone(),
            },
        )
        .map_err(policy_error)?;
        let checked =
            validate_text_publication(effect, &original, write.text().as_bytes(), observed)?;
        let revalidate = || -> Result<(), AppError> {
            private.require_disclosure_author_checkout()?;
            git.revalidate(&physical)?;
            if let Some(report) = report {
                let (_, bytes) = read_material_path_bytes(&guard, &report.path)?;
                if bytes.as_deref().map(text::digest).as_ref() != Some(&report.original) {
                    return Err(disclosure_error(
                        "the source Report changed before the disclosure decision",
                    ));
                }
            }
            Ok(())
        };
        revalidate()?;
        let staged = stage_text_publication(checked)?;
        revalidate().map_err(|e| e.with_write_observation(WriteObservation::MayHaveWritten))?;
        staged.publish(&guard)?;
        Ok(())
    }
}

pub(crate) fn confirmed_public_excerpt(
    private: &crate::project_preferences::PrivateProject,
    generation: &keelume_model::GenerationId,
    relative_path: &keelume_model::RepoRelativePath,
    purpose: &str,
    public: &keelume_git::PhysicalRoots,
    recipient: &str,
) -> Result<CheckedDisclosure, AppError> {
    let selected =
        (public.canonical_root() != private.ordinary_root).then_some((public, recipient));
    let destination = public_excerpt_destination(relative_path, &private.ordinary_root, selected)?;
    checked_disclosure(private, generation, &destination, purpose)
}

pub(crate) fn disclosure(
    private: &crate::project_preferences::PrivateProject,
    generation: &keelume_model::GenerationId,
    request: &Value,
) -> Result<AppOutput, AppError> {
    let action: DisclosureAction =
        serde_json::from_value(request.clone()).map_err(invalid_shape)?;
    match action {
        DisclosureAction::ReadRecipient { selection } => {
            if keelume_model::GenerationId::new(selection.generation_id)? != *generation {
                return Err(disclosure_error("choose the original Project generation"));
            }
            keelume_model::OpaqueLocator::new(selection.purpose.as_str())?;
            let cwd = std::env::current_dir()
                .map_err(|_| disclosure_error("open the intended recipient checkout"))?;
            let receiver = private.delivery_target(&cwd)?;
            if receiver.canonical_root() == private.ordinary_root {
                return Err(disclosure_error("open the named recipient checkout"));
            }
            let checked = confirmed_public_excerpt(
                private,
                generation,
                &keelume_model::RepoRelativePath::new(selection.relative_path)?,
                &selection.purpose,
                &receiver,
                &selection.recipient,
            )?;
            if checked.choice_digest != Sha256Digest::new(selection.choice_digest)? {
                return Err(disclosure_error(
                    "use the current confirmed recipient selection",
                ));
            }
            let guard = private.location_guard()?;
            for (original, expected) in &checked.originals {
                let (_, bytes) =
                    keelume_store::text_publication::read_material_path_bytes(&guard, original)?;
                if bytes.as_deref().map(text::digest).as_ref() != Some(expected) {
                    return Err(disclosure_error(
                        "the confirmed excerpt or its selection changed",
                    ));
                }
            }
            receiver.revalidate()?;
            Ok(AppOutput::new(json!({
                "kind":"recipient_excerpt","recipient":selection.recipient,"purpose":selection.purpose,
                "choice_digest":checked.choice_digest,"excerpt_sha256":text::digest(checked.text.as_bytes()),
                "text":checked.text,"write_authorized":false,"external_delivery":false
            })))
        }
        DisclosureAction::Cancel
        | DisclosureAction::Confirm {
            retain_choice: false,
            ..
        } => Ok(AppOutput::new(
            json!({"kind":"disclosure","state":"pending","delivered":false}),
        )),
        DisclosureAction::Preview {
            destination,
            purpose,
            source,
        } => {
            if !source.ordinary() {
                return Err(disclosure_error(
                    "preview a new disclosure with a Project-bound Report reader",
                ));
            }
            let target = destination.bound(private, &purpose)?;
            private.require_disclosure_author_checkout()?;
            let selected = source.text(private)?;
            let text = &selected.text;
            let prefs = DisclosurePreferences::read(private, generation, &target, &purpose)?;
            let previous = prefs.current_digest()?;
            let preview = disclosure_digest(&json!([
                generation,
                private.private_roots,
                target,
                purpose,
                source,
                text,
                previous
            ]))?;
            Ok(AppOutput::new(
                json!({"kind":"disclosure_preview","text":text,"destination":target,"purpose":purpose,"preview_digest":preview,
                "confirmation":{"kind":"confirm","destination":destination,"purpose":purpose,"source":source,"preview_digest":preview,"previous_choice":previous},
                "required_confirmation_fields":["retain_choice","actor_reference"],"executed":false}),
            ))
        }
        DisclosureAction::Confirm {
            destination,
            purpose,
            source,
            preview_digest,
            previous_choice,
            actor_reference,
            ..
        } => {
            let actor = keelume_model::DeclaredRef::new(actor_reference)?;
            let target = destination.bound(private, &purpose)?;
            private.require_disclosure_author_checkout()?;
            let selected = source.text(private)?;
            let text = &selected.text;
            if text.is_empty() {
                return Err(disclosure_error("no permitted text was selected"));
            }
            let preview = disclosure_digest(&json!([
                generation,
                private.private_roots,
                target,
                purpose,
                source,
                text,
                previous_choice
            ]))?;
            if preview.as_str() != preview_digest {
                return Err(disclosure_error(
                    "review the actual excerpt at its current destination",
                ));
            }
            let decision = json!({"kind":"confirmed","generation_id":generation,"private_roots":private.private_roots,
                "destination":target,"purpose":purpose,"source":source,"text_sha256":self::text::digest(text.as_bytes()),"preview_digest":preview,"actor_reference":actor});
            let digest = disclosure_digest(&decision)?;
            let prefs = DisclosurePreferences::read(private, generation, &target, &purpose)?;
            if prefs.current.as_ref() != Some(&decision) {
                if prefs.current_digest()?.as_ref().map(|d| d.as_str())
                    != previous_choice.as_deref()
                {
                    return Err(disclosure_error("the prior choice changed; preview again"));
                }
                if !source.ordinary() {
                    return Err(disclosure_error(
                        "confirm a new disclosure with a Project-bound Report reader",
                    ));
                }
                prefs.persist_ordinary(private, &decision, Some(&selected))?;
            }
            Ok(AppOutput::new(
                json!({"kind":"disclosure","state":"confirmed","destination":target,"purpose":purpose,"choice_digest":digest,
                "delivery":{"kind":"deliver","destination":destination,"purpose":purpose,"choice_digest":digest},"delivered":false}),
            ))
        }
        DisclosureAction::Revoke {
            destination,
            purpose,
            choice_digest,
            host,
            actor_reference,
        } => {
            let actor = keelume_model::DeclaredRef::new(actor_reference)?;
            private.require_disclosure_author_checkout()?;
            let target = destination.bound(private, &purpose)?;
            let prefs = DisclosurePreferences::read(private, generation, &target, &purpose)?;
            let decision = json!({"kind":"revoked","previous_choice":choice_digest,"actor_reference":actor,"generation_id":generation,"destination":target,"purpose":purpose});
            if prefs.current.as_ref() != Some(&decision) {
                if prefs.current_digest()?.as_ref().map(|d| d.as_str())
                    != Some(choice_digest.as_str())
                {
                    return Err(disclosure_error("choose the current disclosure to revoke"));
                }
                let current = prefs
                    .current
                    .as_ref()
                    .ok_or_else(|| disclosure_error("choose the confirmed disclosure to revoke"))?;
                if current["kind"] != "confirmed" {
                    return Err(disclosure_error(
                        "choose the confirmed disclosure to revoke",
                    ));
                }
                let source: DisclosureSource =
                    serde_json::from_value(current["source"].clone()).map_err(invalid_shape)?;
                if source.ordinary() {
                    if host.is_some() || current["actor_reference"] != json!(actor) {
                        return Err(disclosure_error(
                            "revoke from the original ordinary author and checkout",
                        ));
                    }
                    prefs.persist_ordinary(private, &decision, None)?;
                } else {
                    let host = host.ok_or_else(|| {
                        disclosure_error("choose the original installed materials writer")
                    })?;
                    prefs.persist_installed(private, host, generation, &decision)?;
                }
            }
            Ok(AppOutput::new(
                json!({"kind":"disclosure","state":"revoked","delivered":false}),
            ))
        }
        DisclosureAction::Deliver {
            destination,
            purpose,
            choice_digest,
            ..
        } => {
            let target = destination.bound(private, &purpose)?;
            checked_recipient_text(private, generation, &target, &purpose, &choice_digest)?;
            match destination {
                DisclosureDestination::Public {
                    relative_path,
                    checkout,
                } => {
                    let mut output = json!({"kind":"public_disclosure","state":"confirmed",
                        "relative_path":relative_path,"purpose":purpose,"next_action":"deliver_public_excerpt","delivered":false});
                    if let Some(checkout) = checkout {
                        output["next_requests"]["read"] = json!({"protocol":NG_PROTOCOL,"schema_version":3,
                            "recipient_excerpt":{"generation_id":generation,"relative_path":relative_path,
                            "recipient":checkout.recipient,"purpose":purpose,"choice_digest":choice_digest}});
                        output["next_request_commands"]["read"] = json!(["materials", "read"]);
                        output["next_request_roots"]["read"] =
                            json!({"project_root":private.ordinary_root});
                        output["read_working_directory"] = json!(checkout.delivery_root);
                    }
                    Ok(AppOutput::new(output))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
