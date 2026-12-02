//! Project-wide read use cases. Status uses a finalized current ReadView;
//! validation qualifies the connected current owners at one acquired cut.
mod source_delivery;
use crate::assessment_method;
use crate::materials::text::material_workspace_digest;
use crate::project_preferences::{
    PrivateProject, checked_private_project, privacy_error, private_directory_identity,
};
use keelume_store::{Store, StoreRoot};
use serde_json::{Value, json};

use crate::{AppOutput, OpenRequest, binding, error::AppError};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivacyRequest {
    protocol: String,
    schema_version: u64,
    action: PrivacyAction,
}

#[derive(serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum PrivacyAction {
    Open,
    Disclosure {
        request: Value,
    },
    SourceDelivery {
        request: source_delivery::Action,
    },
    RecoverStorage {
        records: Vec<PrivateOriginalMove>,
    },
    Interpret {
        request: InterpretationRequest,
    },
    ReadInterpretation {
        confirmation_digest: String,
    },
    WriteOperation {
        retain: bool,
        request: Value,
    },
    ReadOperation {
        request: Value,
    },
    Save {
        observations: Value,
        declaration: PrivateDeclaration,
        interpretation: Option<InterpretationRequest>,
        retain: bool,
    },
    ReadSave {
        operation_id: String,
    },
    Enroll {
        private_canonical_root: std::path::PathBuf,
        private_implementation_root: std::path::PathBuf,
        retain: bool,
        #[serde(default)]
        bootstrap: Option<Value>,
        #[serde(default)]
        private_evidence_roots: Option<Vec<std::path::PathBuf>>,
    },
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateOriginalMove {
    kind: String,
    id: String,
    raw_sha256: String,
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct PrivateDeclaration {
    actor_reference: String,
    subject: String,
    source: String,
    restrictions: String,
    text: String,
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct EnglishDecision {
    clause: String,
    version: String,
    subject: String,
    owner_reference: String,
    english: String,
    reason: String,
    limits: String,
    verification: String,
    retention_scope: String,
}

#[derive(serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum MeaningSource {
    Confirm {
        original: String,
        confirmed_by: String,
        confirmation: String,
    },
    Reuse {
        confirmation_digest: String,
    },
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct InterpretationRequest {
    decision: EnglishDecision,
    retain_original: bool,
    retain_confirmation: bool,
    source: MeaningSource,
}

impl InterpretationRequest {
    fn pending(&self) -> Option<AppOutput> {
        let reason = if !self.retain_original {
            "original_retention_declined"
        } else if !self.retain_confirmation {
            "confirmation_retention_declined"
        } else {
            return None;
        };
        Some(AppOutput::new(
            json!({"state":"pending","reason":reason,"delivered":false}),
        ))
    }
}

fn read_interpretation(
    private: &PrivateProject,
    id: &keelume_model::Sha256Digest,
) -> Result<Value, AppError> {
    let bytes = keelume_store::text_publication::private_operation_material(
        &private.private_roots.canonical_root,
        &private.git_directory,
        &private.generation,
        "interpretation",
        id,
        None,
    )?
    .ok_or_else(|| privacy_error("the selected private confirmation is missing"))?;
    let record = keelume_model::canonical::parse_json_strict(&bytes)?;
    if crate::materials::text::digest(&bytes) != *id
        || record["generation_id"] != json!(private.generation)
    {
        return Err(privacy_error(
            "the selected confirmation differs from its fixed original",
        ));
    }
    Ok(record)
}

// Retention and interpretation apply at this bound private owner. Source and
// Report delivery each retain their own audience and publication decisions.
fn resolve_interpretation(
    private: &PrivateProject,
    request: &InterpretationRequest,
    declaration: Option<&PrivateDeclaration>,
) -> Result<keelume_model::Sha256Digest, AppError> {
    let decision = &request.decision;
    let fields = [
        &decision.clause,
        &decision.version,
        &decision.subject,
        &decision.english,
        &decision.reason,
        &decision.limits,
        &decision.verification,
        &decision.retention_scope,
    ];
    if fields.iter().any(|v| v.trim().is_empty()) {
        return Err(privacy_error(
            "supply the exact clause, version, subject, meaning, reason, limits, verification and retention scope",
        ));
    }
    keelume_model::DeclaredRef::new(&decision.owner_reference)?;
    let (id, record) = match &request.source {
        MeaningSource::Confirm {
            original,
            confirmed_by,
            confirmation,
        } => {
            if original.trim().is_empty()
                || confirmation.trim().is_empty()
                || confirmed_by != &decision.owner_reference
            {
                return Err(privacy_error(
                    "the designated decision owner must confirm this original, meaning and version",
                ));
            }
            let record = json!({"schema_version":1,"generation_id":private.generation,"decision":decision,
                "original":original,"confirmed_by":confirmed_by,"confirmation":confirmation});
            let bytes = keelume_model::canonical::canonicalize_json_value_v1(&record)?;
            (crate::materials::text::digest(&bytes), record)
        }
        MeaningSource::Reuse {
            confirmation_digest,
        } => {
            let confirmation_digest = keelume_model::Sha256Digest::new(confirmation_digest)?;
            let record = read_interpretation(private, &confirmation_digest)?;
            if record["decision"] != json!(decision) {
                return Err(privacy_error(
                    "this private confirmation does not cover the selected clause, meaning, version or scope",
                ));
            }
            (confirmation_digest, record)
        }
    };
    if declaration.is_some_and(|d| d.subject != decision.subject || record["original"] != d.text) {
        return Err(privacy_error(
            "the private Save declaration differs from the original or subject of the interpretation",
        ));
    }
    if matches!(request.source, MeaningSource::Confirm { .. }) {
        let bytes = keelume_model::canonical::canonicalize_json_value_v1(&record)?;
        keelume_store::text_publication::private_operation_material(
            &private.private_roots.canonical_root,
            &private.git_directory,
            &private.generation,
            "interpretation",
            &id,
            Some(&bytes),
        )?;
    }
    Ok(id)
}

fn record_private_save(
    private: &PrivateProject,
    generation: &keelume_model::GenerationId,
    observations: &Value,
    declaration: &PrivateDeclaration,
    interpretation: Option<&InterpretationRequest>,
    retain: bool,
) -> Result<AppOutput, AppError> {
    if !retain {
        return Ok(AppOutput::new(
            json!({"state":"pending","reason":"private_retention_declined"}),
        ));
    }
    if let Some(pending) = interpretation.and_then(InterpretationRequest::pending) {
        return Ok(pending);
    }
    let original = observations
        .get("request")
        .ok_or_else(|| privacy_error("supply the original prepared Save observation"))?;
    let decoded = keelume_engine::attempt::live::save::request::AttemptSaveRequestV1::from_json(
        &keelume_model::canonical::canonicalize_json_value_v1(original)?,
    )?;
    if decoded.proposal().generation_id() != generation
        || [
            &declaration.actor_reference,
            &declaration.subject,
            &declaration.source,
            &declaration.restrictions,
            &declaration.text,
        ]
        .iter()
        .any(|field| field.trim().is_empty())
    {
        return Err(privacy_error(
            "a retained private declaration needs its actor, subject, source, restrictions and exact text",
        ));
    }
    let prior = keelume_store::text_publication::private_operation_material(
        &private.private_roots.canonical_root,
        &private.git_directory,
        generation,
        "save",
        decoded.operation_id(),
        None,
    )?;
    let delivery_choice = match prior {
        Some(bytes) => {
            keelume_model::canonical::parse_json_strict(&bytes)?["automatic_source_choice"]
                .as_str()
                .map(keelume_model::Sha256Digest::new)
                .transpose()?
        }
        None => source_delivery::default_choice(private)?,
    };
    let mut record = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"generation_id":generation,
        "operation_id":decoded.operation_id(),"original_request":original,"declaration":declaration});
    if let Some(interpretation) = interpretation {
        record["confirmation_digest"] = json!(resolve_interpretation(
            private,
            interpretation,
            Some(declaration)
        )?);
    }
    if let Some(id) = &delivery_choice {
        record["automatic_source_choice"] = json!(id);
    }
    let bytes = keelume_model::canonical::canonicalize_json_value_v1(&record)?;
    keelume_store::text_publication::private_operation_material(
        &private.private_roots.canonical_root,
        &private.git_directory,
        generation,
        "save",
        decoded.operation_id(),
        Some(&bytes),
    )?;
    let saved = crate::attempt::mutation::execute_current_json(
        private.private_roots.clone(),
        "save",
        &keelume_model::canonical::canonicalize_json_value_v1(observations)?,
    )?;
    Ok(AppOutput::new(
        json!({"private_save":saved,"read_binding":{"kind":"read_save","operation_id":decoded.operation_id()},"public_delivery":source_delivery::deliver_saved_paths(private,generation,delivery_choice.as_ref(),&decoded)}),
    ))
}

/// Use the named private Project's ordinary owners and operation identity.
fn write_private_operation(roots: OpenRequest, request: &Value) -> Result<AppOutput, AppError> {
    use crate::planning::api::{PlanningActionV1, PlanningRequestV1};
    let bytes = keelume_model::canonical::canonicalize_json_value_v1(request)?;
    let action = match request["route"].as_str() {
        Some("issue_record") => PlanningActionV1::IssueRecord,
        Some("issue_change") => PlanningActionV1::IssueChange,
        Some("plan_approve") => PlanningActionV1::Approve,
        Some("plan_select") => PlanningActionV1::Select,
        Some("plan_review_record") => PlanningActionV1::ReviewRecord,
        Some("plan_review_correct") => PlanningActionV1::ReviewCorrect,
        Some("work_package_approve") => {
            return crate::work_package_spec::live::execute_json(roots, "approve", &bytes);
        }
        Some("work_package_review_record") => {
            return crate::work_package_spec::live::execute_json(roots, "review-record", &bytes);
        }
        Some("work_package_review_correct") => {
            return crate::work_package_spec::live::execute_json(roots, "review-correct", &bytes);
        }
        _ => {
            return Err(privacy_error(
                "choose a prepared Issue, Plan or WorkPackage decision or review writer",
            ));
        }
    };
    crate::planning::api::execute(roots, PlanningRequestV1::from_json_v1(action, &bytes)?)
}

fn save_private_genesis(
    roots: &OpenRequest,
    generation: &keelume_model::GenerationId,
) -> Result<keelume_model::GitCommitId, AppError> {
    use keelume_git::RevalidationMode;
    use keelume_model::RepoRelativePath;
    let source = crate::planning::service::CurrentPlanSourceV2::open(roots)?;
    let authority = &source.authority;
    let binding = authority.binding();
    let base = binding.base_commit.clone();
    let (_writer, _) = source.store.acquire_current_writer_with_source_v2(
        source.view.source.profile(),
        Some(&source.view.source),
    )?;
    source.ensure_current()?;
    let universe = authority.scan_path_universe(RevalidationMode::PinnedHead)?;
    let facts = crate::attempt::git_probe::observe_current_canonical_content(
        &source.store,
        &source.view.source,
        source.view.initialized()?,
        authority,
        &universe,
        &base,
        &[],
    )?;
    if keelume_engine::attempt::workspace::validate_saved_generation_baseline(
        generation, binding, &facts,
    )
    .is_ok()
    {
        return Ok(base);
    }
    if source.store.generation_id() != generation
        || source.view.source.cut().last_sequence != 1
        || roots.canonical_root != roots.implementation_root
        || facts.paths.values().any(|p| p.head.is_some())
    {
        return Err(privacy_error(
            "the existing private Git baseline requires its original recovery; only an initial unsaved genesis can be recorded here",
        ));
    }
    let mut paths: Vec<_> = facts
        .paths
        .into_iter()
        .filter_map(|(path, facts)| facts.live.filter(|v| v.content.is_some()).map(|_| path))
        .collect();
    if !paths.iter().any(|p| p.as_str() == ".keelume/project.md") {
        return Err(privacy_error(
            "private genesis has no checked live declaration",
        ));
    }
    paths.push(RepoRelativePath::new(".keelume/.gitignore")?);
    paths.push(RepoRelativePath::new(
        ".keelume/materials/work/project-privacy/association.md",
    )?);
    paths.push(RepoRelativePath::new(
        ".keelume/materials/preferences.toml",
    )?);
    source.ensure_current()?;
    let commit = authority.save_private_genesis_paths(&paths)?;
    source.view.check(&source.store)?;
    crate::attempt::acquire_saved_generation_baseline(roots.clone(), generation, commit.clone())?;
    Ok(commit)
}

fn recover_storage(
    project: &PrivateProject,
    generation: &keelume_model::GenerationId,
    records: &[PrivateOriginalMove],
) -> Result<AppOutput, AppError> {
    use keelume_model::{RepoRelativePath, Sha256Digest};
    let roots = &project.private_roots;
    let physical =
        keelume_git::PhysicalRoots::observe(&roots.canonical_root, &roots.implementation_root)?;
    let guard = keelume_store::lock::CanonicalRootGuard::acquire(
        physical.canonical_root(),
        physical.canonical_root_identity(),
    )?;
    let mut results = Vec::new();
    for item in records {
        let id = Sha256Digest::new(&item.id)?;
        let expected = Sha256Digest::new(&item.raw_sha256)?;
        let class = match item.kind.as_str() {
            "save" => "saves",
            "source_choice" => "source-choices",
            _ => {
                return Err(privacy_error(
                    "select an earlier Save or source choice for relocation",
                ));
            }
        };
        let raw = keelume_store::text_publication::private_operation_material(
            physical.canonical_root(),
            physical.canonical_git_dir(),
            generation,
            &item.kind,
            &id,
            None,
        )?
        .ok_or_else(|| privacy_error("the selected private original is missing"))?;
        let original = keelume_model::canonical::parse_json_strict(&raw)?;
        if crate::materials::text::digest(&raw) != expected
            || original["generation_id"] != json!(generation)
            || (item.kind == "save" && original["operation_id"] != json!(id))
            || (item.kind == "source_choice" && crate::materials::text::digest(&raw) != id)
        {
            return Err(privacy_error(
                "the original is not the declared private generation and operation",
            ));
        }
        let path = RepoRelativePath::new(format!(
            ".keelume-local/privacy/{class}/{}.json",
            &id.as_str()[7..]
        ))?;
        physical.require_untracked_original(&path)?;
        results.push(
            keelume_store::text_publication::recover_private_operation_location(
                &guard,
                physical.canonical_git_dir(),
                generation,
                &item.kind,
                &id,
                &expected,
            )?,
        );
    }
    physical.revalidate()?;
    Ok(AppOutput::new(
        json!({"state":"recovered","records":results}),
    ))
}

fn observe_association(
    public: &keelume_git::PhysicalRoots,
    location: &keelume_git::PhysicalRoots,
    private: &OpenRequest,
    prior: Option<&Value>,
) -> Result<Value, AppError> {
    let version = match prior {
        None => 2,
        Some(record) => record["schema_version"]
            .as_u64()
            .ok_or_else(|| privacy_error("unsupported private association version"))?,
    };
    match version {
        2 => {
            if let (Some(source), Some(protected)) =
                (public.durable_binding()?, location.durable_binding()?)
            {
                return Ok(
                    json!({"schema_version":2,"source_root":public.canonical_root(),"source_binding":source,
                    "private_roots":private,"private_binding":protected}),
                );
            }
            if prior.is_some() {
                return Err(privacy_error(
                    "the enrolled durable directory identities are unavailable",
                ));
            }
        }
        1 => {}
        _ => return Err(privacy_error("unsupported private association version")),
    }
    Ok(json!({
        "schema_version":1,"source_root":public.canonical_root(),"source_identity":public.canonical_root_identity(),
        "source_repository":public.repository(),"private_roots":private,"private_repository":location.repository(),
        "private_canonical_identity":location.canonical_root_identity(),"private_implementation_identity":location.implementation_root_identity()
    }))
}

#[cfg(test)]
#[test]
fn private_binding_preserves_legacy_mount_checks_and_rejects_a_different_volume() {
    use std::{fs, os::unix::fs::PermissionsExt};

    let fixture = tempfile::tempdir().unwrap();
    let base = fixture.path().canonicalize().unwrap();
    let ordinary = base.join("ordinary");
    let private = base.join("private");
    for dir in [&ordinary, &private] {
        let init = std::process::Command::new("git")
            .args(["init", "--quiet"])
            .arg(dir)
            .output()
            .unwrap();
        assert!(init.status.success(), "{}", String::from_utf8_lossy(&init.stderr));
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let public = keelume_git::PhysicalRoots::observe(&ordinary, &ordinary).unwrap();
    let physical = keelume_git::PhysicalRoots::observe(&private, &private).unwrap();
    let roots = OpenRequest {
        canonical_root: private.clone(),
        implementation_root: private.clone(),
    };
    let generation =
        keelume_model::GenerationId::new(format!("sha256:{}", "7".repeat(64))).unwrap();
    let legacy_version = json!({"schema_version":1});
    let mut legacy =
        observe_association(&public, &physical, &roots, Some(&legacy_version)).unwrap();
    legacy["generation_id"] = json!(generation);
    assert!(checked_private_project(&private, &generation, &legacy).is_ok());
    legacy["private_canonical_identity"]["device"] =
        json!(physical.canonical_root_identity().device ^ 1);
    assert!(checked_private_project(&private, &generation, &legacy).is_err());

    let mut current = observe_association(&public, &physical, &roots, None).unwrap();
    current["generation_id"] = json!(generation);
    assert!(checked_private_project(&private, &generation, &current).is_ok());
    if current["schema_version"] == 2 {
        // Keep every path and inode the same, change only the volume carried by the original.
        current["private_binding"]["common_dir"]["volume_uuid"] =
            json!("00000000-0000-0000-0000-000000000000");
    } else {
        assert_eq!(current["schema_version"], 1);
        current["private_implementation_identity"]["inode"] =
            json!(physical.implementation_root_identity().inode ^ 1);
    }
    assert!(checked_private_project(&private, &generation, &current).is_err());
}

/// Ordinary checkout entry. Only the private association is discoverable here.
/// Other operations retain their normal private root selectors and owners.
pub fn privacy(ordinary: OpenRequest, bytes: &[u8]) -> Result<AppOutput, AppError> {
    use keelume_git::PhysicalRoots;
    use keelume_model::canonical::{canonicalize_json_value_v1, parse_json_strict};
    use keelume_store::text_publication::private_project_binding;
    use std::path::PathBuf;

    let input: PrivacyRequest = serde_json::from_value(parse_json_strict(bytes)?)
        .map_err(|e| AppError::cli("invalid_request", e.to_string()))?;
    if input.protocol != keelume_model::NG_PROTOCOL || input.schema_version != 1 {
        return Err(privacy_error(
            "unsupported Project privacy protocol or schema",
        ));
    }
    if matches!(
        input.action,
        PrivacyAction::Enroll { retain: false, .. }
            | PrivacyAction::WriteOperation { retain: false, .. }
    ) {
        return Ok(AppOutput::new(
            json!({"kind":"private_project","state":"pending","reason":"private_retention_declined"}),
        ));
    }
    if ordinary.canonical_root != ordinary.implementation_root {
        return Err(privacy_error(
            "enter through the single ordinary delivery checkout",
        ));
    }
    let public = PhysicalRoots::observe(&ordinary.canonical_root, &ordinary.implementation_root)?;
    let (base, account_default) = match std::env::var_os("XDG_STATE_HOME") {
        Some(path) if !path.is_empty() => (PathBuf::from(path), false),
        _ => (
            std::env::home_dir().ok_or_else(|| {
                privacy_error("set XDG_STATE_HOME to the chosen private state directory")
            })?,
            true,
        ),
    };
    if !base.is_absolute()
        || std::fs::canonicalize(&base)
            .map_err(|e| AppError::io("project_privacy_state", &base, e))?
            != base
    {
        return Err(privacy_error(
            "choose an existing physical, absolute private account state base",
        ));
    }
    let association_directory = base.join(if account_default {
        ".local/state/keelume/private-projects"
    } else {
        "keelume/private-projects"
    });
    if !public.is_disjoint_delivery_path(&association_directory) {
        return Err(privacy_error(
            "the account association directory must be outside the delivery checkout",
        ));
    }
    let key =
        crate::materials::text::digest(public.canonical_root().as_os_str().as_encoded_bytes());
    let original = private_project_binding(&base, account_default, &key, None)?
        .map(|raw| parse_json_strict(&raw))
        .transpose()?;
    let mut operation = None;
    let (private, bootstrap, selected_evidence, enroll) = match input.action {
        action @ (PrivacyAction::Open
        | PrivacyAction::RecoverStorage { .. }
        | PrivacyAction::SourceDelivery { .. }
        | PrivacyAction::Interpret { .. }
        | PrivacyAction::ReadInterpretation { .. }
        | PrivacyAction::WriteOperation { .. }
        | PrivacyAction::ReadOperation { .. }
        | PrivacyAction::Disclosure { .. }
        | PrivacyAction::Save { .. }
        | PrivacyAction::ReadSave { .. }) => {
            operation = Some(action);
            let Some(record) = &original else {
                return Ok(AppOutput::new(
                    json!({"kind":"private_project","state":"not_enrolled"}),
                ));
            };
            let roots = serde_json::from_value(record["private_roots"].clone())
                .map_err(|_| privacy_error("private association has invalid roots"))?;
            (roots, None, None, false)
        }
        PrivacyAction::Enroll {
            private_canonical_root,
            private_implementation_root,
            bootstrap,
            private_evidence_roots,
            ..
        } => {
            let private = OpenRequest {
                canonical_root: private_canonical_root,
                implementation_root: private_implementation_root,
            };
            if original
                .as_ref()
                .is_some_and(|record| record["private_roots"] != json!(private))
            {
                return Err(privacy_error(
                    "this checkout already has a different private association",
                ));
            }
            (private, bootstrap, private_evidence_roots, true)
        }
    };
    let private_roots = [&private.canonical_root, &private.implementation_root];
    if private_roots.iter().any(|path| {
        !path.is_absolute()
            || !public.is_disjoint_delivery_path(path)
            || association_directory.starts_with(path)
            || path.starts_with(&association_directory)
    }) {
        return Err(privacy_error(
            "the private roots must be absolute, independent locations outside the delivery checkout",
        ));
    }
    let bootstrap = bootstrap
        .as_ref()
        .map(|input| {
            crate::project_bootstrap::BootstrapRequest::from_json(&canonicalize_json_value_v1(
                input,
            )?)
        })
        .transpose()?;
    if bootstrap.is_some()
        && original.is_none()
        && private.canonical_root == private.implementation_root
    {
        public.prepare_private_bootstrap(&private.canonical_root)?;
    }
    let location = PhysicalRoots::observe(&private.canonical_root, &private.implementation_root)?;
    location.require_separate_delivery(&public)?;
    for root in [location.canonical_root(), location.implementation_root()] {
        let directory = std::fs::File::open(root)
            .map_err(|e| AppError::io("private_project_directory", root, e))?;
        keelume_store::text_publication::verify_private_directory(&directory, root)?;
    }
    let reverse =
        keelume_store::text_publication::private_canonical_binding(&private.canonical_root, None)?
            .map(|raw| parse_json_strict(&raw))
            .transpose()?;
    if !enroll && reverse.is_none() {
        return Err(privacy_error(
            "the private association is missing; inspect its original and re-enroll the same verified generation",
        ));
    }
    let mut observed = observe_association(
        &public,
        &location,
        &private,
        original.as_ref().or(reverse.as_ref()),
    )?;
    if let Some(choices) = selected_evidence {
        let mut selected = std::collections::BTreeMap::new();
        for path in choices {
            if !public.is_disjoint_delivery_path(&path)
                || [&private.canonical_root, &private.implementation_root]
                    .iter()
                    .any(|root| path.starts_with(root) || root.starts_with(&path))
            {
                return Err(privacy_error(
                    "select an independent private external Evidence directory",
                ));
            }
            selected.insert(
                path.clone(),
                json!({"path":path,"identity":private_directory_identity(&path)?}),
            );
        }
        if !selected.is_empty() {
            observed["private_evidence_roots"] = json!(selected.into_values().collect::<Vec<_>>());
        }
    } else if let Some(choices) = original
        .as_ref()
        .or(reverse.as_ref())
        .and_then(|prior| prior.get("private_evidence_roots"))
    {
        observed["private_evidence_roots"] = choices.clone();
    }
    if reverse.as_ref().is_some_and(|prior| {
        observed
            .as_object()
            .expect("object")
            .iter()
            .any(|(key, value)| prior.get(key) != Some(value))
            || prior.get("private_evidence_roots") != observed.get("private_evidence_roots")
    }) {
        return Err(privacy_error(
            "the private generation already has a different enrollment",
        ));
    }
    if original.as_ref().is_some_and(|record| {
        observed
            .as_object()
            .expect("object")
            .iter()
            .any(|(key, value)| record.get(key) != Some(value))
    }) {
        return Err(privacy_error(
            "the original private association no longer matches these physical checkouts",
        ));
    }
    let bootstrap_receipt = bootstrap
        .map(|request| crate::project_bootstrap::initialize(private.clone(), request))
        .transpose()?;
    let status = crate::project_bootstrap::status(private.clone())?;
    let state = status.as_json();
    if state["state"] != "initialized" {
        return Err(privacy_error(
            "the selected private Project has not completed genesis",
        ));
    }
    let mut record = observed;
    let project = state["project"]["id"]
        .as_str()
        .ok_or_else(|| privacy_error("private status omitted its Project ID"))?;
    let generation = state["generation_id"]
        .as_str()
        .ok_or_else(|| privacy_error("private status omitted its generation ID"))?;
    record["project_id"] = json!(keelume_model::ProjectId::new(project)?);
    let generation = keelume_model::GenerationId::new(generation)?;
    record["generation_id"] = json!(generation);
    let mut genesis_commit = None;
    if original.as_ref().is_some_and(|prior| prior != &record) {
        return Err(privacy_error("the recorded private generation has changed"));
    }
    location.require_separate_delivery(&public)?;
    if enroll {
        let owner = checked_private_project(&private.canonical_root, &generation, &record)?;
        owner.reserve_account_location(&association_directory)?;
        keelume_store::text_publication::private_canonical_binding(
            &private.canonical_root,
            Some(&canonicalize_json_value_v1(&record)?),
        )?;
        if bootstrap_receipt.is_some() {
            genesis_commit = Some(save_private_genesis(&private, &generation)?);
        }
        private_project_binding(
            &base,
            account_default,
            &key,
            Some(&canonicalize_json_value_v1(&record)?),
        )?;
    }
    if let Some(action) = operation {
        let mut project = checked_private_project(&private.canonical_root, &generation, &record)?;
        project.account = Some(crate::project_preferences::PrivateAccountAssociation {
            ordinary: public.clone(),
            private: location.clone(),
            directory: association_directory.clone(),
            state_base: base.clone(),
            account_default,
            checkout_key: key.clone(),
            project_id: keelume_model::ProjectId::new(
                record["project_id"].as_str().expect("checked Project ID"),
            )?,
            original_digest: crate::materials::text::digest(&canonicalize_json_value_v1(&record)?),
        });
        match action {
            PrivacyAction::Interpret { request } => {
                if let Some(pending) = request.pending() {
                    return Ok(pending);
                }
                let id = resolve_interpretation(&project, &request, None)?;
                return Ok(AppOutput::new(
                    json!({"state":"confirmed","confirmation_digest":id,
                    "read_binding":{"kind":"read_interpretation","confirmation_digest":id},"delivered":false}),
                ));
            }
            PrivacyAction::ReadInterpretation {
                confirmation_digest,
            } => {
                return Ok(AppOutput::new(read_interpretation(
                    &project,
                    &keelume_model::Sha256Digest::new(confirmation_digest)?,
                )?));
            }
            PrivacyAction::WriteOperation { request, .. } => {
                return write_private_operation(private, &request);
            }
            PrivacyAction::ReadOperation { request } => {
                return crate::planning::api::query_operation_json(
                    private,
                    &canonicalize_json_value_v1(&request)?,
                );
            }
            PrivacyAction::RecoverStorage { records } => {
                return recover_storage(&project, &generation, &records);
            }
            PrivacyAction::SourceDelivery { request } => {
                return source_delivery::run(&project, &generation, request);
            }
            PrivacyAction::Disclosure { request } => {
                return crate::materials::disclosure(&project, &generation, &request);
            }
            PrivacyAction::Save {
                observations,
                declaration,
                interpretation,
                retain,
            } => {
                return record_private_save(
                    &project,
                    &generation,
                    &observations,
                    &declaration,
                    interpretation.as_ref(),
                    retain,
                );
            }
            PrivacyAction::ReadSave { operation_id } => {
                return crate::attempt::mutation::read_private_save(
                    &project,
                    &generation,
                    &keelume_model::Sha256Digest::new(operation_id)?,
                );
            }
            PrivacyAction::Open => {}
            PrivacyAction::Enroll { .. } => unreachable!("enrollment has its own writer"),
        }
    }
    let executable = std::env::current_exe().map_err(|e| privacy_error(&e.to_string()))?;
    Ok(AppOutput::new(json!({
        "kind":"private_project","state":"enrolled","project_id":record["project_id"],"generation_id":record["generation_id"],
        "association_path":association_directory.join(format!("{}.json",&key.as_str()[7..])),
        "private_roots":private,"private_status_invocation":{"program":executable,"argv":["--json","--project-root",private.canonical_root,"--implementation-root",private.implementation_root,"status","project"]},
        "bootstrap_receipt":bootstrap_receipt,"private_genesis_commit":genesis_commit,"write_authorized":false
    })))
}

fn require_same_material_checkout(
    physical: &keelume_git::PhysicalRoots,
    caller: &keelume_git::PhysicalRoots,
) -> Result<(), AppError> {
    if physical.canonical_root_identity() != caller.canonical_root_identity()
        || physical.implementation_root_identity() != caller.implementation_root_identity()
        || physical.canonical_git_dir_identity() != caller.canonical_git_dir_identity()
        || physical.implementation_git_dir_identity() != caller.implementation_git_dir_identity()
        || physical.repository().common_dir_identity != caller.repository().common_dir_identity
    {
        return Err(AppError::cli(
            "materials_workspace_mismatch",
            "the selected checkout differs from the current owner association",
        ));
    }
    Ok(())
}

pub(crate) fn check_material_owner(
    ordinary: &OpenRequest,
    selected: &OpenRequest,
    project: &keelume_model::ProjectId,
    generation: &keelume_model::GenerationId,
) -> Result<(OpenRequest, keelume_git::PhysicalRoots), AppError> {
    let owner = privacy(
        ordinary.clone(),
        br#"{"protocol":"keelume/1","schema_version":1,"action":{"kind":"open"}}"#,
    )?;
    let owner = owner.as_json();
    if owner["state"] != "enrolled" {
        return Err(AppError::cli(
            "materials_owner_unavailable",
            "the local account has no current Project owner association",
        ));
    }
    if owner["project_id"] != json!(project) || owner["generation_id"] != json!(generation) {
        return Err(AppError::cli(
            "materials_project_mismatch",
            "the selected Project or generation differs from the current owner association",
        ));
    }
    let enrolled: OpenRequest = serde_json::from_value(owner["private_roots"].clone())
        .map_err(|_| privacy_error("the private association has invalid material roots"))?;
    let physical = keelume_git::PhysicalRoots::observe(
        &enrolled.canonical_root,
        &enrolled.implementation_root,
    )?;
    if selected != &enrolled {
        let caller = keelume_git::PhysicalRoots::observe(
            &selected.canonical_root,
            &selected.implementation_root,
        )?;
        require_same_material_checkout(&physical, &caller)?;
    }
    Ok((enrolled, physical))
}

/// A material effect requires both the actual Project owner association and
/// a current, bounded local permission for its author, path and action.
pub(crate) struct LocalMaterialGrant {
    ordinary: OpenRequest,
    selected: OpenRequest,
    enrolled: OpenRequest,
    project: keelume_model::ProjectId,
    generation: keelume_model::GenerationId,
    scope: crate::project_preferences::MaterialGrantScope,
}

impl LocalMaterialGrant {
    pub(crate) fn acquire(
        ordinary: &OpenRequest,
        selected: &OpenRequest,
        project: &keelume_model::ProjectId,
        generation: &keelume_model::GenerationId,
        applicant: &keelume_model::DeclaredRef,
        decision: &keelume_model::Sha256Digest,
        write: &keelume_model::materials::MaterialWriteV1,
    ) -> Result<Self, AppError> {
        let (enrolled, checked) = check_material_owner(ordinary, selected, project, generation)?;
        let scope = crate::project_preferences::MaterialGrantScope::acquire(
            &enrolled, project, generation, applicant, decision, write,
        )?;
        require_same_material_checkout(&checked, scope.physical_roots())?;
        Ok(Self {
            ordinary: ordinary.clone(),
            selected: selected.clone(),
            enrolled,
            project: project.clone(),
            generation: generation.clone(),
            scope,
        })
    }

    pub(crate) fn physical_roots(&self) -> &keelume_git::PhysicalRoots {
        self.scope.physical_roots()
    }

    pub(crate) fn revalidate(&self) -> Result<(), AppError> {
        let (_, checked) = check_material_owner(
            &self.ordinary,
            &self.selected,
            &self.project,
            &self.generation,
        )?;
        require_same_material_checkout(&checked, self.scope.physical_roots())?;
        self.scope.revalidate()
    }
}

pub fn material_permission(selected: OpenRequest, bytes: &[u8]) -> Result<AppOutput, AppError> {
    let command = crate::project_preferences::MaterialPermissionCommand::parse(bytes)?;
    let (enrolled, checked) = check_material_owner(
        &command.ordinary,
        &selected,
        &command.project,
        &command.generation,
    )?;
    let transaction = command.lock(&enrolled)?;
    let choice = &transaction.command;
    let (_, latest) = check_material_owner(
        &choice.ordinary,
        &selected,
        &choice.project,
        &choice.generation,
    )?;
    require_same_material_checkout(&checked, &latest)?;
    transaction.execute()
}

pub fn read_material(roots: OpenRequest, bytes: &[u8]) -> Result<AppOutput, AppError> {
    use crate::materials::text::{self, ProjectMaterialRead};
    use keelume_model::{GenerationId, NG_PROTOCOL, ProjectId, RepoRelativePath, Sha256Digest};

    let mut request = ProjectMaterialRead::from_json(bytes)?;
    let project_id = ProjectId::new(request.project_id.clone())?;
    let generation_id = GenerationId::new(request.generation_id.clone())?;
    let path = RepoRelativePath::new(request.path.clone())?;
    let expected = request
        .expected_content_sha256
        .as_deref()
        .map(Sha256Digest::new)
        .transpose()?;
    let ordinary = request.ordinary_roots();
    let (enrolled, physical) =
        check_material_owner(&ordinary, &roots, &project_id, &generation_id)?;
    // The returned owner reader can select a Report only from its enrolled checkout.
    // Import preparation can return the same full text and uses this same boundary.
    let public = keelume_git::PhysicalRoots::observe(
        &ordinary.canonical_root,
        &ordinary.implementation_root,
    )?;
    let caller = crate::project_preferences::material_caller_directory()?;
    if ![
        public.canonical_root_identity(),
        physical.canonical_root_identity(),
        physical.implementation_root_identity(),
    ]
    .contains(&caller)
    {
        return Err(AppError::cli(
            "materials_workspace_mismatch",
            "open the enrolled ordinary or private checkout to read the complete material",
        ));
    }
    let workspace = material_workspace_digest(&enrolled, &physical)?;
    if let Some(expected) = &request.expected_workspace_sha256
        && Sha256Digest::new(expected.clone())? != workspace
    {
        return Err(AppError::cli(
            "materials_workspace_mismatch",
            "the bound physical checkout identity has changed",
        ));
    }
    let (kind, target, content) = text::read_text_in_roots(&physical, &path, expected.as_ref())?;
    let (_, latest) = check_material_owner(&ordinary, &roots, &project_id, &generation_id)?;
    require_same_material_checkout(&physical, &latest)?;
    public.revalidate()?;
    physical.revalidate()?;
    let keelume_model::workspace::TextTargetStateV1::Regular { content: fixed, .. } = &target.state
    else {
        unreachable!("the material reader returns regular text")
    };
    request.expected_workspace_sha256 = Some(workspace.as_str().to_owned());
    request.expected_content_sha256 = Some(fixed.sha256.as_str().to_owned());
    let mut result = json!({
        "protocol":NG_PROTOCOL,"schema_version":2,"kind":"material_text_observation",
        "root_source":"local_project_owner","canonical_root":enrolled.canonical_root,
        "implementation_root":enrolled.implementation_root,"project_id":request.project_id,
        "generation_id":request.generation_id,"material_kind":kind,"target":target,"text":content,
        "next_requests":{"read":request},
        "next_request_commands":{"read":["--project-root",enrolled.canonical_root,"--implementation-root",enrolled.implementation_root,"materials","read"]},
        "write_authorized":false,"canonical_receipt":false
    });
    if kind == keelume_model::materials::MaterialKindV1::Work
        && content.starts_with(crate::materials::project_work::VERSION_PREFIX)
    {
        let observed = crate::materials::project_work::historical_work(
            &path,
            &content,
            &json!({"project_id":project_id,"generation_id":generation_id}),
            &result["next_requests"]["read"],
        );
        result["work_handoff"] = observed.unwrap_or_else(|err| json!({"diagnostic":err}));
    }
    Ok(AppOutput::new(result))
}

/// Read the saved publication and its current owner-bound bytes together. A
/// same-text Report in another location has a different originating operation.
fn confirmed_rework_material(
    open: &OpenRequest,
    roots: &keelume_git::PhysicalRoots,
    signal: &Value,
    reference: &crate::materials::project_work::rework::OriginalMaterial,
    kind: &str,
) -> Result<(Value, Value), AppError> {
    use keelume_model::canonical::{canonicalize_json_value_v1, parse_json_strict};
    use keelume_store::text_publication::private_operation_material;
    let invalid = || {
        AppError::cli(
            "rework_original_mismatch",
            "select the bound bytes and confirmed publication of this Work or Report",
        )
    };
    let reading = read_material(open.clone(), &canonicalize_json_value_v1(&reference.read)?)?;
    let observed = reading.as_json();
    if reference.read.get("expected_content_sha256").is_none()
        || observed["material_kind"] != kind
        || observed["generation_id"] != signal["generation_id"]
    {
        return Err(invalid());
    }
    let generation =
        keelume_model::GenerationId::new(signal["generation_id"].as_str().unwrap_or_default())?;
    let id = keelume_model::Sha256Digest::new(&reference.operation_id)?;
    keelume_model::Sha256Digest::new(&reference.request_digest)?;
    let record = |class| -> Result<Value, AppError> {
        let bytes = private_operation_material(
            roots.canonical_root(),
            roots.canonical_git_dir(),
            &generation,
            class,
            &id,
            None,
        )?
        .ok_or_else(invalid)?;
        Ok(parse_json_strict(&bytes)?)
    };
    let intent = record("rework_material_intent")?;
    let result = record("rework_material_result")?;
    let source = &result["source"];
    let saved_read = &result["next_requests"]["read"];
    let current_read = &observed["next_requests"]["read"];
    if (reference.read != *saved_read && reference.read != *current_read)
        || intent["operation_id"] != reference.operation_id.as_str()
        || result["operation_id"] != intent["operation_id"]
        || intent["request_digest"] != reference.request_digest.as_str()
        || result["request_digest"] != intent["request_digest"]
        || intent["selection"] != *source
        || intent["project_id"] != observed["project_id"]
        || intent["generation_id"] != observed["generation_id"]
        || result["path"] != reference.read["path"]
        || intent["path"] != result["path"]
        || result["content_sha256"] != reference.read["expected_content_sha256"]
        || intent["content_sha256"] != result["content_sha256"]
        || source["signal_id"] != signal["signal_id"]
        || source["candidate_commit"] != signal["candidate_commit"]
        || !source["disposition"].is_null()
        || (kind == "report" && source["report"]["kind"] != "import")
        || (kind == "work" && !source["report"].is_null())
    {
        return Err(invalid());
    }
    Ok((observed.clone(), result))
}

fn local_rework_signal(
    roots: &keelume_git::PhysicalRoots,
    project: &keelume_model::artifact::ArtifactRef,
    id: &keelume_model::Sha256Digest,
) -> Result<Option<Value>, AppError> {
    if let Some(signal) = crate::materials::runner_rework::read(roots, project, id)? {
        return Ok(Some(signal));
    }
    Ok(
        crate::materials::rework::read(roots, &project.generation_id, id)?
            .filter(|signal| signal["status"] == "recurring"),
    )
}

pub fn prepare_local_rework(open: OpenRequest, bytes: &[u8]) -> Result<AppOutput, AppError> {
    use crate::materials::project_work::rework;
    use crate::planning::service::CurrentPlanSourceV2;
    use keelume_git::PhysicalRoots;
    use keelume_model::{
        GitCommitId, Sha256Digest,
        canonical::{canonicalize_json_value_v1, parse_json_strict},
    };
    let mut original = parse_json_strict(bytes)?;
    let supplied = original
        .as_object_mut()
        .and_then(|o| o.remove("publication"));
    let selection = rework::Selection::decode(original.clone())?;
    let id = Sha256Digest::new(selection.signal_id)?;
    let candidate = GitCommitId::new(selection.candidate_commit)?;
    let source = CurrentPlanSourceV2::acquire_for_read(&open)?;
    let roots = PhysicalRoots::observe(&open.canonical_root, &open.implementation_root)?;
    let reading = (|| {
        let reference = &source.store.project_artifact().reference;
        let signal = local_rework_signal(&roots, reference, &id)?.ok_or_else(|| {
            AppError::cli(
                "rework_signal_missing",
                "the selected checkout has no such retained runner signal",
            )
        })?;
        if signal["candidate_commit"] != candidate.as_str() {
            return Err(AppError::cli(
                "rework_candidate_mismatch",
                "the selected candidate differs from the original result",
            ));
        }
        let project = &source.view.initialized()?.bootstrap.project().id;
        let rendered = if let Some(change) = selection.report {
            let observation =
                read_material(open.clone(), &canonicalize_json_value_v1(change.read())?)?;
            rework::report(&open, &signal, change, observation.as_json())?
        } else if let Some(d) = selection.disposition {
            let (pending, _) = confirmed_rework_material(&open, &roots, &signal, &d.work, "work")?;
            let (report, origin) =
                confirmed_rework_material(&open, &roots, &signal, &d.report, "report")?;
            let original_read = &origin["source"]["report"]["read"];
            let observed =
                read_material(open.clone(), &canonicalize_json_value_v1(original_read)?)?;
            if original_read["expected_content_sha256"]
                != observed.as_json()["next_requests"]["read"]["expected_content_sha256"]
                || observed.as_json()["text"] != report["text"]
                || origin["source"]["report"]["selection"]["read"] != *original_read
            {
                return Err(AppError::cli(
                    "rework_report_changed",
                    "the selected Report original differs from the saved result",
                ));
            }
            rework::render_decision(&signal, &d, &pending, &report, &origin)?
        } else {
            rework::render_work(project, &signal)?
        };
        let mut value = rendered.as_json().clone();
        if let Some(material) = value.get("material").cloned() {
            let mut request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":8,"project_id":project,
                "generation_id":reference.generation_id,"selection":original,"material":material});
            if let Some(supplied) = supplied {
                let who: LocalPublicationIdentity = serde_json::from_value(supplied)
                    .map_err(|e| AppError::cli("invalid_request", e.to_string()))?;
                request["ordinary_checkout"] = json!(who.ordinary_checkout);
                request["applicant"] = json!(keelume_model::DeclaredRef::new(who.applicant)?);
                request["operation_id"] = json!(Sha256Digest::new(who.operation_id)?);
                request["owner_decision_ref"] = json!(Sha256Digest::new(who.owner_decision_ref)?);
                value["next_requests"] = json!({"write":request,"inspect":request});
                value["next_request_commands"] = json!({"write":["--project-root",open.canonical_root,"--implementation-root",open.implementation_root,"materials","write"],
                    "inspect":["--project-root",open.canonical_root,"--implementation-root",open.implementation_root,"materials","inspect"]});
            } else {
                value["publication_inputs"] = json!([
                    "ordinary_checkout",
                    "applicant",
                    "owner_decision_ref",
                    "operation_id"
                ]);
            }
        } else if supplied.is_some() {
            return Err(AppError::cli(
                "invalid_request",
                "publication requires a prepared Work, Report or disposition",
            ));
        }
        Ok(AppOutput::new(value))
    })();
    source.finish_read(reading)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalPublicationIdentity {
    ordinary_checkout: std::path::PathBuf,
    applicant: String,
    owner_decision_ref: String,
    operation_id: String,
}

// The original request binds the prepared material and selected source to one
// operation. Private receipts only locate its outcome; they confer no rights.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalPublication {
    protocol: String,
    schema_version: u64,
    ordinary_checkout: std::path::PathBuf,
    project_id: String,
    generation_id: String,
    applicant: String,
    owner_decision_ref: String,
    operation_id: String,
    selection: serde_json::Value,
    material: serde_json::Value,
}

pub fn publish_local_rework(
    open: OpenRequest,
    bytes: &[u8],
    inspect: bool,
) -> Result<AppOutput, AppError> {
    use crate::error::WriteObservation;
    use crate::materials::text::{digest, policy_error};
    use keelume_model::{NG_PROTOCOL, Sha256Digest, canonical::parse_json_strict};
    let invalid = |s: &str| AppError::cli("invalid_request", s);
    use keelume_engine::materials::{
        material_write_kind, prepare_material_write, text_publication_footprint,
    };
    use keelume_model::{
        DeclaredRef, GenerationId, ProjectId, RepoRelativePath,
        canonical::canonicalize_json_value_v1,
        materials::{
            HookModeV1, MaterialGitReadV1, MaterialKindV1, MaterialWriteActionV1,
            MaterialWriteFactsV1, MaterialWriteV1, TextPublicationOwnerV1,
        },
    };
    use keelume_store::{
        lock::CanonicalRootGuard,
        text_publication::{
            inspect_text_publication_with_guard, observe_text_publication,
            prepare_text_publication, private_operation_material, read_material_path_bytes,
        },
    };
    let raw = parse_json_strict(bytes)?;
    let original = canonicalize_json_value_v1(&raw)?;
    let req: LocalPublication = serde_json::from_value(raw)
        .map_err(|e: serde_json::Error| AppError::cli("invalid_request", e.to_string()))?;
    if req.protocol != NG_PROTOCOL || req.schema_version != 8 {
        return Err(invalid("select a version-8 local material publication"));
    }
    let ordinary = OpenRequest {
        canonical_root: req.ordinary_checkout.clone(),
        implementation_root: req.ordinary_checkout,
    };
    let project = ProjectId::new(req.project_id)?;
    let generation = GenerationId::new(req.generation_id)?;
    let operation = Sha256Digest::new(req.operation_id)?;
    let path = RepoRelativePath::new(req.material["path"].as_str().unwrap_or_default())?;
    let content = req.material["text"]
        .as_str()
        .ok_or_else(|| invalid("select the complete proposed material text"))?;
    let content_digest = digest(content.as_bytes());
    if req.material["content_sha256"] != content_digest.as_str() {
        return Err(invalid("the material text differs from its selection"));
    }
    let action = if let Some(d) = req.selection.get("disposition") {
        if d["decided_by"] != req.applicant {
            return Err(invalid(
                "the disposition must name this authorized applicant",
            ));
        }
        MaterialWriteActionV1::Replace {
            expected_content_sha256: Sha256Digest::new(
                req.material["expected_content_sha256"]
                    .as_str()
                    .unwrap_or_default(),
            )?,
        }
    } else {
        MaterialWriteActionV1::Create
    };
    let write = MaterialWriteV1::new(operation.clone(), path.clone(), action, content.to_string())?;
    let grant = LocalMaterialGrant::acquire(
        &ordinary,
        &open,
        &project,
        &generation,
        &DeclaredRef::new(req.applicant.clone())?,
        &Sha256Digest::new(req.owner_decision_ref.clone())?,
        &write,
    )?;
    let open = &grant.enrolled;
    let roots = grant.physical_roots();
    let mode = HookModeV1::MaterialsTextV1; // Reached only through the current, action-bound local grant.
    let kind = material_write_kind(mode, &write).map_err(policy_error)?;
    let request_digest = digest(&original);
    let footprint = text_publication_footprint(
        TextPublicationOwnerV1::Materials,
        roots.canonical_root_identity(),
        keelume_git::DurableDirectoryBinding::volume_uuid(
            roots.canonical_root(),
            roots.canonical_root_identity(),
        )?
        .as_deref(),
        &operation,
        &request_digest,
        &path,
    )
    .map_err(policy_error)?;
    let record = |name: &str, data: Option<&[u8]>| -> Result<Option<serde_json::Value>, AppError> {
        private_operation_material(
            roots.canonical_root(),
            roots.canonical_git_dir(),
            &generation,
            name,
            &operation,
            data,
        )?
        .map(|bytes| parse_json_strict(&bytes).map_err(AppError::from))
        .transpose()
    };
    let intent = json!({"kind":"rework_material_intent","request_digest":request_digest,"operation_id":operation,
        "path":path,"content_sha256":content_digest,"applicant":req.applicant,"owner_decision_ref":req.owner_decision_ref,
        "project_id":project,"generation_id":generation,"selection":req.selection});
    let retained = || -> Result<Option<serde_json::Value>, AppError> {
        if let Some(prior) = record("rework_material_intent", None)? {
            if prior != intent {
                return Err(AppError::cli(
                    "material_operation_conflict",
                    "the operation belongs to a different original material request",
                ));
            }
            if let Some(result) = record("rework_material_result", None)? {
                if result["request_digest"] != request_digest.as_str()
                    || result["source"] != req.selection
                    || result["path"] != path.as_str()
                    || result["content_sha256"] != content_digest.as_str()
                {
                    return Err(invalid(
                        "the material outcome differs from its original request",
                    ));
                }
                return Ok(Some(
                    json!({"state":"confirmed","original":result,"replayed":true,"executed":false,"canonical_receipt":false}),
                ));
            }
            return Ok(Some(
                json!({"state":"unconfirmed","original":prior,"executed":false,"canonical_receipt":false}),
            ));
        }
        if record("rework_material_result", None)?.is_some() {
            return Err(invalid(
                "the retained outcome lacks its originating material operation",
            ));
        }
        Ok(None)
    };
    {
        let guard =
            CanonicalRootGuard::acquire(roots.canonical_root(), roots.canonical_root_identity())?;
        grant.revalidate()?;
        if let Some(mut previous) = retained()? {
            if previous["state"] == "unconfirmed" {
                let inspected = inspect_text_publication_with_guard(
                    &guard,
                    roots.canonical_root(),
                    &footprint,
                    &original,
                )?;
                previous["inspection"] = json!(inspected.inspection());
            }
            return Ok(AppOutput::new(previous));
        }
        if inspect {
            return Ok(AppOutput::new(
                json!({"state":"no_retained_operation","executed":false,"canonical_receipt":false}),
            ));
        }
    }
    if req.selection.get("publication").is_some() {
        return Err(invalid(
            "use the returned selection without repeating its publication envelope",
        ));
    }
    let prepared =
        prepare_local_rework(open.clone(), &canonicalize_json_value_v1(&req.selection)?)?;
    if prepared.as_json()["material"] != req.material {
        return Err(invalid(
            "the complete prepared local material differs from its source",
        ));
    }
    let current = crate::planning::service::CurrentPlanSourceV2::acquire_for_read(open)?;
    current.check_identity(&generation, &project)?;
    let root = roots.canonical_root();
    let guard = CanonicalRootGuard::acquire(root, roots.canonical_root_identity())?;
    grant.revalidate()?;
    if let Some(previous) = retained()? {
        return Ok(AppOutput::new(previous));
    }
    let signal_id = Sha256Digest::new(req.selection["signal_id"].as_str().unwrap_or_default())?;
    let current_signal = local_rework_signal(
        roots,
        &current.store.project_artifact().reference,
        &signal_id,
    )?;
    if !current_signal.is_some_and(|s| {
        s["candidate_commit"] == req.selection["candidate_commit"]
            && (prepared.as_json()["work"].is_null() || s == prepared.as_json()["work"]["source"])
    }) {
        return Err(invalid(
            "the selected runner result changed before publication",
        ));
    }
    current.ensure_current()?;
    if let Some(reads) = prepared.as_json()["source_reads"].as_array() {
        for read in reads {
            let source_path = RepoRelativePath::new(read["path"].as_str().unwrap_or_default())?;
            let (_, bytes) = read_material_path_bytes(&guard, &source_path)?;
            if bytes.is_none_or(|b| {
                Some(digest(&b).as_str()) != read["expected_content_sha256"].as_str()
            }) {
                return Err(invalid(
                    "a selected material original changed before publication",
                ));
            }
        }
    }
    let observed = observe_text_publication(&guard, root, &footprint)?;
    let git_path = if kind == MaterialKindV1::Report {
        MaterialGitReadV1::ReportName { path: path.clone() }
    } else {
        MaterialGitReadV1::Path { path: path.clone() }
    };
    let git = roots.observe_material_paths(&[git_path])?;
    let effect = prepare_material_write(
        mode,
        &write,
        &request_digest,
        &MaterialWriteFactsV1 {
            canonical_root_identity: roots.canonical_root_identity(),
            publication: observed.facts().clone(),
            git: git.facts()[0].clone(),
        },
    )
    .map_err(policy_error)?;
    let workspace_digest = material_workspace_digest(open, roots)?;
    record(
        "rework_material_intent",
        Some(&canonicalize_json_value_v1(&intent)?),
    )?;
    let transaction = prepare_text_publication(effect, &original, content.as_bytes(), observed)?;
    grant
        .revalidate()
        .and_then(|()| git.revalidate(roots).map_err(AppError::from))
        .map_err(|e| e.with_write_observation(WriteObservation::MayHaveWritten))?;
    let saved = transaction.publish(&guard)?;
    let read = json!({"protocol":NG_PROTOCOL,"schema_version":2,"project_id":project,"generation_id":generation,
        "authorization":{"kind":"local_project_owner","ordinary_checkout":ordinary.canonical_root},"path":path,
        "expected_content_sha256":content_digest, "expected_workspace_sha256":workspace_digest});
    let result = json!({"kind":"local_material_outcome","operation_id":operation,"request_digest":request_digest,
        "path":path,"content_sha256":content_digest,"source":req.selection,"decision":prepared.as_json().get("decision").unwrap_or(&json!({"state":"pending"})),
        "applicant":req.applicant,"generation_id":generation,"owner_decision_ref":req.owner_decision_ref,"publication":saved,
        "next_requests":{"read":read},"next_request_commands":{"read":["--project-root",open.canonical_root,"--implementation-root",open.implementation_root,"materials","read"]},"canonical_receipt":false});
    record(
        "rework_material_result",
        Some(&canonicalize_json_value_v1(&result)?),
    )
    .map_err(|e| e.with_write_observation(WriteObservation::MayHaveWritten))?;
    Ok(AppOutput::new(
        json!({"state":"confirmed","original":result,"replayed":false,"executed":true,"canonical_receipt":false}),
    ))
}

pub fn validate(roots: OpenRequest) -> Result<AppOutput, AppError> {
    let (store, source) = Store::open_current_v2(
        StoreRoot::new(roots.canonical_root.clone()),
        &crate::read_view::acquisition::current_profile(),
    )?;
    let view = crate::read_view::acquisition::qualify_current(&store, source)?;
    view.require_settled()?;
    let owners = view.initialized()?;
    let authority = binding::bind(owners.bootstrap.project().id.clone(), &roots)?;
    let workspace_binding_digest = crate::planning::service::declared_binding_digest(&authority)?;
    authority.revalidate(keelume_git::RevalidationMode::PinnedHead)?;
    view.check(&store)?;
    Ok(AppOutput::new(serde_json::json!({
        "protocol":keelume_model::NG_PROTOCOL, "schema_version":2,
        "generation_id":store.generation_id(), "profile":view.source.profile(),
        "operation_epoch":owners.bootstrap.operation_epoch(),
        "project_id":owners.bootstrap.project().id, "valid":true,
        "read_prefix":view.source.cut(), "owner_roots":view.source.roots(),
        "planning_root":owners.planning.root(),
        "review_state_root":owners.review.root(),
        "work_package_root":owners.work_package.root(),
        "current_work_package_applicability":owners.work_package.current_applicability(&owners.planning)?,
        "workspace_binding_digest":workspace_binding_digest,
        "authority":authority.binding(), "write_authorized":false,
        "limitations":[
            "validation qualifies Bootstrap, Planning, Review and WorkPackage current invariants at this cut",
            "validation does not itself approve or select a candidate, grant execution eligibility or release authority",
            "current qualification is not historical request re-admission"
        ],
    })))
}

pub fn status(roots: OpenRequest) -> Result<AppOutput, AppError> {
    crate::project_bootstrap::status(roots)
}

/// Reopen the pinned method documents identified by an existing original request.
pub fn config_show_request(
    _roots: Option<&OpenRequest>,
    bytes: &[u8],
) -> Result<AppOutput, AppError> {
    let view = keelume_model::canonical::parse_json_strict(bytes)?;
    let method = assessment_method::decode_original(view)?;
    Ok(AppOutput::new(assessment_method::method_report(
        &method, "original",
    )))
}
