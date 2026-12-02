//! Deliver only the selected regular file from a completed private Save, or
//! the excerpt chosen by the Report owner. Git history stays with its owner.
use crate::project_preferences::{PrivateProject, privacy_error};
use crate::{AppOutput, error::AppError, materials::text::digest};
use keelume_git::PhysicalRoots;
use keelume_model::{
    GenerationId, GitCommitId, RepoRelativePath, Sha256Digest,
    canonical::canonicalize_json_value_v1,
};
use keelume_store::{
    lock::ImplementationRootGuard,
    text_publication::{deliver_source_file, private_operation_material},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Action {
    Select {
        choice: Choice,
        retain: bool,
    },
    InspectSave {
        choice_digest: String,
        operation_id: String,
        relative_path: String,
    },
    Save {
        choice_digest: String,
        operation_id: String,
        relative_path: String,
    },
    Excerpt {
        choice_digest: String,
        relative_path: String,
    },
    UseForFutureSaves {
        choice_digest: String,
        previous_choice: Option<String>,
    },
    Revoke {
        choice_digest: String,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Choice {
    decision_id: String,
    actor_reference: String,
    recipient: String,
    purpose: String,
    delivery_root: PathBuf,
    source_paths: Vec<String>,
    private_history_paths: Vec<String>,
}

fn checked_path(raw: &str) -> Result<RepoRelativePath, AppError> {
    let path = RepoRelativePath::new(raw)?;
    if path.as_str().split('/').any(|c| {
        matches!(
            c.to_ascii_lowercase().as_str(),
            ".git"
                | ".gitignore"
                | ".gitattributes"
                | ".keelume"
                | ".keelume-local"
                | ".project"
                | ".cpb"
        ) || c.bytes().any(|b| b < 32 || b == 127)
            || (c.starts_with('.') && !c.is_ascii())
    }) {
        return Err(privacy_error(
            "choose an ordinary source file outside Git and governance control paths",
        ));
    }
    Ok(path)
}

fn private_record(
    private: &PrivateProject,
    kind: &str,
    id: &Sha256Digest,
    value: Option<&Value>,
) -> Result<Option<Value>, AppError> {
    let bytes = value.map(canonicalize_json_value_v1).transpose()?;
    private_operation_material(
        &private.private_roots.canonical_root,
        &private.git_directory,
        &private.generation,
        kind,
        id,
        bytes.as_deref(),
    )?
    .map(|b| keelume_model::canonical::parse_json_strict(&b).map_err(Into::into))
    .transpose()
}

// Older account associations and Herdr captures have no central location
// list. Check directory names at admission and retain the checked source.
fn certify_storage_separation(
    private: &PrivateProject,
    dest: &PhysicalRoots,
    id: &Sha256Digest,
) -> Result<(), AppError> {
    let admin = json!(dest.canonical_git_dir());
    let certificate = digest(&canonicalize_json_value_v1(&json!([
        "storage-separation-v2",
        id
    ]))?);
    if let Some(prior) = private_record(private, "checked_delivery_location", &certificate, None)? {
        if prior != admin {
            return Err(privacy_error("the selected Git directory changed"));
        }
        return Ok(());
    }
    fn commission(name: &std::ffi::OsStr) -> bool {
        name.to_str()
            .and_then(|name| name.strip_prefix("keelume-herdr-"))
            .is_some_and(|hex| {
                hex.len() == 64
                    && hex
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut pending = Vec::new();
    for root in dest.delivery_paths() {
        if root
            .ancestors()
            .any(|path| path.ends_with("keelume/private-projects"))
        {
            return Err(privacy_error(
                "private account storage covers the selected source directory",
            ));
        }
        if root.components().any(|part| commission(part.as_os_str())) {
            return Err(privacy_error(
                "a private capture covers the selected source directory",
            ));
        }
        for ancestor in root.ancestors() {
            // The Herdr owner rejects .git, .keelume and .cpb components.
            if ancestor.components().any(|part| {
                matches!(
                    part.as_os_str().to_str(),
                    Some(".git" | ".keelume" | ".cpb")
                )
            }) || !seen.insert(ancestor.to_owned())
            {
                continue;
            }
            for entry in std::fs::read_dir(ancestor)
                .map_err(|e| AppError::io("capture_location_check", ancestor, e))?
            {
                let entry =
                    entry.map_err(|e| AppError::io("capture_location_check", ancestor, e))?;
                if commission(&entry.file_name()) {
                    return Err(privacy_error(
                        "a private capture covers the selected source directory",
                    ));
                }
            }
        }
        pending.push(root.to_owned());
    }
    seen.clear();
    while let Some(dir) = pending.pop() {
        if dir.ends_with("keelume/private-projects") {
            return Err(privacy_error(
                "the selected checkout contains private account storage",
            ));
        }
        if !seen.insert(dir.clone()) {
            continue;
        }
        for entry in
            std::fs::read_dir(&dir).map_err(|e| AppError::io("capture_location_check", &dir, e))?
        {
            let entry = entry.map_err(|e| AppError::io("capture_location_check", &dir, e))?;
            if commission(&entry.file_name())
                && !dir.components().any(|part| {
                    matches!(
                        part.as_os_str().to_str(),
                        Some(".git" | ".keelume" | ".cpb")
                    )
                })
            {
                return Err(privacy_error(
                    "the selected checkout contains private capture storage",
                ));
            }
            if entry
                .file_type()
                .map_err(|e| AppError::io("capture_location_check", &dir, e))?
                .is_dir()
            {
                pending.push(entry.path());
            }
        }
    }
    dest.revalidate()?;
    private_record(private, "checked_delivery_location", id, Some(&admin))?;
    private_record(
        private,
        "checked_delivery_location",
        &certificate,
        Some(&admin),
    )?;
    Ok(())
}

fn location_id(roots: &PhysicalRoots) -> Value {
    json!({"path":roots.canonical_root(),"directory":roots.canonical_root_identity(),"repository":roots.repository()})
}

fn selected(
    private: &PrivateProject,
    generation: &GenerationId,
    id: &Sha256Digest,
) -> Result<(Choice, PhysicalRoots), AppError> {
    let data = private_record(private, "source_choice", id, None)?
        .ok_or_else(|| privacy_error("select a source audience, location and purpose first"))?;
    if digest(&canonicalize_json_value_v1(&data)?) != *id
        || data["generation_id"] != json!(generation)
        || private_record(private, "revocation", id, None)?.is_some()
    {
        return Err(privacy_error(
            "this source selection is no longer applicable",
        ));
    }
    let choice: Choice = serde_json::from_value(data["choice"].clone())
        .map_err(|e| privacy_error(&e.to_string()))?;
    let dest = private.delivery_target(&choice.delivery_root)?;
    if data["destination"] != location_id(&dest) {
        return Err(privacy_error("the selected public repository changed"));
    }
    certify_storage_separation(private, &dest, id)?;
    Ok((choice, dest))
}

fn inspect_history(
    private: &PrivateProject,
    dest: &PhysicalRoots,
    scope: &Choice,
    id: &Sha256Digest,
) -> Result<(String, BTreeMap<String, String>, Option<Value>), AppError> {
    let protected = scope
        .private_history_paths
        .iter()
        .map(|p| RepoRelativePath::new(p))
        .collect::<Result<Vec<_>, _>>()?;
    let (branch, refs) = dest.delivery_refs()?;
    let history_id = |tip: &str| {
        digest(
            &canonicalize_json_value_v1(&json!(["protected-storage-history-v2", id, tip]))
                .expect("bound history key"),
        )
    };
    let mut excluded = BTreeMap::new();
    let tips: BTreeSet<_> = refs.values().collect();
    for tip in &tips {
        if private_record(private, "history", &history_id(tip), None)?.is_some() {
            excluded.insert((*tip).clone(), (*tip).clone());
        } else {
            for parent in dest.delivery_parents(tip)? {
                if private_record(private, "history", &history_id(&parent), None)?.is_some() {
                    excluded.insert(parent.clone(), parent);
                }
            }
        }
    }
    let historical = dest.delivery_history_clear(&refs, &excluded, &protected)?;
    let pending = dest.delivery_protected_worktree(&protected)?;
    if !historical || pending {
        let blocked = json!({"state":"withheld","historical_paths_reachable":!historical,"protected_paths_in_index_or_worktree":pending,
            "intended_refs":refs,"prior_recipient_exposure":"unobserved","next_step":"Select a separate source-only Git repository as delivery_root. Keep the original history and refs."});
        return Ok((branch, refs, Some(blocked)));
    }
    for tip in tips {
        private_record(
            private,
            "history",
            &history_id(tip),
            Some(&json!([id, tip])),
        )?;
    }
    Ok((branch, refs, None))
}

struct File {
    excerpt_originals: Option<[(RepoRelativePath, Sha256Digest); 2]>,
    bytes: Vec<u8>,
    expected: Option<(bool, Sha256Digest)>,
    executable: bool,
    source: Value,
}

fn fixed_save(
    private: &PrivateProject,
    generation: &GenerationId,
    id: &Sha256Digest,
    path: &RepoRelativePath,
) -> Result<File, AppError> {
    let saved = crate::attempt::mutation::read_private_save(private, generation, id)?;
    let data = saved.as_json();
    let operation = &data["operation"];
    if operation["outcome"] != "exact" || operation["receipt"]["action"] != "save" {
        return Err(privacy_error(
            "delivery requires the original completed private Save",
        ));
    }
    let candidate = &operation["receipt"]["saved_candidate"];
    let commit = GitCommitId::new(
        candidate["commit"]
            .as_str()
            .ok_or_else(|| privacy_error("the completed Save has no fixed candidate"))?,
    )?;
    let original = &data["original"]["original_request"];
    let request = keelume_engine::attempt::live::save::request::AttemptSaveRequestV1::from_json(
        &canonicalize_json_value_v1(original)?,
    )?;
    let prior = request
        .originals()
        .paths
        .iter()
        .find(|p| &p.path == path)
        .ok_or_else(|| privacy_error("the selected path was not included in this private Save"))?;
    let hidden = PhysicalRoots::observe(
        &private.private_roots.canonical_root,
        &private.private_roots.implementation_root,
    )?;
    let paths = BTreeSet::from([path.clone()]);
    let now = hidden.fixed_regular_files(&commit, &paths)?;
    let file = &now[path];
    let expected = if prior.head.is_some() {
        let parent = hidden.fixed_regular_files(&request.expected_effects().parent, &paths)?;
        Some((
            parent[path].mode == 0o100755,
            digest(parent[path].bytes.as_deref().expect("regular blob")),
        ))
    } else {
        None
    };
    Ok(File {
        excerpt_originals: None,
        bytes: file.bytes.as_deref().expect("regular blob").to_vec(),
        expected,
        executable: file.mode == 0o100755,
        source: json!({"operation_id":id,"candidate":candidate,"path":path}),
    })
}

pub(super) fn default_choice(private: &PrivateProject) -> Result<Option<Sha256Digest>, AppError> {
    let raw = keelume_store::text_publication::private_delivery_default(
        &private.git_directory,
        &private.generation,
        None,
        None,
    )?;
    raw.map(|b| {
        String::from_utf8(b).map_err(|_| privacy_error("the saved source selection needs recovery"))
    })
    .transpose()?
    .map(Sha256Digest::new)
    .transpose()
    .map_err(Into::into)
}

fn use_for_future_saves(
    private: &PrivateProject,
    generation: &GenerationId,
    id: Sha256Digest,
    previous: Option<String>,
) -> Result<AppOutput, AppError> {
    let guard = private.location_guard()?;
    let (choice, _) = selected(private, generation, &id)?;
    let previous = previous.map(Sha256Digest::new).transpose()?;
    keelume_store::text_publication::private_delivery_default(
        &private.git_directory,
        generation,
        Some(id.as_str().as_bytes()),
        previous.as_ref().map(|v| v.as_str().as_bytes()),
    )?;
    guard.revalidate()?;
    Ok(AppOutput::new(
        json!({"state":"source_choice_saved","choice_digest":id,"recipient":choice.recipient,"purpose":choice.purpose,"delivery_root":choice.delivery_root,"scope":"future_private_saves"}),
    ))
}

pub(super) fn deliver_saved_paths(
    private: &PrivateProject,
    generation: &GenerationId,
    choice: Option<&Sha256Digest>,
    saved: &keelume_engine::attempt::live::save::request::AttemptSaveRequestV1,
) -> Value {
    let Some(id) = choice else {
        return json!("pending");
    };
    let result = (|| -> Result<Value, AppError> {
        let (selection, _) = selected(private, generation, id)?;
        let mut observations = Vec::new();
        for path in saved.originals().paths.iter().filter(|p| {
            selection
                .source_paths
                .iter()
                .any(|name| name == p.path.as_str())
        }) {
            let value = match deliver(
                private,
                generation,
                id,
                &path.path,
                Some(saved.operation_id().clone()),
            ) {
                Ok(done) => done.as_json().clone(),
                Err(err) => {
                    json!({"state":"pending","reason":err.code(),"detail":err.to_string(),"path":path.path})
                }
            };
            let pending = value["state"] != "delivered" && value["state"] != "already_delivered";
            observations.push(value);
            if pending {
                break;
            }
        }
        let completed = observations
            .iter()
            .all(|v| v["state"] == "delivered" || v["state"] == "already_delivered");
        Ok(
            json!({"state":if completed{"complete"}else{"pending"},"choice_digest":id,"files":observations}),
        )
    })();
    result.unwrap_or_else(
        |e| json!({"state":"pending","choice_digest":id,"reason":e.code(),"detail":e.to_string()}),
    )
}

pub(super) fn run(
    private: &PrivateProject,
    generation: &GenerationId,
    action: Action,
) -> Result<AppOutput, AppError> {
    match action {
        Action::Select { retain: false, .. } => {
            Ok(AppOutput::new(json!({"state":"pending","delivered":false})))
        }
        Action::Select { choice, .. } => {
            keelume_model::DeclaredRef::new(&choice.actor_reference)?;
            Sha256Digest::new(&choice.decision_id)?;
            if choice.recipient.trim().is_empty() || choice.purpose.trim().is_empty() {
                return Err(privacy_error("name the intended recipient and purpose"));
            }
            for source in &choice.source_paths {
                checked_path(source)?;
            }
            for historic in &choice.private_history_paths {
                RepoRelativePath::new(historic)?;
                if choice
                    .source_paths
                    .iter()
                    .any(|p| p == historic || p.starts_with(&format!("{historic}/")))
                {
                    return Err(privacy_error(
                        "a protected historical path cannot be selected as public source",
                    ));
                }
            }
            let dest = private.delivery_target(&choice.delivery_root)?;
            let record = json!({"generation_id":generation,"destination":location_id(&dest),"choice":choice});
            let id = digest(&canonicalize_json_value_v1(&record)?);
            certify_storage_separation(private, &dest, &id)?;
            let (_, _, blocked) = inspect_history(private, &dest, &choice, &id)?;
            if let Some(blocked) = blocked {
                return Ok(AppOutput::new(blocked));
            }
            if private_record(private, "revocation", &id, None)?.is_some() {
                return Err(privacy_error(
                    "this decision was revoked; review a fresh decision",
                ));
            }
            let _guard = private.location_guard()?;
            private.require_delivery_location(&dest)?;
            private_record(private, "source_choice", &id, Some(&record))?;
            Ok(AppOutput::new(
                json!({"state":"selected","choice_digest":id,"delivery_root":choice.delivery_root,"delivered":false}),
            ))
        }
        Action::UseForFutureSaves {
            choice_digest,
            previous_choice,
        } => use_for_future_saves(
            private,
            generation,
            Sha256Digest::new(choice_digest)?,
            previous_choice,
        ),
        Action::Revoke { choice_digest } => {
            let _guard = private.location_guard()?;
            let id = Sha256Digest::new(choice_digest)?;
            let record = private_record(private, "source_choice", &id, None)?
                .ok_or_else(|| privacy_error("unknown source selection"))?;
            if record["generation_id"] != json!(generation) {
                return Err(privacy_error("selection belongs to another generation"));
            }
            private_record(private, "revocation", &id, Some(&json!([generation, id])))?;
            Ok(AppOutput::new(
                json!({"state":"revoked","choice_digest":id}),
            ))
        }
        Action::InspectSave {
            choice_digest,
            operation_id,
            relative_path,
        } => {
            let path = checked_path(&relative_path)?;
            let id = Sha256Digest::new(choice_digest)?;
            let original = private_record(private, "source_choice", &id, None)?
                .ok_or_else(|| privacy_error("unknown source selection"))?;
            if digest(&canonicalize_json_value_v1(&original)?) != id
                || original["generation_id"] != json!(generation)
            {
                return Err(privacy_error(
                    "the source selection differs from its fixed original",
                ));
            }
            let file = fixed_save(
                private,
                generation,
                &Sha256Digest::new(operation_id)?,
                &path,
            )?;
            let basis_id = delivery_basis_id(
                generation,
                &id,
                &file.source,
                &path,
                &original["destination"],
            )?;
            let prepared = private_record(private, "delivery_basis", &basis_id, None)?;
            let completed = match prepared.as_ref().and_then(|v| v["delivery_id"].as_str()) {
                Some(id) => private_record(private, "delivered", &Sha256Digest::new(id)?, None)?,
                None => None,
            };
            return Ok(AppOutput::new(
                json!({"source":file.source,"destination":original["destination"],
                "prepared":prepared,"completed_delivery":completed,"present_worktree":"inspect_at_destination","delivered_by_this_read":false}),
            ));
        }
        Action::Save {
            choice_digest,
            operation_id,
            relative_path,
        } => deliver(
            private,
            generation,
            &Sha256Digest::new(choice_digest)?,
            &checked_path(&relative_path)?,
            Some(Sha256Digest::new(operation_id)?),
        ),
        Action::Excerpt {
            choice_digest,
            relative_path,
        } => deliver(
            private,
            generation,
            &Sha256Digest::new(choice_digest)?,
            &checked_path(&relative_path)?,
            None,
        ),
    }
}

fn delivery_basis_id(
    generation: &GenerationId,
    id: &Sha256Digest,
    source: &Value,
    path: &RepoRelativePath,
    destination: &Value,
) -> Result<Sha256Digest, AppError> {
    Ok(digest(&canonicalize_json_value_v1(&json!([
        generation,
        id,
        source,
        path,
        destination
    ]))?))
}

fn deliver(
    private: &PrivateProject,
    generation: &GenerationId,
    id: &Sha256Digest,
    path: &RepoRelativePath,
    operation: Option<Sha256Digest>,
) -> Result<AppOutput, AppError> {
    let (choice, dest) = selected(private, generation, id)?;
    let guard =
        ImplementationRootGuard::acquire(dest.canonical_root(), dest.canonical_root_identity())?;
    let (branch, refs, blocked) = inspect_history(private, &dest, &choice, id)?;
    if let Some(blocked) = blocked {
        return Ok(AppOutput::new(blocked));
    }
    let file = if let Some(operation) = operation {
        if !choice.source_paths.iter().any(|p| p == path.as_str()) {
            return Err(privacy_error(
                "this file is outside the selected source class",
            ));
        }
        fixed_save(private, generation, &operation, path)?
    } else {
        let text = crate::materials::confirmed_public_excerpt(
            private,
            generation,
            path,
            &choice.purpose,
            &dest,
            &choice.recipient,
        )?;
        File {
            excerpt_originals: Some(text.originals),
            bytes: text.text.into_bytes(),
            expected: None,
            executable: false,
            source: json!({"kind":"confirmed_report_excerpt","path":path,"purpose":choice.purpose,"excerpt_choice":text.choice_digest}),
        }
    };
    let after = digest(&file.bytes);
    let stable = json!({"generation_id":generation,"choice_digest":id,"source":file.source,"branch":branch,"path":path,"sha256":after,"executable":file.executable,"destination":location_id(&dest)});
    let delivery_id = digest(&canonicalize_json_value_v1(&stable)?);
    if private_record(private, "delivered", &delivery_id, None)?.is_some() {
        return Ok(AppOutput::new(
            json!({"state":"already_delivered","delivery_id":delivery_id,"path":path,"sha256":after,"current_bytes":"not_rewritten"}),
        ));
    }
    let read_index = || -> Result<_, AppError> {
        Ok(dest
            .delivery_index_file(path)?
            .map(|(mode, bytes)| (mode, digest(&bytes))))
    };
    let index = read_index()?;
    let expected = if refs.is_empty() && index.is_none() {
        None
    } else {
        file.expected.clone()
    };
    let result = Some((file.executable, after.clone()));
    if index != expected && index != result {
        return Err(privacy_error(
            "the ordinary index differs from the selected source preimage",
        ));
    }
    use keelume_model::workspace::TextTargetStateV1;
    let working = match keelume_store::text_publication::inspect_workspace_path(&guard, path)?.state
    {
        TextTargetStateV1::Absent => None,
        TextTargetStateV1::Regular { stamp, content } => {
            Some((stamp.mode & 0o100 != 0, content.sha256))
        }
        TextTargetStateV1::Other => {
            return Err(privacy_error(
                "the selected working file is not a regular file",
            ));
        }
    };
    // Omit the branch from the lookup key so a switch cannot prepare the same
    // operation a second time against another public line.
    let basis_id = delivery_basis_id(generation, id, &file.source, path, &location_id(&dest))?;
    let basis = json!({"branch":branch,"head":refs.get(&branch),"index":index,"expected_worktree":expected});
    let original = private_record(private, "delivery_basis", &basis_id, None)?;
    if let Some(original) = original {
        if basis != original["basis"] {
            return Err(privacy_error(
                "the prepared public branch, commit or affected index has changed; inspect the prior delivery and select a new choice for a changed basis",
            ));
        }
    } else {
        if private_record(private, "delivery", &delivery_id, None)?.is_some() {
            return Err(privacy_error(
                "this earlier pending delivery lacks a fixed public commit and index; inspect its effects and select a fresh source choice",
            ));
        }
        let proposal = json!({"basis":basis,"observed_worktree":working,"delivery_id":delivery_id,
            "source":file.source,"destination":location_id(&dest),"choice_digest":id,"path":path,"result":result});
        private_record(private, "delivery_basis", &basis_id, Some(&proposal))?;
    }
    if working != expected && working != result {
        return Err(AppError::cli(
            "read_source_changed",
            "public working file differs from the authorized preimage",
        ));
    }
    let scope_guard = private.location_guard()?;
    for (original, expected) in file.excerpt_originals.iter().flatten() {
        let (_, bytes) =
            keelume_store::text_publication::read_material_path_bytes(&scope_guard, original)?;
        if bytes.as_deref().map(digest).as_ref() != Some(expected) {
            return Err(privacy_error(
                "the confirmed excerpt or its private selection changed before publication",
            ));
        }
    }
    if read_index()? != index
        || dest.delivery_refs()? != (branch, refs)
        || private_record(private, "revocation", id, None)?.is_some()
    {
        return Err(privacy_error(
            "delivery selection or refs changed before publication",
        ));
    }
    dest.revalidate()?;
    deliver_source_file(
        &guard,
        dest.canonical_git_dir(),
        path,
        expected.as_ref(),
        &file.bytes,
        file.executable,
    )?;
    private_record(private, "delivered", &delivery_id, Some(&stable))?;
    Ok(AppOutput::new(
        json!({"state":"delivered","delivery_id":delivery_id,"path":path,"sha256":after,"working_tree":dest.canonical_root(),"git_commit":"pending_ordinary_staging"}),
    ))
}
