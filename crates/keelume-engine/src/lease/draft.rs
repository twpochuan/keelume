//! Pure workspace-edit admission and closed effects. Filesystem work stays in Store.
use super::{
    ExecutionLeaseV1, HookContextReceiptV1, HookGuard, HookPathRequestV1, RuntimeGenerationFactsV1,
};
use crate::attempt::live::AttemptWorkspaceEditFactsV1;
use keelume_model::Sha256Digest;
use keelume_model::materials::*;
use keelume_model::workspace::{
    FileIdentity, TextTargetFactsV1, TextTargetStateV1, WorkspaceEditActionV1, WorkspaceEditV1,
    WorkspaceFileEffectV1,
};

#[derive(Debug, thiserror::Error)]
#[error("workspace edit refused: {0}")]
pub struct WorkspaceEditErrorV1(pub String);
fn invalid(detail: impl ToString) -> WorkspaceEditErrorV1 {
    WorkspaceEditErrorV1(detail.to_string())
}

pub fn authorize_workspace_edit(
    source: &RuntimeGenerationFactsV1,
    lease: &ExecutionLeaseV1,
    context: &HookContextReceiptV1,
    scopes: &AttemptWorkspaceEditFactsV1,
    request: &WorkspaceEditV1,
    request_digest: &Sha256Digest,
    root: FileIdentity,
    root_volume_uuid: Option<&str>,
    common_dir: FileIdentity,
    now_ms: i64,
) -> Result<TextPublicationFootprintV1, WorkspaceEditErrorV1> {
    let footprint = crate::materials::text_publication_footprint(
        TextPublicationOwnerV1::WorkspaceEdit {
            generation_id: request.generation_id.clone(),
        },
        root,
        root_volume_uuid,
        &request.operation_id,
        request_digest,
        &request.path,
    )
    .map_err(invalid)?;
    let mut paths = vec![request.path.clone()];
    if let WorkspaceEditActionV1::Move { destination, .. } = &request.action {
        if destination == &request.path {
            return Err(invalid("move requires distinct paths"));
        }
        paths.push(destination.clone());
    }
    for path in &paths {
        if path.as_str().split('/').any(|part| part == ".git") {
            return Err(invalid("Git metadata is protected"));
        }
        let path_request = HookPathRequestV1::for_generation(
            request.generation_id.clone(),
            request.actor_reference.clone(),
            path.as_str(),
        )
        .map_err(invalid)?;
        HookGuard::decide_in_generation(source, lease, context, &path_request, now_ms)
            .map_err(invalid)?;
    }
    if matches!(
        request.action,
        WorkspaceEditActionV1::Create { .. } | WorkspaceEditActionV1::Replace { .. }
    ) {
        paths.push(footprint.reservation.clone());
    }
    scopes
        .authorize(
            request,
            lease.attempt_id(),
            lease.attempt_state_root(),
            lease.attempt_record_root(),
            root,
            common_dir,
            &paths,
        )
        .map_err(invalid)?;
    Ok(footprint)
}

/// Validate a separate worktree-local developer grant against the same live
/// lease and Attempt. The caller acquires private grant and Git facts; the
/// normal product path rules are never extended or persisted by this route.
pub fn authorize_local_tool_effects(
    source: &RuntimeGenerationFactsV1,
    lease: &ExecutionLeaseV1,
    context: &HookContextReceiptV1,
    scopes: &AttemptWorkspaceEditFactsV1,
    request: &WorkspaceEditV1,
    directories: &[keelume_model::RepoRelativePath],
    affected: &[keelume_model::RepoRelativePath],
    root: FileIdentity,
    common_dir: FileIdentity,
    now_ms: i64,
) -> Result<Vec<keelume_model::RepoRelativePath>, WorkspaceEditErrorV1> {
    use keelume_model::path::PathRule;
    use std::collections::BTreeSet;
    use std::path::Path;

    super::LeaseService::validate_existing_lease_at(
        source,
        lease,
        context,
        &request.actor_reference,
        now_ms,
    )
    .map_err(invalid)?;
    let mut roots = BTreeSet::new();
    for path in affected {
        let dir = directories
            .iter()
            .filter(|dir| Path::new(path.as_str()).starts_with(dir.as_str()))
            .max_by_key(|dir| dir.as_str().len())
            .ok_or_else(|| invalid("a planned tool effect is outside the developer grant"))?;
        roots.insert(dir.clone());
        if path.as_str().split('/').any(|part| {
            [
                ".git",
                ".keelume",
                ".keelume-local",
                ".cpb",
                ".runtime",
                ".gitignore",
                ".gitattributes",
                ".gitmodules",
                ".gitconfig",
            ]
            .iter()
            .any(|name| part.eq_ignore_ascii_case(name))
        }) {
            return Err(invalid(
                "a local tool effect names protected storage or Git control data",
            ));
        }
    }
    for operand in std::iter::once(&request.path).chain(match &request.action {
        WorkspaceEditActionV1::Move { destination, .. } => Some(destination),
        _ => None,
    }) {
        if operand
            .as_str()
            .split('/')
            .any(|part| part.to_ascii_lowercase().starts_with(".keelume-text-"))
        {
            return Err(invalid("a tool operand names a reserved writer path"));
        }
    }
    let roots: Vec<_> = roots.into_iter().collect();
    for dir in &roots {
        let selected = PathRule::Tree(dir.clone());
        if lease
            .protected_rules()
            .iter()
            .any(|rule| rule.overlaps(&selected))
            || lease
                .allowed_rules()
                .iter()
                .any(|rule| rule.overlaps(&selected))
        {
            return Err(invalid(
                "a selected tool directory intersects protected or declared product scope",
            ));
        }
    }
    scopes
        .authorize(
            request,
            lease.attempt_id(),
            lease.attempt_state_root(),
            lease.attempt_record_root(),
            root,
            common_dir,
            &roots,
        )
        .map_err(invalid)?;
    Ok(roots)
}

pub fn validate_workspace_path(
    target: &TextTargetFactsV1,
    git: &MaterialGitFactsV1,
    aliases_namespace: bool,
) -> Result<(), WorkspaceEditErrorV1> {
    if target.root_identity != git.root_identity
        || target.path != git.path
        || git.gitlink_ancestor.is_some()
        || aliases_namespace
    {
        return Err(invalid(
            "workspace path is protected or its physical/Git binding changed",
        ));
    }
    match &target.state {
        TextTargetStateV1::Absent => Ok(()),
        TextTargetStateV1::Regular { stamp, content }
            if stamp.links == 1
                && stamp.mode & 0o6000 == 0
                && stamp.byte_length == content.byte_length
                && content.utf8
                && content.nul_free =>
        {
            Ok(())
        }
        _ => Err(invalid(
            "workspace edit requires ordinary UTF-8 text without NUL",
        )),
    }
}

/// The App obtains the original bytes once and builds the complete result here.
/// Overlapping matches count independently, so aaa/aa is ambiguous.
pub fn workspace_result_text(
    request: &WorkspaceEditV1,
    before: Option<&[u8]>,
) -> Result<String, WorkspaceEditErrorV1> {
    match &request.action {
        WorkspaceEditActionV1::Create { text } if before.is_none() && !text.contains('\0') => {
            Ok(text.clone())
        }
        WorkspaceEditActionV1::Replace { old_text, new_text } => {
            let before =
                std::str::from_utf8(before.ok_or_else(|| invalid("replace target is absent"))?)
                    .map_err(invalid)?;
            if old_text.is_empty()
                || old_text.contains('\0')
                || new_text.contains('\0')
                || before.contains('\0')
            {
                return Err(invalid(
                    "replace requires a nonempty ordinary text fragment",
                ));
            }
            let matches = before
                .char_indices()
                .filter_map(|(offset, _)| before[offset..].starts_with(old_text).then_some(offset))
                .take(2)
                .collect::<Vec<_>>();
            let [offset] = matches.as_slice() else {
                return Err(invalid(
                    "old_text must occur exactly once, including overlapping matches",
                ));
            };
            let mut result = before.to_owned();
            result.replace_range(*offset..*offset + old_text.len(), new_text);
            Ok(result)
        }
        _ => Err(invalid(
            "create target exists or this action has no text result",
        )),
    }
}

pub fn prepare_workspace_text(
    footprint: TextPublicationFootprintV1,
    facts: &TextPublicationFactsV1,
    result: &str,
) -> Result<TextPublicationEffectV1, WorkspaceEditErrorV1> {
    if !matches!(
        footprint.owner,
        TextPublicationOwnerV1::WorkspaceEdit { .. }
    ) {
        return Err(invalid("workspace owner required"));
    }
    crate::materials::prepare_text_publication_effect(footprint, facts, result).map_err(invalid)
}

pub fn prepare_workspace_file(
    request: &WorkspaceEditV1,
    source: &TextTargetFactsV1,
    destination: Option<&TextPublicationFactsV1>,
) -> Result<WorkspaceFileEffectV1, WorkspaceEditErrorV1> {
    let TextTargetStateV1::Regular { stamp, content } = &source.state else {
        return Err(invalid("source must be a regular file"));
    };
    if source.path != request.path || stamp.links != 1 || !content.utf8 || !content.nul_free {
        return Err(invalid("invalid source facts"));
    }
    match &request.action {
        WorkspaceEditActionV1::Remove {
            expected_content_sha256,
        } if expected_content_sha256 == &content.sha256 && destination.is_none() => {
            Ok(WorkspaceFileEffectV1::Remove {
                expected_source: source.clone(),
            })
        }
        WorkspaceEditActionV1::Move {
            destination: path,
            expected_content_sha256,
        } if expected_content_sha256 == &content.sha256 => {
            let facts = destination.ok_or_else(|| invalid("move destination facts missing"))?;
            let destination = &facts.target;
            if destination.path != *path
                || destination.root_identity != source.root_identity
                || destination.path == source.path
                || destination.state != TextTargetStateV1::Absent
            {
                return Err(invalid(
                    "move requires a distinct absent destination in the same root",
                ));
            }
            let mut directories = facts.missing_directories.clone();
            directories.sort_by(|a, b| a.as_str().split('/').cmp(b.as_str().split('/')));
            if directories.windows(2).any(|pair| pair[0] == pair[1])
                || directories.iter().any(|directory| {
                    !path
                        .as_str()
                        .starts_with(&format!("{}/", directory.as_str()))
                })
            {
                return Err(invalid(
                    "move may only create its exact missing destination ancestors",
                ));
            }
            Ok(WorkspaceFileEffectV1::Move {
                expected_source: source.clone(),
                expected_destination: destination.clone(),
                create_missing_directories: directories,
            })
        }
        _ => Err(invalid("expected source content does not match")),
    }
}

pub fn prepare_workspace_discard(
    footprint: &TextPublicationFootprintV1,
    observed: &TextPublicationDiscardFactsV1,
    aliases_namespace: bool,
) -> Result<TextPublicationDiscardEffectV1, WorkspaceEditErrorV1> {
    if aliases_namespace
        || !matches!(
            footprint.owner,
            TextPublicationOwnerV1::WorkspaceEdit { .. }
        )
        || footprint != &observed.footprint
        || observed.cleanup_safety != TextPublicationCleanupSafetyV1::FixedItemsObserved
    {
        return Err(invalid(
            "discard requires the exact bounded workspace reservation",
        ));
    }
    Ok(TextPublicationDiscardEffectV1 {
        footprint: footprint.clone(),
        observed_binding: observed.observed_binding.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use keelume_model::workspace::{TextContentFactsV1, TextFileStampV1};
    #[test]
    fn workspace_fragment_counts_overlaps_and_preserves_unrelated_text() {
        let mut request = WorkspaceEditV1 {
            generation_id: keelume_model::GenerationId::new(format!("sha256:{}", "1".repeat(64)))
                .unwrap(),
            actor_reference: keelume_model::DeclaredRef::new("worker/editor").unwrap(),
            attempt_id: keelume_model::AttemptId::new("A1").unwrap(),
            operation_id: Sha256Digest::new(format!("sha256:{}", "2".repeat(64))).unwrap(),
            path: keelume_model::RepoRelativePath::new("src/file.txt").unwrap(),
            action: WorkspaceEditActionV1::Replace {
                old_text: "aa".into(),
                new_text: "b".into(),
            },
        };
        assert!(workspace_result_text(&request, Some(b"aaa")).is_err());
        assert!(workspace_result_text(&request, Some(b"missing")).is_err());
        request.action = WorkspaceEditActionV1::Replace {
            old_text: "old◆".into(),
            new_text: "new◇".into(),
        };
        assert_eq!(
            workspace_result_text(&request, Some("else◆\nold◆\nkeep◇".as_bytes())).unwrap(),
            "else◆\nnew◇\nkeep◇"
        );
        assert_move_parent_effect_is_bounded(request);
    }

    fn assert_move_parent_effect_is_bounded(mut request: WorkspaceEditV1) {
        let root = FileIdentity {
            device: 7,
            inode: 1,
        };
        let source = TextTargetFactsV1 {
            root_identity: root,
            path: request.path.clone(),
            state: TextTargetStateV1::Regular {
                stamp: TextFileStampV1 {
                    identity: FileIdentity {
                        device: 7,
                        inode: 2,
                    },
                    byte_length: 1,
                    mode: 0o640,
                    owner: 1,
                    group: 1,
                    links: 1,
                    modified: (0, 0),
                    changed: (0, 0),
                },
                content: TextContentFactsV1 {
                    sha256: request.operation_id.clone(),
                    byte_length: 1,
                    utf8: true,
                    nul_free: true,
                },
            },
        };
        let path = |s: &str| keelume_model::RepoRelativePath::new(s).unwrap();
        request.action = WorkspaceEditActionV1::Move {
            destination: path("new/deep/file.txt"),
            expected_content_sha256: request.operation_id.clone(),
        };
        let mut destination = TextPublicationFactsV1 {
            root_volume_uuid: None,
            target: TextTargetFactsV1 {
                root_identity: root,
                path: path("new/deep/file.txt"),
                state: TextTargetStateV1::Absent,
            },
            missing_directories: vec![path("new/deep"), path("new")],
        };
        let WorkspaceFileEffectV1::Move {
            create_missing_directories,
            ..
        } = prepare_workspace_file(&request, &source, Some(&destination)).unwrap()
        else {
            panic!("expected Move effect");
        };
        assert_eq!(
            create_missing_directories,
            vec![path("new"), path("new/deep")]
        );
        for invalid in ["sibling", "new/deep/file.txt", "new/deep"] {
            destination.missing_directories.push(path(invalid));
            assert!(prepare_workspace_file(&request, &source, Some(&destination)).is_err());
            destination.missing_directories.pop();
        }
    }
}

/// Cleanup uses the fresh outer caller while preserving the original reservation binding.
pub fn authorize_workspace_cleanup(
    source: &RuntimeGenerationFactsV1,
    lease: &ExecutionLeaseV1,
    context: &HookContextReceiptV1,
    scopes: &AttemptWorkspaceEditFactsV1,
    fresh: &WorkspaceEditV1,
    request_digest: &Sha256Digest,
    footprint: &TextPublicationFootprintV1,
    common_dir: FileIdentity,
    now_ms: i64,
) -> Result<(), WorkspaceEditErrorV1> {
    authorize_workspace_edit(
        source,
        lease,
        context,
        scopes,
        fresh,
        request_digest,
        footprint.root_identity,
        footprint.root_volume_uuid.as_deref(),
        common_dir,
        now_ms,
    )?;
    scopes
        .authorize(
            fresh,
            lease.attempt_id(),
            lease.attempt_state_root(),
            lease.attempt_record_root(),
            footprint.root_identity,
            common_dir,
            &[footprint.target.clone(), footprint.reservation.clone()],
        )
        .map_err(invalid)
}

/// Classification of current operands only. No persistent operation receipt exists.
pub fn inspect_workspace_file_state(
    request: &WorkspaceEditV1,
    source: &TextTargetStateV1,
    destination: Option<&TextTargetStateV1>,
) -> keelume_model::workspace::WorkspaceFileInspectionStateV1 {
    use keelume_model::workspace::WorkspaceFileInspectionStateV1 as State;
    let matches = |state: &TextTargetStateV1, expected: &Sha256Digest| matches!(state, TextTargetStateV1::Regular { content, .. } if &content.sha256 == expected);
    match &request.action {
        WorkspaceEditActionV1::Remove {
            expected_content_sha256,
        } if destination.is_none() => {
            if matches(source, expected_content_sha256) {
                State::Before
            } else if *source == TextTargetStateV1::Absent {
                State::After
            } else {
                State::Third
            }
        }
        WorkspaceEditActionV1::Move {
            expected_content_sha256,
            ..
        } => match destination {
            Some(TextTargetStateV1::Absent) if matches(source, expected_content_sha256) => {
                State::Before
            }
            Some(target)
                if *source == TextTargetStateV1::Absent
                    && matches(target, expected_content_sha256) =>
            {
                State::After
            }
            Some(_) => State::Third,
            None => State::Unknown,
        },
        _ => State::Unknown,
    }
}
