#![allow(dead_code)]

use std::{path::Path, process::Command};

use crate::project_bootstrap::service;
use keelume_engine::{BootstrapInitRequest, ProjectBootstrapErrorV1};
use keelume_git::{ProjectLocator, WorkspaceAuthority, WorkspaceRequest};
use keelume_model::{
    DeclaredRef, GitCommitId, ModelSchemaVersion, Project, ProjectId, Sha256Digest, ValidatedText,
};

pub struct RepositoryFixture {
    pub root: tempfile::TempDir,
    pub authority: WorkspaceAuthority,
}

pub fn current_cut(store: &keelume_store::Store) -> keelume_store::current_state::CurrentCutV2 {
    store
        .acquire_current_v2(&crate::read_view::acquisition::current_profile())
        .unwrap()
        .cut()
        .clone()
}

impl RepositoryFixture {
    pub fn new(project_id: &str) -> Self {
        let root = tempfile::tempdir().unwrap();
        init_repository(root.path());
        let authority = bind(root.path(), project_id);
        Self { root, authority }
    }

    pub fn execute(
        &self,
        project: Project,
        markdown: &str,
        actor: DeclaredRef,
        operation: u64,
    ) -> Result<keelume_engine::ProjectBootstrapReceiptV1, crate::error::AppError> {
        service::execute(
            &self.authority,
            request(project, markdown, actor, operation),
        )
        .map_err(crate::error::OwnerMutationError::into_app)
    }
}

pub fn init_repository(root: &Path) {
    git(root, &["init", "-q"]);
    git(root, &["config", "user.name", "CPB Test"]);
    git(
        root,
        &["config", "user.email", "keelume-test@example.invalid"],
    );
    git(root, &["commit", "--allow-empty", "-q", "-m", "initial"]);
}

pub fn bind(root: &Path, project_id: &str) -> WorkspaceAuthority {
    WorkspaceAuthority::bind(WorkspaceRequest {
        locator: ProjectLocator {
            project_id: ProjectId::new(project_id).unwrap(),
            canonical_root: root.to_owned(),
        },
        implementation_root: root.to_owned(),
        base_commit: head(root),
    })
    .unwrap()
}

pub fn head(root: &Path) -> GitCommitId {
    GitCommitId::new(git_output(root, &["rev-parse", "HEAD"])).unwrap()
}

pub fn git(root: &Path, args: &[&str]) {
    let output = Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

pub fn git_output(root: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

pub fn project(id: &str, name: &str) -> Project {
    Project {
        schema_version: ModelSchemaVersion::V1,
        id: ProjectId::new(id).unwrap(),
        name: ValidatedText::new(name).unwrap(),
    }
}

pub fn actor(id: &str) -> DeclaredRef {
    DeclaredRef::new(id).unwrap()
}

pub fn operation(value: u64) -> Sha256Digest {
    Sha256Digest::new(format!("sha256:{value:064x}")).unwrap()
}

/// These fixtures contain only initial-epoch operations, never a current-epoch fallback.
pub fn operation_address(
    generation_id: &keelume_model::GenerationId,
    value: u64,
) -> keelume_model::event::OperationAddress {
    keelume_model::event::OperationAddress::Public(keelume_model::event::OperationKey {
        generation_id: generation_id.clone(),
        operation_epoch: keelume_model::OperationEpoch::INITIAL,
        operation_id: operation(value),
    })
}

pub fn request(
    project: Project,
    markdown: &str,
    actor: DeclaredRef,
    operation_id: u64,
) -> BootstrapInitRequest {
    try_request(project, markdown, actor, operation_id).unwrap()
}

pub fn try_request(
    project: Project,
    markdown: &str,
    actor: DeclaredRef,
    operation_id: u64,
) -> Result<BootstrapInitRequest, ProjectBootstrapErrorV1> {
    BootstrapInitRequest::from_json(
        &serde_json::to_vec(&serde_json::json!({
            "protocol": keelume_model::NG_PROTOCOL,
            "schema_version": 2,
            "generation_id": null,
            "operation_epoch": null,
            "operation_id": operation(operation_id),
            "project": project,
            "actor_reference": actor,
            "markdown_body": markdown,
            "provenance": [],
        }))
        .unwrap(),
    )
}

/// A real prepared Project binding without a genesis event: not an empty,
/// unidentified legacy Store or a fabricated downstream owner publication.
pub fn initialize_orphan(
    root: &Path,
    request: &BootstrapInitRequest,
) -> (keelume_store::Store, keelume_store::lock::WriterLease) {
    let prepared = request.prepare().unwrap();
    let (store, lease, _) = keelume_store::Store::initialize_current_v2(
        keelume_store::StoreRoot::new(root.to_owned()),
        keelume_store::artifact::ArtifactDraft {
            protocol: prepared.protocol().to_owned(),
            generation_id: prepared.generation_id().clone(),
            work_package_candidate_publication: None,
            plan_candidate_publication: None,
            project_init: Some(prepared.project_init()),
            payload: prepared.declaration(),
            semantic_json: prepared.semantic_json().clone(),
            markdown_body: prepared.markdown_body().to_owned(),
        },
        &crate::read_view::acquisition::current_profile(),
    )
    .unwrap();
    (store, lease)
}

pub fn authority_tree(
    root: &Path,
) -> std::collections::BTreeMap<std::path::PathBuf, (u32, Vec<u8>)> {
    use std::os::unix::fs::PermissionsExt;
    fn walk(
        root: &Path,
        path: &Path,
        result: &mut std::collections::BTreeMap<std::path::PathBuf, (u32, Vec<u8>)>,
    ) {
        let metadata = std::fs::symlink_metadata(path).unwrap();
        let bytes = if metadata.file_type().is_symlink() {
            std::fs::read_link(path)
                .unwrap()
                .as_os_str()
                .as_encoded_bytes()
                .to_vec()
        } else if metadata.is_file() {
            std::fs::read(path).unwrap()
        } else {
            Vec::new()
        };
        result.insert(
            path.strip_prefix(root).unwrap().to_owned(),
            (metadata.permissions().mode(), bytes),
        );
        if metadata.is_dir() {
            for entry in std::fs::read_dir(path).unwrap() {
                walk(root, &entry.unwrap().path(), result);
            }
        }
    }
    let mut result = std::collections::BTreeMap::new();
    walk(root, root, &mut result);
    result
}

pub fn empty_selection() -> keelume_engine::ActiveSelection {
    keelume_engine::ActiveSelection {
        selected_plan: None,
        work_package_specs: Vec::new(),
    }
}
