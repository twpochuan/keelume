use std::path::{Path, PathBuf};

use keelume_model::workspace::FileIdentity;
use keelume_model::{
    GitCommitId, GitHead, OpaqueLocator, ProjectId, ValidatedText, WorkspaceBinding,
};
use serde::{Deserialize, Serialize};

use crate::{
    error::{GitAuthorityError, GitAuthorityErrorCode},
    git,
    identity::identity,
};

/// Explicit project identity and canonical checkout root.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectLocator {
    pub project_id: ProjectId,
    pub canonical_root: PathBuf,
}

/// Complete caller request for binding one implementation checkout.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkspaceRequest {
    pub locator: ProjectLocator,
    pub implementation_root: PathBuf,
    pub base_commit: GitCommitId,
}

/// Read-only revalidation semantics selected by the lifecycle owner.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RevalidationMode {
    PinnedHead,
    BaseAncestor,
}

/// Shared repository identity of canonical and implementation worktrees.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RepositoryIdentity {
    pub common_dir: PathBuf,
    pub common_dir_identity: FileIdentity,
}

/// An object in a qualified local APFS volume, observed through one open directory.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DurableDirectoryBinding {
    pub path: PathBuf,
    pub volume_uuid: String,
    pub inode: u64,
}

impl DurableDirectoryBinding {
    /// Observe only the selected role. The descriptor must still match the live identity.
    pub fn volume_uuid(
        path: &Path,
        expected: FileIdentity,
    ) -> Result<Option<String>, GitAuthorityError> {
        crate::identity::volume_uuid(path, expected)
    }

    /// During external-effect classification an inode collision on an
    /// unqualified volume cannot establish separation from this directory.
    pub fn may_be_directory(
        &self,
        path: &Path,
        identity: FileIdentity,
    ) -> Result<bool, GitAuthorityError> {
        Ok(identity.inode == self.inode
            && crate::identity::volume_uuid(path, identity)?
                .is_none_or(|uuid| uuid == self.volume_uuid))
    }
}

/// Persistent locations of the five roles in a physical worktree pair.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DurableRootBinding {
    pub canonical_root: DurableDirectoryBinding,
    pub implementation_root: DurableDirectoryBinding,
    pub canonical_git_dir: DurableDirectoryBinding,
    pub implementation_git_dir: DurableDirectoryBinding,
    pub common_dir: DurableDirectoryBinding,
}

/// Physical checkout and repository facts for installation before genesis.
/// Observation and revalidation do not acquire lifecycle or write authority.
#[derive(Clone, Debug)]
pub struct PhysicalRoots {
    canonical: RootFacts,
    implementation: RootFacts,
    repository: RepositoryIdentity,
}

/// Validated explicit-root Git authority. Fields cannot be constructed directly.
#[derive(Debug)]
pub struct WorkspaceAuthority {
    git_locality: git::Locality,
    binding: WorkspaceBinding,
    canonical_root: PathBuf,
    implementation_root: PathBuf,
    canonical_root_identity: FileIdentity,
    implementation_root_identity: FileIdentity,
    canonical_git_dir: PathBuf,
    canonical_git_dir_identity: FileIdentity,
    implementation_git_dir: PathBuf,
    implementation_git_dir_identity: FileIdentity,
    repository: RepositoryIdentity,
}

/// Checked local canonical checkout facts, independent of any implementation
/// worktree or HEAD. This is not proof of domain authority or global freshness.
#[derive(Debug)]
pub struct CanonicalAuthority {
    project_id: ProjectId,
    facts: RootFacts,
    repository: RepositoryIdentity,
}

#[derive(Clone, Debug)]
struct RootFacts {
    root: PathBuf,
    root_identity: FileIdentity,
    git_dir: PathBuf,
    git_dir_identity: FileIdentity,
    common_dir: PathBuf,
    common_dir_identity: FileIdentity,
}

fn observe_durable_roles(
    roles: [(&Path, FileIdentity); 5],
) -> Result<Option<DurableRootBinding>, GitAuthorityError> {
    let mut seen = std::collections::BTreeMap::<
        PathBuf,
        (FileIdentity, Option<DurableDirectoryBinding>),
    >::new();
    let mut directory = |path: &Path, expected: FileIdentity| {
        if let Some((prior, observation)) = seen.get(path) {
            validate_root_identity(*prior, expected)?;
            return Ok::<_, GitAuthorityError>(observation.clone());
        }
        let observation = crate::identity::volume_uuid(path, expected)?.map(|volume_uuid| {
            DurableDirectoryBinding {
                path: path.to_owned(),
                volume_uuid,
                inode: expected.inode,
            }
        });
        seen.insert(path.to_owned(), (expected, observation.clone()));
        Ok(observation)
    };
    let canonical_root = directory(roles[0].0, roles[0].1)?;
    let implementation_root = directory(roles[1].0, roles[1].1)?;
    let canonical_git_dir = directory(roles[2].0, roles[2].1)?;
    let implementation_git_dir = directory(roles[3].0, roles[3].1)?;
    let common_dir = directory(roles[4].0, roles[4].1)?;
    match (
        canonical_root,
        implementation_root,
        canonical_git_dir,
        implementation_git_dir,
        common_dir,
    ) {
        (
            Some(canonical_root),
            Some(implementation_root),
            Some(canonical_git_dir),
            Some(implementation_git_dir),
            Some(common_dir),
        ) => Ok(Some(DurableRootBinding {
            canonical_root,
            implementation_root,
            canonical_git_dir,
            implementation_git_dir,
            common_dir,
        })),
        _ => Ok(None),
    }
}

impl PhysicalRoots {
    /// Physical locations held by the ordinary worktree include Git administration
    /// outside its working directory when it is a linked worktree.
    pub fn delivery_paths(&self) -> [&std::path::Path; 3] {
        [
            self.canonical_root(),
            self.canonical_git_dir(),
            &self.repository().common_dir,
        ]
    }

    pub fn is_disjoint_delivery_path(&self, path: &std::path::Path) -> bool {
        self.delivery_paths()
            .into_iter()
            .all(|root| !path.starts_with(root) && !root.starts_with(path))
    }

    /// A private generation may use linked private worktrees. Its ordinary
    /// delivery checkout must have independent object storage and no alternates.
    pub fn require_separate_delivery(&self, delivery: &Self) -> Result<(), GitAuthorityError> {
        use std::{fs, os::unix::fs::MetadataExt};
        for private in [
            self.canonical_root(),
            self.implementation_root(),
            &self.repository().common_dir,
        ] {
            if !delivery.is_disjoint_delivery_path(private) {
                return Err(GitAuthorityError::new(
                    GitAuthorityErrorCode::InvalidRoot,
                    "private and delivery roots must be disjoint",
                ));
            }
        }
        let mut objects = std::collections::BTreeSet::new();
        for repository in [self.repository(), delivery.repository()] {
            let path = repository.common_dir.join("objects");
            let actual = fs::canonicalize(&path).map_err(|e| GitAuthorityError::io(&path, e))?;
            let meta = fs::metadata(&path).map_err(|e| GitAuthorityError::io(&path, e))?;
            if actual != path || !meta.is_dir() || !objects.insert((meta.dev(), meta.ino())) {
                return Err(GitAuthorityError::at_path(
                    GitAuthorityErrorCode::InvalidRoot,
                    path,
                    "select independent local Git object databases",
                ));
            }
            for entry in ["info/alternates", "info/http-alternates"] {
                let file = actual.join(entry);
                match fs::symlink_metadata(&file) {
                    Ok(metadata) if metadata.is_file() && metadata.len() == 0 => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Ok(_) => {
                        return Err(GitAuthorityError::at_path(
                            GitAuthorityErrorCode::InvalidRoot,
                            file,
                            "project delivery cannot use alternate object databases",
                        ));
                    }
                    Err(error) => return Err(GitAuthorityError::io(&file, error)),
                }
            }
        }
        self.revalidate()?;
        delivery.revalidate()
    }
    /// Establish the committed, empty private Git root required by the genesis
    /// writer. Existing committed repositories keep their own history and index.
    pub fn prepare_private_bootstrap(&self, root: &Path) -> Result<(), GitAuthorityError> {
        use std::{
            fs,
            os::unix::fs::{DirBuilderExt, MetadataExt},
        };
        let parent = root.parent().ok_or_else(|| {
            GitAuthorityError::new(
                GitAuthorityErrorCode::InvalidRoot,
                "select an absolute private project directory",
            )
        })?;
        let invalid =
            |detail| GitAuthorityError::at_path(GitAuthorityErrorCode::InvalidRoot, root, detail);
        if !root.is_absolute()
            || fs::canonicalize(parent).map_err(|e| GitAuthorityError::io(parent, e))? != parent
            || !self.is_disjoint_delivery_path(root)
        {
            return Err(invalid(
                "private bootstrap location must be physical and disjoint from the delivery checkout",
            ));
        }
        let parent_metadata = fs::metadata(parent).map_err(|e| GitAuthorityError::io(parent, e))?;
        if parent_metadata.uid() != unsafe { libc::geteuid() }
            || parent_metadata.mode() & 0o022 != 0
        {
            return Err(invalid(
                "the owner of the private directory must control its parent",
            ));
        }
        match fs::symlink_metadata(root) {
            Ok(metadata) if metadata.is_dir() => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(root)
                    .map_err(|e| GitAuthorityError::io(root, e))?;
            }
            Ok(_) => {
                return Err(invalid(
                    "the chosen private directory is not a physical directory",
                ));
            }
            Err(error) => return Err(GitAuthorityError::io(root, error)),
        }
        let meta = fs::metadata(root).map_err(|e| GitAuthorityError::io(root, e))?;
        if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o777 != 0o700 {
            return Err(invalid(
                "choose an account-owned private directory with mode 0700",
            ));
        }
        let names = fs::read_dir(root)
            .map_err(|e| GitAuthorityError::io(root, e))?
            .map(|item| item.map(|entry| entry.file_name()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| GitAuthorityError::io(root, e))?;
        if names.is_empty() {
            git::private_write(root, &[], &["init", "--quiet", "--template="])?;
        }
        let private = PhysicalRoots::observe(root, root)?;
        private.require_separate_delivery(self)?;
        let head = git::fixed_local_probe(root, &["rev-parse", "--verify", "HEAD^{commit}"])?;
        if head.status == 0 {
            return Ok(());
        }
        if names.iter().any(|name| name != ".git")
            || private
                .canonical_git_dir()
                .join("index")
                .try_exists()
                .map_err(|e| GitAuthorityError::io(root, e))?
        {
            return Err(invalid(
                "an unborn private checkout must have no selected files or staged work",
            ));
        }
        let refs = git::fixed_local_probe(root, &["for-each-ref", "--format=%(refname)"])?;
        if refs.status != 0 || !refs.stdout.is_empty() {
            return Err(invalid(
                "cannot initialize an existing private history with an unborn HEAD",
            ));
        }
        git::private_write(
            root,
            &[],
            &[
                "-c",
                "user.name=Keelume",
                "-c",
                "user.email=keelume@localhost",
                "commit",
                "--quiet",
                "--allow-empty",
                "--only",
                "-m",
                "Initialize private Project workspace",
            ],
        )?;
        private.revalidate()
    }

    /// Internal exact-path acquisition view. Public callers retain the actual roots.
    pub(crate) fn implementation_path_view(&self) -> Self {
        Self {
            canonical: self.implementation.clone(),
            implementation: self.implementation.clone(),
            repository: self.repository.clone(),
        }
    }

    /// Observe only the two explicit worktree roots, without resolving HEAD or
    /// loading the index, worktree contents or project state.
    pub fn observe(
        canonical_root: &Path,
        implementation_root: &Path,
    ) -> Result<Self, GitAuthorityError> {
        let (canonical, implementation) =
            discover_physical_roots(canonical_root, implementation_root)?;
        if canonical.common_dir != implementation.common_dir
            || canonical.common_dir_identity != implementation.common_dir_identity
        {
            return Err(GitAuthorityError::new(
                GitAuthorityErrorCode::DifferentRepository,
                "canonical and implementation roots do not share one Git common directory",
            ));
        }
        let repository = RepositoryIdentity {
            common_dir: canonical.common_dir.clone(),
            common_dir_identity: canonical.common_dir_identity,
        };
        Ok(Self {
            canonical,
            implementation,
            repository,
        })
    }

    pub fn canonical_root(&self) -> &Path {
        &self.canonical.root
    }

    pub fn implementation_root(&self) -> &Path {
        &self.implementation.root
    }

    pub fn canonical_root_identity(&self) -> FileIdentity {
        self.canonical.root_identity
    }

    pub fn implementation_root_identity(&self) -> FileIdentity {
        self.implementation.root_identity
    }

    pub fn canonical_git_dir(&self) -> &Path {
        &self.canonical.git_dir
    }

    pub fn implementation_git_dir(&self) -> &Path {
        &self.implementation.git_dir
    }

    pub fn canonical_git_dir_identity(&self) -> FileIdentity {
        self.canonical.git_dir_identity
    }

    pub fn implementation_git_dir_identity(&self) -> FileIdentity {
        self.implementation.git_dir_identity
    }

    pub fn repository(&self) -> &RepositoryIdentity {
        &self.repository
    }

    /// Capture each distinct directory once. An unsupported volume supplies no
    /// durable binding. Current-transaction revalidation still uses device/inode.
    pub fn durable_binding(&self) -> Result<Option<DurableRootBinding>, GitAuthorityError> {
        observe_durable_roles([
            (self.canonical_root(), self.canonical_root_identity()),
            (
                self.implementation_root(),
                self.implementation_root_identity(),
            ),
            (self.canonical_git_dir(), self.canonical_git_dir_identity()),
            (
                self.implementation_git_dir(),
                self.implementation_git_dir_identity(),
            ),
            (
                &self.repository.common_dir,
                self.repository.common_dir_identity,
            ),
        ])
    }

    /// Rediscover the same physical pair at the caller's next effect boundary.
    /// All root and Git directory identities must still match this observation.
    pub fn revalidate(&self) -> Result<(), GitAuthorityError> {
        let (canonical, implementation) =
            discover_physical_roots(&self.canonical.root, &self.implementation.root)?;
        validate_root_identity(self.canonical.root_identity, canonical.root_identity)?;
        validate_root_identity(
            self.implementation.root_identity,
            implementation.root_identity,
        )?;
        validate_common_directory(&self.repository, &canonical)?;
        validate_common_directory(&self.repository, &implementation)?;
        validate_git_directory(
            &self.canonical.git_dir,
            self.canonical.git_dir_identity,
            &canonical,
        )?;
        validate_git_directory(
            &self.implementation.git_dir,
            self.implementation.git_dir_identity,
            &implementation,
        )
    }
}

impl CanonicalAuthority {
    pub fn bind(locator: ProjectLocator) -> Result<Self, GitAuthorityError> {
        let facts = discover_root(&locator.canonical_root)?;
        Ok(Self {
            project_id: locator.project_id,
            repository: RepositoryIdentity {
                common_dir: facts.common_dir.clone(),
                common_dir_identity: facts.common_dir_identity,
            },
            facts,
        })
    }

    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }

    pub fn canonical_root(&self) -> &Path {
        &self.facts.root
    }

    pub fn canonical_root_identity(&self) -> FileIdentity {
        self.facts.root_identity
    }

    pub fn git_dir(&self) -> &Path {
        &self.facts.git_dir
    }

    pub fn git_dir_identity(&self) -> FileIdentity {
        self.facts.git_dir_identity
    }

    pub fn repository(&self) -> &RepositoryIdentity {
        &self.repository
    }

    /// Rediscover this exact local checkout, without reading implementation
    /// state. A changed physical binding requires a new explicit observation.
    pub fn revalidate(&self) -> Result<(), GitAuthorityError> {
        let current = discover_root(&self.facts.root)?;
        validate_root_identity(self.facts.root_identity, current.root_identity)?;
        validate_common_directory(&self.repository, &current)?;
        validate_git_directory(&self.facts.git_dir, self.facts.git_dir_identity, &current)
    }
}

impl WorkspaceAuthority {
    /// Only the named members of a checked first genesis may enter an empty
    /// root commit's successor. Keep unrelated index entries and working files.
    pub fn save_private_genesis_paths(
        &self,
        paths: &[keelume_model::RepoRelativePath],
    ) -> Result<keelume_model::GitCommitId, GitAuthorityError> {
        let root = self.canonical_root();
        let bad =
            |reason| GitAuthorityError::at_path(GitAuthorityErrorCode::ProtectedPath, root, reason);
        self.revalidate(RevalidationMode::PinnedHead)?;
        let tree = git::fixed_local_probe(root, &["ls-tree", "-z", "HEAD"])?;
        if tree.status != 0 || !tree.stdout.is_empty() || root != self.implementation_root() {
            return Err(bad("private genesis needs an empty, same-root base"));
        }
        let mut selected: Vec<&str> = Vec::with_capacity(paths.len());
        for path in paths {
            let path = path.as_str();
            if !path.starts_with(".keelume/") || path.starts_with(".keelume/.runtime/") {
                return Err(bad(
                    "private genesis cannot stage outside its canonical members",
                ));
            }
            selected.push(path);
        }
        // A staged preimage that differs from the checked live bytes belongs to
        // the operator. Stage only missing operands or the same resumed bytes.
        let mut diff = vec!["diff", "--quiet", "--no-ext-diff", "--"];
        diff.extend_from_slice(&selected);
        let before = git::fixed_local_probe(root, &diff)?;
        if before.status != 0 {
            return Err(bad(
                "a selected private genesis path has a conflicting index preimage",
            ));
        }
        let config = [
            "-c",
            "core.attributesFile=/dev/null",
            "-c",
            "user.name=Keelume",
            "-c",
            "user.email=keelume@localhost",
        ];
        let mut add = vec!["add", "--"];
        add.extend_from_slice(&selected);
        git::private_write(root, &config, &add)?;
        self.revalidate(RevalidationMode::PinnedHead)?;
        let mut commit = vec![
            "commit",
            "--only",
            "--quiet",
            "-m",
            "Record private Project genesis",
            "--",
        ];
        commit.extend_from_slice(&selected);
        git::private_write(root, &config, &commit)?;
        let head = git::fixed_local_probe(root, &["rev-parse", "--verify", "HEAD^{commit}"])?;
        let text =
            std::str::from_utf8(&head.stdout).map_err(|_| bad("private HEAD is not text"))?;
        if head.status != 0 {
            return Err(git::command_error(root, &["rev-parse"], &head));
        }
        keelume_model::GitCommitId::new(text.trim()).map_err(|e| {
            GitAuthorityError::new(GitAuthorityErrorCode::InvalidGitOutput, e.to_string())
        })
    }

    pub fn durable_binding(&self) -> Result<Option<DurableRootBinding>, GitAuthorityError> {
        observe_durable_roles([
            (self.canonical_root(), self.canonical_root_identity()),
            (
                self.implementation_root(),
                self.implementation_root_identity(),
            ),
            (&self.canonical_git_dir, self.canonical_git_dir_identity),
            (
                self.implementation_git_dir(),
                self.implementation_git_dir_identity(),
            ),
            (
                &self.repository.common_dir,
                self.repository.common_dir_identity,
            ),
        ])
    }

    /// Binds only the two caller-provided worktree roots and an exact current base.
    pub fn bind(request: WorkspaceRequest) -> Result<Self, GitAuthorityError> {
        let (canonical, implementation, pending_head) = discover_roots(
            &request.locator.canonical_root,
            &request.implementation_root,
            git::Locality::Ordinary,
        )?;
        if canonical.common_dir != implementation.common_dir
            || canonical.common_dir_identity != implementation.common_dir_identity
        {
            return Err(GitAuthorityError::new(
                GitAuthorityErrorCode::DifferentRepository,
                "canonical and implementation roots do not share one Git common directory",
            ));
        }

        let head = discover_head(&implementation.root, pending_head)?;
        verify_base_object(&implementation.root, &request.base_commit)?;
        if head_commit(&head) != &request.base_commit {
            return Err(GitAuthorityError::new(
                GitAuthorityErrorCode::StaleBase,
                "base commit does not equal current implementation HEAD",
            ));
        }
        Self::from_observed(
            request.locator.project_id,
            request.base_commit,
            canonical,
            implementation,
            head,
            git::Locality::Ordinary,
        )
    }

    /// Choose the current base from this observation, not a second App probe.
    /// This does not authorize later effects or replace their revalidation.
    pub fn bind_current(
        locator: ProjectLocator,
        implementation_root: PathBuf,
    ) -> Result<Self, GitAuthorityError> {
        Self::bind_current_using(locator, implementation_root, git::Locality::Ordinary)
    }

    /// Save observes only physically present objects, starting with root and HEAD discovery.
    pub(crate) fn bind_current_for_save(
        locator: ProjectLocator,
        implementation_root: PathBuf,
    ) -> Result<Self, GitAuthorityError> {
        Self::bind_current_using(locator, implementation_root, git::Locality::Save)
    }

    fn bind_current_using(
        locator: ProjectLocator,
        implementation_root: PathBuf,
        locality: git::Locality,
    ) -> Result<Self, GitAuthorityError> {
        let (canonical, implementation, pending_head) =
            discover_roots(&locator.canonical_root, &implementation_root, locality)?;
        if canonical.common_dir != implementation.common_dir
            || canonical.common_dir_identity != implementation.common_dir_identity
        {
            return Err(GitAuthorityError::new(
                GitAuthorityErrorCode::DifferentRepository,
                "canonical and implementation roots do not share one Git common directory",
            ));
        }
        let head = discover_head_using(&implementation.root, pending_head, locality)?;
        // discover_head resolves HEAD^{commit}; this identical object needs no
        // separate type probe. Explicit caller-supplied bases still use bind.
        let base_commit = head_commit(&head).clone();
        Self::from_observed(
            locator.project_id,
            base_commit,
            canonical,
            implementation,
            head,
            locality,
        )
    }

    fn from_observed(
        project_id: ProjectId,
        base_commit: GitCommitId,
        canonical: RootFacts,
        implementation: RootFacts,
        head: GitHead,
        git_locality: git::Locality,
    ) -> Result<Self, GitAuthorityError> {
        let binding = WorkspaceBinding {
            project_id,
            canonical_root: locator(&canonical.root)?,
            implementation_root: locator(&implementation.root)?,
            git_common_dir: locator(&implementation.common_dir)?,
            head,
            base_commit,
        };
        Ok(Self {
            git_locality,
            binding,
            canonical_root: canonical.root,
            implementation_root: implementation.root,
            canonical_root_identity: canonical.root_identity,
            implementation_root_identity: implementation.root_identity,
            canonical_git_dir: canonical.git_dir,
            canonical_git_dir_identity: canonical.git_dir_identity,
            implementation_git_dir: implementation.git_dir,
            implementation_git_dir_identity: implementation.git_dir_identity,
            repository: RepositoryIdentity {
                common_dir: implementation.common_dir,
                common_dir_identity: implementation.common_dir_identity,
            },
        })
    }

    pub fn binding(&self) -> &WorkspaceBinding {
        &self.binding
    }

    /// Used only by the controlled-save completion producer. Preserve every
    /// root/directory identity and base, and accept one exact branch transition.
    /// This does not broaden PinnedHead or admit arbitrary ancestor advancement.
    pub(crate) fn after_saved_head(
        &self,
        before: &GitHead,
        candidate: &GitCommitId,
    ) -> Result<Self, GitAuthorityError> {
        let GitHead::Branch { name, .. } = before else {
            return Err(GitAuthorityError::new(
                GitAuthorityErrorCode::StaleBase,
                "controlled save requires an original branch",
            ));
        };
        let after = GitHead::Branch {
            name: name.clone(),
            commit: candidate.clone(),
        };
        if self.binding.head != *before && self.binding.head != after {
            return Err(head_change_error(before, &self.binding.head));
        }
        let mut binding = self.binding.clone();
        binding.head = after;
        let next = Self {
            git_locality: self.git_locality,
            binding,
            canonical_root: self.canonical_root.clone(),
            implementation_root: self.implementation_root.clone(),
            canonical_root_identity: self.canonical_root_identity,
            implementation_root_identity: self.implementation_root_identity,
            canonical_git_dir: self.canonical_git_dir.clone(),
            canonical_git_dir_identity: self.canonical_git_dir_identity,
            implementation_git_dir: self.implementation_git_dir.clone(),
            implementation_git_dir_identity: self.implementation_git_dir_identity,
            repository: self.repository.clone(),
        };
        next.revalidate(RevalidationMode::PinnedHead)?;
        Ok(next)
    }

    pub fn canonical_root(&self) -> &Path {
        &self.canonical_root
    }

    pub fn implementation_root(&self) -> &Path {
        &self.implementation_root
    }

    pub const fn canonical_root_identity(&self) -> FileIdentity {
        self.canonical_root_identity
    }

    pub const fn implementation_root_identity(&self) -> FileIdentity {
        self.implementation_root_identity
    }

    pub fn implementation_git_dir(&self) -> &Path {
        &self.implementation_git_dir
    }

    pub const fn implementation_git_dir_identity(&self) -> FileIdentity {
        self.implementation_git_dir_identity
    }

    pub fn repository(&self) -> &RepositoryIdentity {
        &self.repository
    }

    /// Revalidates all root/Git identities and returns this read's current HEAD.
    pub fn revalidate(&self, mode: RevalidationMode) -> Result<GitHead, GitAuthorityError> {
        let (canonical, implementation, pending_head) = discover_roots(
            &self.canonical_root,
            &self.implementation_root,
            self.git_locality,
        )?;
        validate_root_identity(self.canonical_root_identity, canonical.root_identity)?;
        validate_root_identity(
            self.implementation_root_identity,
            implementation.root_identity,
        )?;
        validate_common_directory(&self.repository, &canonical)?;
        validate_common_directory(&self.repository, &implementation)?;
        validate_git_directory(
            &self.canonical_git_dir,
            self.canonical_git_dir_identity,
            &canonical,
        )?;
        validate_git_directory(
            &self.implementation_git_dir,
            self.implementation_git_dir_identity,
            &implementation,
        )?;

        let current =
            discover_head_using(&self.implementation_root, pending_head, self.git_locality)?;
        match mode {
            RevalidationMode::PinnedHead => {
                if current != self.binding.head {
                    return Err(head_change_error(&self.binding.head, &current));
                }
            }
            RevalidationMode::BaseAncestor => {
                ensure_same_head_mode(&self.binding.head, &current)?;
                let output = self.git_locality.run(
                    &self.implementation_root,
                    &[
                        "merge-base",
                        "--is-ancestor",
                        self.binding.base_commit.as_str(),
                        head_commit(&current).as_str(),
                    ],
                )?;
                match output.status {
                    0 => {}
                    1 => {
                        return Err(GitAuthorityError::new(
                            GitAuthorityErrorCode::StaleBase,
                            "bound base is not an ancestor of current HEAD",
                        ));
                    }
                    _ => {
                        return Err(git::command_error(
                            &self.implementation_root,
                            &["merge-base", "--is-ancestor"],
                            &output,
                        ));
                    }
                }
            }
        }
        Ok(current)
    }

    pub(crate) fn index_path(&self) -> PathBuf {
        self.implementation_git_dir.join("index")
    }
}

fn validate_root_identity(
    expected: FileIdentity,
    current: FileIdentity,
) -> Result<(), GitAuthorityError> {
    if expected != current {
        return Err(GitAuthorityError::new(
            GitAuthorityErrorCode::RootIdentityChanged,
            "a bound worktree root device/inode changed",
        ));
    }
    Ok(())
}

fn validate_common_directory(
    expected: &RepositoryIdentity,
    current: &RootFacts,
) -> Result<(), GitAuthorityError> {
    if expected.common_dir != current.common_dir
        || expected.common_dir_identity != current.common_dir_identity
    {
        return Err(GitAuthorityError::new(
            GitAuthorityErrorCode::CommonDirChanged,
            "Git common directory identity changed",
        ));
    }
    Ok(())
}

fn validate_git_directory(
    expected: &Path,
    identity: FileIdentity,
    current: &RootFacts,
) -> Result<(), GitAuthorityError> {
    if expected != current.git_dir || identity != current.git_dir_identity {
        return Err(GitAuthorityError::new(
            GitAuthorityErrorCode::GitDirChanged,
            "bound Git directory identity changed",
        ));
    }
    Ok(())
}

const IMPLEMENTATION_DISCOVERY_ARGUMENTS: [&str; 6] = [
    "rev-parse",
    "--show-toplevel",
    "--git-dir",
    "--git-common-dir",
    "--verify",
    "HEAD^{commit}",
];

fn discover_physical_roots(
    canonical_input: &Path,
    implementation_input: &Path,
) -> Result<(RootFacts, RootFacts), GitAuthorityError> {
    let canonical = discover_physical_root(canonical_input)?;
    // Share only this observation of identical explicit inputs. Revalidation
    // performs a fresh discovery; distinct input spellings are checked separately.
    if canonical_input == implementation_input {
        return Ok((canonical.clone(), canonical));
    }
    let implementation = discover_physical_root(implementation_input)?;
    Ok((canonical, implementation))
}

fn discover_roots(
    canonical_input: &Path,
    implementation_input: &Path,
    locality: git::Locality,
) -> Result<(RootFacts, RootFacts, git::GitOutput), GitAuthorityError> {
    // Identical explicit roots share this observation only. A later bind or
    // revalidation always rediscovers it; distinct inputs are checked separately.
    if canonical_input == implementation_input {
        let (implementation, pending_head) =
            discover_implementation_root(implementation_input, locality)?;
        return Ok((implementation.clone(), implementation, pending_head));
    }
    let canonical = discover_root_using(canonical_input, locality)?;
    let (implementation, pending_head) =
        discover_implementation_root(implementation_input, locality)?;
    Ok((canonical, implementation, pending_head))
}

fn discover_implementation_root(
    input: &Path,
    locality: git::Locality,
) -> Result<(RootFacts, git::GitOutput), GitAuthorityError> {
    let root = canonicalize_root_input(input)?;
    let output = locality.run(&root, &IMPLEMENTATION_DISCOVERY_ARGUMENTS)?;
    let (paths, pending_head) = split_root_head_output(&root, output)?;
    let facts = observe_root_paths(root, paths)?;
    Ok((facts, pending_head))
}

fn split_root_head_output(
    root: &Path,
    mut output: git::GitOutput,
) -> Result<([String; 3], git::GitOutput), GitAuthorityError> {
    let mut lines = output.stdout.split_inclusive(|byte| *byte == b'\n');
    let mut path_end = 0;
    for _ in 0..3 {
        match lines.next() {
            Some(line) => path_end += line.len(),
            None => {
                return Err(if output.status != 0 {
                    GitAuthorityError::at_path(
                        GitAuthorityErrorCode::NotWorktreeRoot,
                        root,
                        git::command_error(root, &IMPLEMENTATION_DISCOVERY_ARGUMENTS, &output)
                            .detail,
                    )
                } else {
                    GitAuthorityError::at_path(
                        GitAuthorityErrorCode::InvalidGitOutput,
                        root,
                        "Git root discovery must return exactly three paths",
                    )
                });
            }
        }
    }
    let paths = parse_root_paths(root, &output.stdout[..path_end])?;
    // HEAD may already have failed or be malformed. Keep its original status
    // and bytes unresolved until the caller checks repository/root identities.
    // Only path records receive parse_root_paths' CRLF normalization.
    let head_bytes = output.stdout.split_off(path_end);
    output.stdout = head_bytes;
    Ok((paths, output))
}

fn canonicalize_root_input(input: &Path) -> Result<PathBuf, GitAuthorityError> {
    let root = std::fs::canonicalize(input).map_err(|error| {
        GitAuthorityError::at_path(GitAuthorityErrorCode::InvalidRoot, input, error.to_string())
    })?;
    if !root.is_dir() {
        return Err(GitAuthorityError::at_path(
            GitAuthorityErrorCode::InvalidRoot,
            &root,
            "workspace root is not a directory",
        ));
    }
    validate_path_text(&root)?;
    Ok(root)
}

fn discover_physical_root(input: &Path) -> Result<RootFacts, GitAuthorityError> {
    let root = canonicalize_root_input(input)?;
    let output = git::physical_root_discovery(&root)?;
    finish_root_discovery(root, output)
}

fn discover_root(input: &Path) -> Result<RootFacts, GitAuthorityError> {
    discover_root_using(input, git::Locality::Ordinary)
}

fn discover_root_using(
    input: &Path,
    locality: git::Locality,
) -> Result<RootFacts, GitAuthorityError> {
    let root = canonicalize_root_input(input)?;
    let output = locality.run(&root, &git::ROOT_DISCOVERY_ARGUMENTS)?;
    finish_root_discovery(root, output)
}

fn finish_root_discovery(
    root: PathBuf,
    output: git::GitOutput,
) -> Result<RootFacts, GitAuthorityError> {
    if output.status != 0 {
        return Err(GitAuthorityError::at_path(
            GitAuthorityErrorCode::NotWorktreeRoot,
            &root,
            git::command_error(&root, &git::ROOT_DISCOVERY_ARGUMENTS, &output).detail,
        ));
    }
    let paths = parse_root_paths(&root, &output.stdout)?;
    observe_root_paths(root, paths)
}

fn observe_root_paths(root: PathBuf, paths: [String; 3]) -> Result<RootFacts, GitAuthorityError> {
    let [top, git_dir, common_dir] = paths;
    let top = std::fs::canonicalize(resolve_git_path(&root, &top)).map_err(|error| {
        GitAuthorityError::at_path(
            GitAuthorityErrorCode::InvalidGitOutput,
            &root,
            error.to_string(),
        )
    })?;
    if top != root {
        return Err(GitAuthorityError::at_path(
            GitAuthorityErrorCode::NotWorktreeRoot,
            &root,
            "caller root is not the Git worktree top-level",
        ));
    }
    let git_dir = canonical_git_path(&root, &git_dir)?;
    let common_dir = canonical_git_path(&root, &common_dir)?;
    Ok(RootFacts {
        root_identity: identity(&root)?,
        git_dir_identity: identity(&git_dir)?,
        common_dir_identity: identity(&common_dir)?,
        root,
        git_dir,
        common_dir,
    })
}

fn parse_root_paths(root: &Path, bytes: &[u8]) -> Result<[String; 3], GitAuthorityError> {
    let lines: Vec<_> = bytes.split_inclusive(|byte| *byte == b'\n').collect();
    if lines.len() != 3 {
        return Err(GitAuthorityError::at_path(
            GitAuthorityErrorCode::InvalidGitOutput,
            root,
            "Git root discovery must return exactly three paths",
        ));
    }
    let parse = |line: &[u8]| {
        // Only a real LF terminator permits CRLF normalization, as in one_line.
        let line = match line.strip_suffix(b"\n") {
            Some(line) => line.strip_suffix(b"\r").unwrap_or(line),
            None => line,
        };
        parse_single_output(root, line.to_vec())
    };
    Ok([parse(lines[0])?, parse(lines[1])?, parse(lines[2])?])
}

fn canonical_git_path(root: &Path, value: &str) -> Result<PathBuf, GitAuthorityError> {
    let path = std::fs::canonicalize(resolve_git_path(root, value)).map_err(|error| {
        GitAuthorityError::at_path(
            GitAuthorityErrorCode::InvalidGitOutput,
            root,
            error.to_string(),
        )
    })?;
    validate_path_text(&path)?;
    if !path.is_dir() {
        return Err(GitAuthorityError::at_path(
            GitAuthorityErrorCode::InvalidGitOutput,
            path,
            "Git directory output did not resolve to a directory",
        ));
    }
    Ok(path)
}

fn resolve_git_path(root: &Path, value: &str) -> PathBuf {
    let path = Path::new(value);
    if path.is_absolute() {
        path.to_owned()
    } else {
        root.join(path)
    }
}

fn discover_head(root: &Path, pending_head: git::GitOutput) -> Result<GitHead, GitAuthorityError> {
    discover_head_using(root, pending_head, git::Locality::Ordinary)
}

fn discover_head_using(
    root: &Path,
    pending_head: git::GitOutput,
    locality: git::Locality,
) -> Result<GitHead, GitAuthorityError> {
    // Resolve the original observation before any later Git read. A successful
    // symbolic-ref cannot turn a failed or malformed combined result into HEAD.
    let commit = parse_head_commit(root, pending_head)?;
    let symbolic = locality.run(root, &["symbolic-ref", "--quiet", "--short", "HEAD"])?;
    let head = match symbolic.status {
        0 => {
            let name = ValidatedText::new(parse_single_output(root, symbolic.stdout)?).map_err(
                |error| {
                    GitAuthorityError::at_path(
                        GitAuthorityErrorCode::InvalidGitOutput,
                        root,
                        error.to_string(),
                    )
                },
            )?;
            GitHead::Branch { name, commit }
        }
        1 => GitHead::Detached { commit },
        _ => {
            return Err(git::command_error(
                root,
                &["symbolic-ref", "--quiet", "--short", "HEAD"],
                &symbolic,
            ));
        }
    };
    // HEAD^{commit} can resolve a DWIM alias when the actual HEAD is dangling.
    // Require exact HEAD resolution without replacing symbolic-ref's naming
    // semantics or comparing a raw tag OID with its peeled commit.
    let arguments = ["show-ref", "--head", "--verify", "--quiet", "--", "HEAD"];
    let exact = locality.run(root, &arguments)?;
    match exact.status {
        0 => Ok(head),
        1 => Err(GitAuthorityError::at_path(
            GitAuthorityErrorCode::UnbornHead,
            root,
            "Git HEAD does not resolve to a commit",
        )),
        _ => Err(git::command_error(root, &arguments, &exact)),
    }
}

fn parse_head_commit(
    root: &Path,
    output: git::GitOutput,
) -> Result<GitCommitId, GitAuthorityError> {
    if output.status != 0 {
        return Err(GitAuthorityError::at_path(
            GitAuthorityErrorCode::UnbornHead,
            root,
            "Git HEAD does not resolve to a commit",
        ));
    }
    let commit_text = parse_single_output(root, output.stdout)?;
    GitCommitId::new(commit_text).map_err(|error| {
        GitAuthorityError::at_path(
            GitAuthorityErrorCode::InvalidGitOutput,
            root,
            error.to_string(),
        )
    })
}

fn verify_base_object(root: &Path, base: &GitCommitId) -> Result<(), GitAuthorityError> {
    let object = format!("{}^{{commit}}", base.as_str());
    let output = git::run(root, &["cat-file", "-e", &object])?;
    if output.status == 0 {
        Ok(())
    } else {
        Err(GitAuthorityError::new(
            GitAuthorityErrorCode::StaleBase,
            "base commit is not present as a commit in the repository",
        ))
    }
}

fn parse_single_output(root: &Path, bytes: Vec<u8>) -> Result<String, GitAuthorityError> {
    let mut bytes = bytes;
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
    }
    if bytes.is_empty() || bytes.iter().any(|byte| *byte < b' ' || *byte == 0x7f) {
        return Err(GitAuthorityError::at_path(
            GitAuthorityErrorCode::InvalidGitOutput,
            root,
            "Git returned invalid single-line output",
        ));
    }
    String::from_utf8(bytes).map_err(|_| {
        GitAuthorityError::at_path(
            GitAuthorityErrorCode::NonUtf8Path,
            root,
            "Git returned non-UTF-8 output",
        )
    })
}

fn validate_path_text(path: &Path) -> Result<&str, GitAuthorityError> {
    let value = path.to_str().ok_or_else(|| {
        GitAuthorityError::at_path(
            GitAuthorityErrorCode::NonUtf8Path,
            path,
            "path is not UTF-8",
        )
    })?;
    if value
        .as_bytes()
        .iter()
        .any(|byte| *byte < b' ' || *byte == 0x7f)
    {
        return Err(GitAuthorityError::at_path(
            GitAuthorityErrorCode::InvalidRoot,
            path,
            "path contains a C0 or DEL control byte",
        ));
    }
    Ok(value)
}

fn locator(path: &Path) -> Result<OpaqueLocator, GitAuthorityError> {
    let value = validate_path_text(path)?;
    OpaqueLocator::new(value.to_owned()).map_err(|error| {
        GitAuthorityError::at_path(GitAuthorityErrorCode::InvalidRoot, path, error.to_string())
    })
}

#[test]
fn root_discovery_output_contract() {
    let root = Path::new("/fixture");
    assert_eq!(
        parse_root_paths(
            root,
            b"/root with space\n/root with space/.git\n/root with space/.git\n"
        )
        .unwrap(),
        [
            "/root with space",
            "/root with space/.git",
            "/root with space/.git"
        ]
    );
    assert_eq!(
        parse_root_paths(root, b"root\r\ngit\r\ncommon\r\n").unwrap(),
        ["root", "git", "common"]
    );
    assert_eq!(
        parse_root_paths(root, b"root\ngit\ncommon").unwrap(),
        ["root", "git", "common"]
    );
    for bytes in [
        b"".as_slice(),
        b"git\n",
        b"root\ngit\ncommon\nextra\n",
        b"root\n\ncommon\n",
        b"root\ngit\n\n",
        b"root\ngit\0dir\ncommon\n",
        b"root\ngit\ncom\tmon\n",
        b"root\ngit\ncommon\r",
    ] {
        assert_eq!(
            parse_root_paths(root, bytes).unwrap_err().code,
            GitAuthorityErrorCode::InvalidGitOutput
        );
    }
    assert_eq!(
        parse_root_paths(root, b"root\ngit\n\xff\n")
            .unwrap_err()
            .code,
        GitAuthorityErrorCode::NonUtf8Path
    );

    let oid = "1111111111111111111111111111111111111111";
    let output = |status: i32, stdout: Vec<u8>| git::GitOutput {
        status,
        stdout,
        stderr: b"fixture Git failure".to_vec(),
    };
    for bytes in [
        format!("root with space\r\ngit dir\r\ncommon dir\r\n{oid}\n"),
        format!("root with space\ngit dir\ncommon dir\n{oid}"),
    ] {
        let (paths, pending_head) =
            split_root_head_output(root, output(0, bytes.into_bytes())).unwrap();
        assert_eq!(paths, ["root with space", "git dir", "common dir"]);
        assert_eq!(parse_head_commit(root, pending_head).unwrap().as_str(), oid);
    }

    // Root records remain available before a missing/malformed HEAD is
    // interpreted. These failures must return before symbolic-ref is invoked.
    for tail in [
        String::new(),
        "not-a-commit\n".to_owned(),
        format!("{oid}\nextra\n"),
        format!("{oid}\r\n"),
        format!("{oid}\0\n"),
    ] {
        let bytes = format!("root\ngit\ncommon\n{tail}").into_bytes();
        let (paths, pending_head) = split_root_head_output(root, output(0, bytes)).unwrap();
        assert_eq!(paths, ["root", "git", "common"]);
        assert_eq!(
            discover_head(root, pending_head).unwrap_err().code,
            GitAuthorityErrorCode::InvalidGitOutput
        );
    }
    let (_, pending_head) =
        split_root_head_output(root, output(0, b"root\ngit\ncommon".to_vec())).unwrap();
    assert_eq!(
        discover_head(root, pending_head).unwrap_err().code,
        GitAuthorityErrorCode::InvalidGitOutput
    );
    let (_, pending_head) =
        split_root_head_output(root, output(0, b"root\ngit\ncommon\n\xff\n".to_vec())).unwrap();
    assert_eq!(
        discover_head(root, pending_head).unwrap_err().code,
        GitAuthorityErrorCode::NonUtf8Path
    );

    // A nonzero result cannot become a valid HEAD, even if it includes a
    // plausible commit. Do not retry rev-parse or reach symbolic-ref here.
    for status in [128, -1] {
        for tail in ["", oid] {
            let bytes = format!("root\ngit\ncommon\n{tail}").into_bytes();
            let (paths, pending_head) =
                split_root_head_output(root, output(status, bytes)).unwrap();
            assert_eq!(paths, ["root", "git", "common"]);
            assert_eq!(pending_head.status, status);
            assert_eq!(
                discover_head(root, pending_head).unwrap_err().code,
                GitAuthorityErrorCode::UnbornHead
            );
        }
    }

    for status in [0, 128, -1] {
        for bytes in [b"".as_slice(), b"root\n", b"root\ngit\n", b"root\ngit"] {
            assert_eq!(
                split_root_head_output(root, output(status, bytes.to_vec()))
                    .err()
                    .unwrap()
                    .code,
                if status == 0 {
                    GitAuthorityErrorCode::InvalidGitOutput
                } else {
                    GitAuthorityErrorCode::NotWorktreeRoot
                }
            );
        }
    }
    for bytes in [
        b"root\n\ncommon\n".as_slice(),
        b"root\ngit\0dir\ncommon\n",
        b"root\ngit\ncommon\r",
    ] {
        assert_eq!(
            split_root_head_output(root, output(0, bytes.to_vec()))
                .err()
                .unwrap()
                .code,
            GitAuthorityErrorCode::InvalidGitOutput
        );
    }
}

pub(crate) fn head_commit(head: &GitHead) -> &GitCommitId {
    match head {
        GitHead::Branch { commit, .. } | GitHead::Detached { commit } => commit,
    }
}

fn ensure_same_head_mode(expected: &GitHead, current: &GitHead) -> Result<(), GitAuthorityError> {
    match (expected, current) {
        (GitHead::Branch { name: left, .. }, GitHead::Branch { name: right, .. })
            if left == right =>
        {
            Ok(())
        }
        (GitHead::Detached { .. }, GitHead::Detached { .. }) => Ok(()),
        _ => Err(GitAuthorityError::new(
            GitAuthorityErrorCode::BranchChanged,
            "branch name or detached mode changed",
        )),
    }
}

fn head_change_error(expected: &GitHead, current: &GitHead) -> GitAuthorityError {
    if ensure_same_head_mode(expected, current).is_err() {
        GitAuthorityError::new(
            GitAuthorityErrorCode::BranchChanged,
            "branch name or detached mode changed",
        )
    } else {
        GitAuthorityError::new(
            GitAuthorityErrorCode::HeadChanged,
            "HEAD commit changed from the pinned binding",
        )
    }
}
