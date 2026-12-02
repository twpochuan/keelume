use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use keelume_model::workspace::{FileIdentity, FileStamp};
use keelume_model::{GitCommitId, GitHead, ProjectId, RepoRelativePath};

use crate::{
    WorkspaceAuthority,
    authority::RevalidationMode,
    error::{GitAuthorityError, GitAuthorityErrorCode},
    git,
    identity::stamp,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum MaterialHeadCut {
    Commit(GitCommitId),
    Unborn { reference: String },
}

fn delivery_pathspecs(protected: &[RepoRelativePath]) -> Vec<String> {
    let mut paths: Vec<_> = [".keelume", ".keelume-local", ".cpb", ".project"]
        .into_iter()
        .chain(protected.iter().map(|path| path.as_str()))
        .map(|path| format!(":(top,literal){path}"))
        .collect();
    // Old account associations and external captures have fixed namespaces.
    paths.push(":(top,glob)**/keelume/private-projects/**".to_owned());
    paths.push(format!(
        ":(top,glob)**/keelume-herdr-{}/**",
        "[0-9a-f]".repeat(64)
    ));
    paths
}

pub(crate) fn material_index_stamp(
    roots: &crate::PhysicalRoots,
) -> Result<Option<FileStamp>, GitAuthorityError> {
    let path = roots.canonical_git_dir().join("index");
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_file() => {
            crate::identity::stamp_from_metadata(&path, &metadata).map(Some)
        }
        Ok(_) => Err(GitAuthorityError::at_path(
            GitAuthorityErrorCode::PathUniverseStale,
            path,
            "material index must be an absent or regular no-follow path",
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(GitAuthorityError::io(path, error)),
    }
}

impl crate::PhysicalRoots {
    pub fn delivery_refs(&self) -> Result<(String, BTreeMap<String, String>), GitAuthorityError> {
        let root = self.canonical_root();
        let read = |args: &[&str]| {
            let answer = git::fixed_local_probe(root, args)?;
            if answer.status != 0 {
                return Err(git::command_error(root, args, &answer));
            }
            String::from_utf8(answer.stdout).map_err(|_| invalid_object())
        };
        if read(&["rev-parse", "--is-shallow-repository"])?.trim() != "false" {
            return Err(invalid_object());
        }
        let grafts = self.repository().common_dir.join("info/grafts");
        if grafts
            .try_exists()
            .map_err(|e| GitAuthorityError::io(&grafts, e))?
        {
            return Err(invalid_object());
        }
        let branch = read(&["symbolic-ref", "--quiet", "HEAD"])?
            .trim_end()
            .to_owned();
        if !branch.starts_with("refs/heads/") {
            return Err(invalid_object());
        }
        let list = read(&[
            "for-each-ref",
            "--format=%(refname) %(objectname)",
            "refs/heads",
            "refs/tags",
        ])?;
        let mut refs = BTreeMap::new();
        for line in list.lines() {
            let (name, object) = line.split_once(' ').ok_or_else(invalid_object)?;
            GitCommitId::new(object).map_err(|_| invalid_object())?;
            refs.insert(name.to_owned(), object.to_owned());
        }
        self.revalidate()?;
        Ok((branch, refs))
    }

    pub fn delivery_parents(&self, tip: &str) -> Result<Vec<String>, GitAuthorityError> {
        let object = GitCommitId::new(tip).map_err(|_| invalid_object())?;
        let root = self.canonical_root();
        let peel = format!("{}^{{commit}}", object.as_str());
        let args = ["rev-list", "--max-count=1", "--parents", &peel, "--"];
        let result = git::fixed_local_probe(root, &args)?;
        if result.status != 0 {
            return Err(git::command_error(root, &args, &result));
        }
        let line = std::str::from_utf8(&result.stdout).map_err(|_| invalid_object())?;
        let mut ids = line.split_whitespace();
        GitCommitId::new(ids.next().ok_or_else(invalid_object)?).map_err(|_| invalid_object())?;
        ids.map(|p| {
            GitCommitId::new(p)
                .map(|_| p.to_owned())
                .map_err(|_| invalid_object())
        })
        .collect()
    }

    pub fn delivery_protected_worktree(
        &self,
        protected: &[RepoRelativePath],
    ) -> Result<bool, GitAuthorityError> {
        let root = self.canonical_root();
        let paths = delivery_pathspecs(protected);
        let mut args = vec!["ls-files", "--cached", "--others", "-z", "--"];
        args.extend(paths.iter().map(String::as_str));
        let result = git::fixed_local_probe(root, &args)?;
        if result.status != 0 {
            return Err(git::command_error(root, &args, &result));
        }
        Ok(!result.stdout.is_empty())
    }

    /// Walk only history reachable from the new selection beyond a previously
    /// checked cut. Paths are the protected product namespaces and the explicit
    /// historical paths chosen for this delivery. No remote is contacted.
    pub fn delivery_history_clear(
        &self,
        refs: &BTreeMap<String, String>,
        previous: &BTreeMap<String, String>,
        protected: &[RepoRelativePath],
    ) -> Result<bool, GitAuthorityError> {
        if refs == previous || refs.is_empty() {
            return Ok(true);
        }
        let mut args = vec!["rev-list", "--full-history", "--max-count=1"];
        args.extend(refs.values().map(String::as_str));
        if !previous.is_empty() {
            args.push("--not");
            args.extend(previous.values().map(String::as_str));
        }
        let paths = delivery_pathspecs(protected);
        args.push("--");
        args.extend(paths.iter().map(String::as_str));
        let out = git::fixed_local_probe(self.canonical_root(), &args)?;
        if out.status != 0 {
            return Err(git::command_error(self.canonical_root(), &args, &out));
        }
        Ok(out.stdout.is_empty())
    }

    /// The named legacy private file may move only outside tracked Git content.
    pub fn require_untracked_original(
        &self,
        path: &RepoRelativePath,
    ) -> Result<(), GitAuthorityError> {
        let root = self.canonical_root();
        if self.delivery_index_file(path)?.is_some() {
            return Err(invalid_object());
        }
        if let MaterialHeadCut::Commit(head) = read_material_head(root)? {
            let args = [
                "--literal-pathspecs",
                "ls-tree",
                "-z",
                head.as_str(),
                "--",
                path.as_str(),
            ];
            let result = git::fixed_local_probe(root, &args)?;
            if result.status != 0 {
                return Err(git::command_error(root, &args, &result));
            }
            if !result.stdout.is_empty() {
                return Err(invalid_object());
            }
        }
        self.revalidate()
    }

    /// Exact working-index object at the destination. Missing entries remain
    /// missing. A conflict, symlink, submodule or tree cannot qualify as a file.
    pub fn delivery_index_file(
        &self,
        path: &RepoRelativePath,
    ) -> Result<Option<(bool, Vec<u8>)>, GitAuthorityError> {
        let root = self.canonical_root();
        let args = [
            "--literal-pathspecs",
            "ls-files",
            "-z",
            "--stage",
            "--",
            path.as_str(),
        ];
        let out = git::fixed_local_probe(root, &args)?;
        if out.status != 0 {
            return Err(git::command_error(root, &args, &out));
        }
        let (modes, objects, _) = parse_tracked(&out.stdout)?;
        if modes.is_empty() {
            return Ok(None);
        }
        if modes.len() != 1 || !matches!(modes.get(path), Some(0o100644 | 0o100755)) {
            return Err(invalid_object());
        }
        let args = ["cat-file", "blob", objects[path].as_str()];
        let out = git::fixed_local_probe(root, &args)?;
        if out.status != 0 {
            return Err(git::command_error(root, &args, &out));
        }
        Ok(Some((modes[path] == 0o100755, out.stdout)))
    }
}

fn exact_material_index_pathspec(path: &RepoRelativePath) -> String {
    let mut pattern = String::from(":(top,icase,glob)");
    for (index, character) in path.as_str().chars().enumerate() {
        // A forced escape makes this an exact wildcard match. A wildcard-free
        // pathspec would also select every indexed descendant of a directory.
        if index == 0 || matches!(character, '*' | '?' | '[' | ']') {
            pattern.push('\\');
        }
        pattern.push(character);
    }
    pattern
}

fn material_read(root: &std::path::Path, arguments: &[&str]) -> Result<Vec<u8>, GitAuthorityError> {
    let output = git::material_probe(root, arguments)?;
    if output.status == 0 {
        Ok(output.stdout)
    } else {
        Err(git::command_error(root, arguments, &output))
    }
}

pub(crate) fn read_material_index(
    root: &std::path::Path,
    components: &BTreeSet<RepoRelativePath>,
) -> Result<BTreeMap<RepoRelativePath, u32>, GitAuthorityError> {
    let mut arguments = vec![
        "ls-files".to_owned(),
        "-z".to_owned(),
        "--stage".to_owned(),
        "--".to_owned(),
    ];
    arguments.extend(components.iter().map(exact_material_index_pathspec));
    let arguments = arguments.iter().map(String::as_str).collect::<Vec<_>>();
    let (tracked, _, _) = parse_tracked(&material_read(root, &arguments)?)?;
    let mut matched = BTreeMap::new();
    for (path, mode) in tracked {
        if components.contains(&path) {
            if matched.get(&path).is_some_and(|prior| *prior != mode) {
                return Err(material_index_output_error(root, &path));
            }
            matched.insert(path, mode);
            continue;
        }
        if components
            .iter()
            .any(|wanted| wanted.as_str().eq_ignore_ascii_case(path.as_str()))
        {
            return Err(GitAuthorityError::at_path(
                GitAuthorityErrorCode::CaseCollision,
                root.join(path.as_str()),
                "material index returned a different ASCII case spelling",
            ));
        }
        // Git may precompose names while the filesystem reports another
        // spelling. Only actual same-target identities establish that match.
        let actual = material_nofollow_identity(root, &path)?;
        let mut same_target = false;
        if let Some(actual) = actual {
            for wanted in components {
                if material_nofollow_identity(root, wanted)? == Some(actual) {
                    if matched
                        .insert(wanted.clone(), mode)
                        .is_some_and(|prior| prior != mode)
                    {
                        return Err(material_index_output_error(root, &path));
                    }
                    same_target = true;
                }
            }
        }
        if !same_target {
            return Err(material_index_output_error(root, &path));
        }
    }
    Ok(matched)
}

fn material_nofollow_identity(
    root: &std::path::Path,
    path: &RepoRelativePath,
) -> Result<Option<FileIdentity>, GitAuthorityError> {
    let absolute = root.join(path.as_str());
    match std::fs::symlink_metadata(&absolute) {
        Ok(metadata) => Ok(Some(crate::identity::identity_from_metadata(&metadata))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(GitAuthorityError::io(absolute, error)),
    }
}

fn material_index_output_error(
    root: &std::path::Path,
    path: &RepoRelativePath,
) -> GitAuthorityError {
    GitAuthorityError::at_path(
        GitAuthorityErrorCode::InvalidGitOutput,
        root.join(path.as_str()),
        "material index returned an unproven exact path spelling",
    )
}

pub(crate) fn read_material_head(
    root: &std::path::Path,
) -> Result<MaterialHeadCut, GitAuthorityError> {
    let exact_arguments = ["show-ref", "--head", "--verify", "--quiet", "--", "HEAD"];
    let exact = git::material_probe(root, &exact_arguments)?;
    match exact.status {
        0 => {
            let bytes = material_read(root, &["rev-parse", "--verify", "HEAD^{commit}"])?;
            let text = git::decode_one_line(root, bytes)?;
            let commit = GitCommitId::new(text).map_err(|error| {
                GitAuthorityError::at_path(
                    GitAuthorityErrorCode::InvalidGitOutput,
                    root,
                    error.to_string(),
                )
            })?;
            Ok(MaterialHeadCut::Commit(commit))
        }
        1 => {
            let bytes = material_read(root, &["symbolic-ref", "--quiet", "HEAD"])?;
            let reference = git::decode_one_line(root, bytes)?;
            if !reference.starts_with("refs/heads/") {
                return Err(GitAuthorityError::at_path(
                    GitAuthorityErrorCode::InvalidGitOutput,
                    root,
                    "unresolved HEAD is not an unborn branch",
                ));
            }
            let arguments = ["show-ref", "--verify", "--quiet", "--", reference.as_str()];
            let branch = git::material_probe(root, &arguments)?;
            match branch.status {
                1 => Ok(MaterialHeadCut::Unborn { reference }),
                0 => Err(GitAuthorityError::new(
                    GitAuthorityErrorCode::PathUniverseStale,
                    "HEAD reference changed during material observation",
                )),
                _ => Err(git::command_error(root, &arguments, &branch)),
            }
        }
        _ => Err(git::command_error(root, &exact_arguments, &exact)),
    }
}

/// Workspace peer names and modes, including valid unmerged entries. These
/// observations do not establish selected-path membership or writability.
/// No HEAD or content blobs participate in this one complete index read.
pub(crate) fn read_workspace_index_peers(
    root: &std::path::Path,
) -> Result<Vec<(String, u32)>, GitAuthorityError> {
    let bytes = material_read(root, &["ls-files", "-z", "--stage", "--"])?;
    nul_records(&bytes)?
        .into_iter()
        .map(|record| {
            let (mode, _, _, name) = parse_index_record_header(record)?;
            let name = std::str::from_utf8(name).map_err(|_| {
                GitAuthorityError::new(
                    GitAuthorityErrorCode::NonUtf8Path,
                    "workspace index name peer is not UTF-8",
                )
            })?;
            Ok((name.to_owned(), mode))
        })
        .collect()
}

/// Names under explicitly selected material prefixes, without acquiring blobs.
/// The path owner decides whether a returned spelling is a relevant peer.
pub(crate) fn read_material_peer_names(
    root: &std::path::Path,
    commit: Option<&GitCommitId>,
    prefixes: &BTreeSet<RepoRelativePath>,
    include_descendants: bool,
) -> Result<Vec<String>, GitAuthorityError> {
    let selected = match commit {
        Some(commit) => material_tree_prefixes(root, commit, prefixes)?,
        None => prefixes.clone(),
    };
    if selected.is_empty() {
        return Ok(Vec::new());
    }
    if let (Some(commit), false) = (commit, include_descendants) {
        // ASCII report targets need only their resolved parents' direct names,
        // including directories. Deeper report subtrees cannot alias that leaf.
        let mut names = Vec::new();
        for prefix in &selected {
            let tree = format!("{}:{}", commit.as_str(), prefix.as_str());
            let bytes = material_read(root, &["ls-tree", "-z", "--name-only", &tree])?;
            for name in nul_records(&bytes)? {
                let name = std::str::from_utf8(name).map_err(|_| {
                    GitAuthorityError::new(
                        GitAuthorityErrorCode::NonUtf8Path,
                        "material name peer is not UTF-8",
                    )
                })?;
                names.push(format!("{}/{name}", prefix.as_str()));
            }
        }
        return Ok(names);
    }
    let mut arguments = match commit {
        Some(commit) => vec![
            "ls-tree".to_owned(),
            "-r".to_owned(),
            "-t".to_owned(),
            "-z".to_owned(),
            "--name-only".to_owned(),
            "--full-tree".to_owned(),
            commit.as_str().to_owned(),
            "--".to_owned(),
        ],
        None => vec!["ls-files".to_owned(), "-z".to_owned(), "--".to_owned()],
    };
    let magic = if commit.is_some() {
        ":(top,literal)"
    } else {
        ":(top,icase,literal)"
    };
    arguments.extend(
        selected
            .iter()
            .map(|prefix| format!("{magic}{}/", prefix.as_str())),
    );
    let arguments = arguments.iter().map(String::as_str).collect::<Vec<_>>();
    let bytes = material_read(root, &arguments)?;
    nul_records(&bytes)?
        .into_iter()
        .filter(|name| {
            prefixes.iter().any(|prefix| {
                name.get(..prefix.as_str().len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_str().as_bytes()))
                    && (name.len() == prefix.as_str().len()
                        || name.get(prefix.as_str().len()) == Some(&b'/'))
            })
        })
        .map(|name| {
            std::str::from_utf8(name).map(str::to_owned).map_err(|_| {
                GitAuthorityError::new(
                    GitAuthorityErrorCode::NonUtf8Path,
                    "material name peer is not UTF-8",
                )
            })
        })
        .collect()
}

/// ls-tree rejects icase pathspec magic. Resolve only the selected ASCII prefix
/// components through direct child names, then read those concrete subtrees.
fn material_tree_prefixes(
    root: &std::path::Path,
    commit: &GitCommitId,
    prefixes: &BTreeSet<RepoRelativePath>,
) -> Result<BTreeSet<RepoRelativePath>, GitAuthorityError> {
    let mut parent_names = BTreeMap::<String, Vec<u8>>::new();
    let mut selected = BTreeSet::new();
    for prefix in prefixes {
        let mut parents = BTreeSet::from([String::new()]);
        for component in prefix.as_str().split('/') {
            let mut next = BTreeSet::new();
            for parent in &parents {
                if !parent_names.contains_key(parent) {
                    let tree = format!("{}:{parent}", commit.as_str());
                    parent_names.insert(
                        parent.clone(),
                        material_read(root, &["ls-tree", "-z", "--name-only", &tree])?,
                    );
                }
                for name in nul_records(&parent_names[parent])? {
                    if name.eq_ignore_ascii_case(component.as_bytes()) {
                        let name =
                            std::str::from_utf8(name).expect("ASCII-equivalent prefix component");
                        next.insert(if parent.is_empty() {
                            name.to_owned()
                        } else {
                            format!("{parent}/{name}")
                        });
                    }
                }
            }
            parents = next;
            if parents.is_empty() {
                break;
            }
        }
        for parent in parents {
            selected
                .insert(RepoRelativePath::new(parent).expect("validated ASCII material prefix"));
        }
    }
    Ok(selected)
}

pub(crate) fn read_material_tree(
    root: &std::path::Path,
    commit: &GitCommitId,
    paths: &BTreeSet<RepoRelativePath>,
) -> Result<TreeEntries, GitAuthorityError> {
    let mut arguments = vec![
        "ls-tree".to_owned(),
        "-z".to_owned(),
        "--full-tree".to_owned(),
        commit.as_str().to_owned(),
        "--".to_owned(),
    ];
    arguments.extend(
        paths
            .iter()
            .map(|path| format!(":(top,literal){}", path.as_str())),
    );
    let arguments = arguments.iter().map(String::as_str).collect::<Vec<_>>();
    let entries = parse_tree_entries(&material_read(root, &arguments)?, true)?;
    if entries.keys().any(|path| !paths.contains(path)) {
        return Err(GitAuthorityError::new(
            GitAuthorityErrorCode::InvalidGitOutput,
            "material tree returned an unrequested path",
        ));
    }
    Ok(entries)
}

impl crate::PhysicalRoots {
    /// Observe the installed canonical Git namespace for machine-private research.
    /// A removed-in-index original still present in HEAD, any tracked descendant,
    /// or an indexed symlink/gitlink ancestor makes the local store unavailable.
    pub fn require_untracked_research(&self) -> Result<(), GitAuthorityError> {
        self.revalidate()?;
        let root = self.canonical_root();
        let directory = RepoRelativePath::new(".keelume-local/work/project-research")
            .expect("fixed private directory");
        let ancestors = [".keelume-local", ".keelume-local/work", directory.as_str()]
            .into_iter()
            .map(|s| RepoRelativePath::new(s).expect("fixed ancestor"))
            .collect();
        let selected = std::iter::once(directory.clone()).collect();
        let head = read_material_head(root)?;
        let index = material_index_stamp(self)?;
        let tracked = !read_material_index(root, &ancestors)?.is_empty()
            || !read_material_peer_names(root, None, &selected, true)?.is_empty();
        let committed = match &head {
            MaterialHeadCut::Unborn { .. } => false,
            MaterialHeadCut::Commit(commit) => {
                !material_tree_prefixes(root, commit, &selected)?.is_empty()
            }
        };
        if tracked
            || committed
            || material_index_stamp(self)? != index
            || read_material_head(root)? != head
        {
            return Err(GitAuthorityError::at_path(
                GitAuthorityErrorCode::PathUniverseStale,
                root.join(directory.as_str()),
                "private research storage must be outside the Git index and current commit",
            ));
        }
        self.revalidate()
    }

    /// Read regular blobs at an exact commit without consulting the index or HEAD.
    /// The caller selects the repository and all paths. A missing or non-file
    /// entry never resolves to another path, commit or worktree version.
    pub fn fixed_regular_files(
        &self,
        commit: &GitCommitId,
        paths: &BTreeSet<RepoRelativePath>,
    ) -> Result<BTreeMap<RepoRelativePath, GitFileObject>, GitAuthorityError> {
        let root = self.canonical_root();
        let read = |args: &[&str]| -> Result<Vec<u8>, GitAuthorityError> {
            let output = git::fixed_local_probe(root, args)?;
            if output.status != 0 {
                return Err(git::command_error(root, args, &output));
            }
            Ok(output.stdout)
        };
        if read(&["cat-file", "-t", commit.as_str()])? != b"commit\n" {
            return Err(GitAuthorityError::new(
                GitAuthorityErrorCode::InvalidGitOutput,
                "the selected object is not a commit",
            ));
        }
        let mut args = vec![
            "--literal-pathspecs",
            "ls-tree",
            "-z",
            "--full-tree",
            commit.as_str(),
            "--",
        ];
        args.extend(paths.iter().map(|p| p.as_str()));
        if paths.is_empty() {
            return Err(invalid_object());
        }
        let tree = parse_tree_entries(&read(&args)?, true)?;
        let mut result = BTreeMap::new();
        for path in paths {
            let (mode, object_id) = tree
                .get(path)
                .filter(|(mode, _)| matches!(mode, 0o100644 | 0o100755))
                .ok_or_else(|| {
                    GitAuthorityError::at_path(
                        GitAuthorityErrorCode::InvalidGitOutput,
                        root.join(path.as_str()),
                        format!(
                            "expected a regular file at fixed commit {}",
                            commit.as_str()
                        ),
                    )
                })?;
            let bytes = read(&["cat-file", "blob", object_id])?;
            result.insert(
                path.clone(),
                GitFileObject {
                    mode: *mode,
                    object_id: object_id.clone(),
                    bytes: Some(bytes.into()),
                },
            );
        }
        self.revalidate()?;
        Ok(result)
    }
}

/// A deterministic Git inventory pinned to one accepted HEAD and index stamp.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PathUniverse {
    pub(crate) project_id: ProjectId,
    pub(crate) canonical_root_identity: FileIdentity,
    pub(crate) implementation_root_identity: FileIdentity,
    pub(crate) common_dir_identity: FileIdentity,
    pub(crate) mode: RevalidationMode,
    pub(crate) accepted_head: GitHead,
    pub(crate) index_stamp: FileStamp,
    pub(crate) tracked: BTreeMap<RepoRelativePath, u32>,
    objects: BTreeMap<RepoRelativePath, String>,
    pub(crate) untracked: BTreeSet<RepoRelativePath>,
    pub(crate) ignored: BTreeSet<RepoRelativePath>,
    pub(crate) gitlinks: BTreeSet<RepoRelativePath>,
}

impl PathUniverse {
    pub const fn mode(&self) -> RevalidationMode {
        self.mode
    }

    pub fn accepted_head(&self) -> &GitHead {
        &self.accepted_head
    }

    pub const fn index_stamp(&self) -> FileStamp {
        self.index_stamp
    }

    pub fn tracked(&self) -> &BTreeMap<RepoRelativePath, u32> {
        &self.tracked
    }

    pub fn untracked(&self) -> &BTreeSet<RepoRelativePath> {
        &self.untracked
    }

    pub fn ignored(&self) -> &BTreeSet<RepoRelativePath> {
        &self.ignored
    }

    pub fn gitlinks(&self) -> &BTreeSet<RepoRelativePath> {
        &self.gitlinks
    }
}

struct ParsedInventory {
    tracked: BTreeMap<RepoRelativePath, u32>,
    objects: BTreeMap<RepoRelativePath, String>,
    untracked: BTreeSet<RepoRelativePath>,
    ignored: BTreeSet<RepoRelativePath>,
    gitlinks: BTreeSet<RepoRelativePath>,
}

// Two concrete read environments share inventory parsing and freshness rules.
// The save variant is operation-local and exposes no arbitrary command API.
#[derive(Clone, Copy)]
enum InventoryCommand<'a> {
    Workspace(&'a std::path::Path),
    Save(&'a crate::candidate_save::repository::SaveRepositoryV1),
}
impl InventoryCommand<'_> {
    fn batch(self) -> Result<git::CatFileBatch, GitAuthorityError> {
        let command = match self {
            Self::Workspace(root) => git::command(root),
            Self::Save(repository) => repository.workset_command(),
        };
        git::CatFileBatch::open(command).map_err(|error| self.batch_error(error))
    }

    fn batch_read_error(self, error: git::CatFileError) -> GitAuthorityError {
        match self {
            Self::Workspace(root) => error.into_read_authority(root),
            Self::Save(_) => self.batch_error(error),
        }
    }

    fn batch_error(self, error: git::CatFileError) -> GitAuthorityError {
        match self {
            Self::Workspace(root) => error.into_authority(root),
            Self::Save(_) => GitAuthorityError::new(
                GitAuthorityErrorCode::GitCommandFailed,
                error
                    .into_authority(std::path::Path::new("git-cat-file"))
                    .to_string(),
            ),
        }
    }

    fn read(self, args: &[&str]) -> Result<Vec<u8>, GitAuthorityError> {
        match self {
            Self::Workspace(root) => git::success(root, args),
            Self::Save(repository) => repository.read_workset(args).map_err(|error| {
                GitAuthorityError::new(GitAuthorityErrorCode::GitCommandFailed, error.to_string())
            }),
        }
    }
}

impl crate::candidate_save::repository::SaveRepositoryV1 {
    pub fn scan_path_universe(
        &self,
        authority: &WorkspaceAuthority,
    ) -> Result<PathUniverse, GitAuthorityError> {
        authority
            .scan_path_universe_using(RevalidationMode::PinnedHead, InventoryCommand::Save(self))
    }

    pub fn observe_file_versions(
        &self,
        authority: &WorkspaceAuthority,
        universe: &PathUniverse,
        base: &GitCommitId,
        paths: &[RepoRelativePath],
    ) -> Result<GitContentObservations, GitAuthorityError> {
        authority.observe_file_versions_using(universe, base, paths, InventoryCommand::Save(self))
    }

    pub fn read_file_versions<'a>(
        &'a self,
        authority: &'a WorkspaceAuthority,
        universe: &'a PathUniverse,
        base: &GitCommitId,
    ) -> Result<GitFileVersionRead<'a>, GitAuthorityError> {
        authority.read_file_versions_using(universe, base, InventoryCommand::Save(self))
    }

    pub fn tracked_changes(&self) -> Result<Vec<RepoRelativePath>, GitAuthorityError> {
        let command = InventoryCommand::Save(self);
        let mut paths = parse_paths(&command.read(&[
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--name-only",
            "-z",
            "--no-renames",
            "--",
        ])?)?;
        paths.extend(parse_paths(&command.read(&[
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--cached",
            "--name-only",
            "-z",
            "--no-renames",
            "--",
        ])?)?);
        Ok(paths.into_iter().collect())
    }

    pub fn committed_changed_paths(
        &self,
        base: &GitCommitId,
        head: &GitCommitId,
    ) -> Result<Vec<RepoRelativePath>, GitAuthorityError> {
        Ok(parse_paths(&InventoryCommand::Save(self).read(&[
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--name-only",
            "-z",
            "--no-renames",
            base.as_str(),
            head.as_str(),
            "--",
        ])?)?
        .into_iter()
        .collect())
    }
}

impl WorkspaceAuthority {
    /// Scans tracked, untracked, ignored, and gitlink facts without refreshing Git.
    pub fn scan_path_universe(
        &self,
        mode: RevalidationMode,
    ) -> Result<PathUniverse, GitAuthorityError> {
        self.scan_path_universe_using(
            mode,
            InventoryCommand::Workspace(self.implementation_root()),
        )
    }

    fn scan_path_universe_using(
        &self,
        mode: RevalidationMode,
        command: InventoryCommand<'_>,
    ) -> Result<PathUniverse, GitAuthorityError> {
        let accepted_head = self.revalidate(mode)?;
        let index_path = self.index_path();
        let initial_stamp = stamp(&index_path)?;
        let tracked = command.read(&["ls-files", "-z", "--stage"])?;
        let untracked = command.read(&["ls-files", "-z", "--others", "--exclude-standard"])?;
        let ignored = command.read(&[
            "ls-files",
            "-z",
            "--others",
            "--ignored",
            "--exclude-standard",
        ])?;
        let parsed = parse_inventory(&tracked, &untracked, &ignored)?;
        let final_head = self.revalidate(mode)?;
        let final_stamp = stamp(&index_path)?;
        if final_head != accepted_head || final_stamp != initial_stamp {
            return Err(GitAuthorityError::at_path(
                GitAuthorityErrorCode::PathUniverseStale,
                index_path,
                "HEAD or index changed while path inventory was being scanned",
            ));
        }
        Ok(PathUniverse {
            project_id: self.binding().project_id.clone(),
            canonical_root_identity: self.canonical_root_identity(),
            implementation_root_identity: self.implementation_root_identity(),
            common_dir_identity: self.repository().common_dir_identity,
            mode,
            accepted_head,
            index_stamp: initial_stamp,
            tracked: parsed.tracked,
            objects: parsed.objects,
            untracked: parsed.untracked,
            ignored: parsed.ignored,
            gitlinks: parsed.gitlinks,
        })
    }

    pub fn validate_universe(&self, universe: &PathUniverse) -> Result<(), GitAuthorityError> {
        if universe.project_id != self.binding().project_id
            || universe.canonical_root_identity != self.canonical_root_identity()
            || universe.implementation_root_identity != self.implementation_root_identity()
            || universe.common_dir_identity != self.repository().common_dir_identity
        {
            return Err(GitAuthorityError::new(
                GitAuthorityErrorCode::PathUniverseStale,
                "path universe belongs to a different workspace authority",
            ));
        }
        let current = self
            .revalidate(universe.mode)
            .map_err(|error| match error.code {
                GitAuthorityErrorCode::HeadChanged
                | GitAuthorityErrorCode::BranchChanged
                | GitAuthorityErrorCode::StaleBase => GitAuthorityError::new(
                    GitAuthorityErrorCode::PathUniverseStale,
                    "workspace HEAD no longer matches the path universe",
                ),
                _ => error,
            })?;
        let current_stamp = stamp(&self.index_path())?;
        if current != universe.accepted_head || current_stamp != universe.index_stamp {
            return Err(GitAuthorityError::at_path(
                GitAuthorityErrorCode::PathUniverseStale,
                self.index_path(),
                "path universe accepted HEAD or index stamp is stale",
            ));
        }
        Ok(())
    }
}

fn parse_inventory(
    tracked_bytes: &[u8],
    untracked_bytes: &[u8],
    ignored_bytes: &[u8],
) -> Result<ParsedInventory, GitAuthorityError> {
    let (tracked, objects, gitlinks) = parse_tracked(tracked_bytes)?;
    let untracked = parse_paths(untracked_bytes)?;
    let ignored = parse_paths(ignored_bytes)?;
    let tracked_paths = tracked.keys().cloned().collect::<BTreeSet<_>>();
    if !tracked_paths.is_disjoint(&untracked)
        || !tracked_paths.is_disjoint(&ignored)
        || !untracked.is_disjoint(&ignored)
    {
        return Err(GitAuthorityError::new(
            GitAuthorityErrorCode::InvalidGitOutput,
            "Git path inventory sets overlap",
        ));
    }
    Ok(ParsedInventory {
        tracked,
        objects,
        untracked,
        ignored,
        gitlinks,
    })
}

/// Parse only the shared physical index record syntax. Stage and duplicate
/// admission belong to the particular reader, not to peer-name acquisition.
fn parse_index_record_header(record: &[u8]) -> Result<(u32, &str, u8, &[u8]), GitAuthorityError> {
    let tab = record
        .iter()
        .position(|byte| *byte == b'\t')
        .ok_or_else(|| {
            GitAuthorityError::new(
                GitAuthorityErrorCode::InvalidGitOutput,
                "tracked record is missing its tab separator",
            )
        })?;
    let header = std::str::from_utf8(&record[..tab]).map_err(|_| {
        GitAuthorityError::new(
            GitAuthorityErrorCode::InvalidGitOutput,
            "tracked record header is not UTF-8",
        )
    })?;
    let fields = header.split(' ').collect::<Vec<_>>();
    if fields.len() != 3
        || !matches!(fields[0], "100644" | "100755" | "120000" | "160000")
        || !valid_object_id(fields[1])
        || !matches!(fields[2], "0" | "1" | "2" | "3")
    {
        return Err(GitAuthorityError::new(
            GitAuthorityErrorCode::InvalidGitOutput,
            "tracked record mode/object/stage is invalid",
        ));
    }
    let mode = u32::from_str_radix(fields[0], 8).expect("validated octal mode");
    let stage = fields[2].as_bytes()[0] - b'0';
    Ok((mode, fields[1], stage, &record[tab + 1..]))
}

fn parse_tracked(
    bytes: &[u8],
) -> Result<
    (
        BTreeMap<RepoRelativePath, u32>,
        BTreeMap<RepoRelativePath, String>,
        BTreeSet<RepoRelativePath>,
    ),
    GitAuthorityError,
> {
    let mut tracked = BTreeMap::new();
    let mut objects = BTreeMap::new();
    let mut gitlinks = BTreeSet::new();
    for record in nul_records(bytes)? {
        let (mode, object, stage, name) = parse_index_record_header(record)?;
        if name.contains(&b'\t') {
            return Err(GitAuthorityError::new(
                GitAuthorityErrorCode::InvalidGitOutput,
                "tracked record contains an invalid control byte",
            ));
        }
        if stage != 0 {
            return Err(GitAuthorityError::new(
                GitAuthorityErrorCode::InvalidGitOutput,
                "tracked record mode/object/stage is invalid",
            ));
        }
        let path = parse_path(name)?;
        if tracked.insert(path.clone(), mode).is_some() {
            return Err(GitAuthorityError::new(
                GitAuthorityErrorCode::InvalidGitOutput,
                "tracked inventory contains a duplicate path",
            ));
        }
        objects.insert(path.clone(), object.to_owned());
        if mode == 0o160000 {
            gitlinks.insert(path);
        }
    }
    Ok((tracked, objects, gitlinks))
}

/// Raw immutable object observation, never governance or scope classification.
/// Non-regular entries keep their mode/OID without reading them as blobs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GitFileObject {
    pub mode: u32,
    pub object_id: String,
    pub bytes: Option<Arc<[u8]>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GitPathVersions {
    pub base: Option<GitFileObject>,
    pub head: Option<GitFileObject>,
    pub index: Option<GitFileObject>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GitObjectReadStats {
    pub tree_reads: u64,
    pub blob_reads: u64,
    pub blob_reuses: u64,
}

#[derive(Debug)]
pub struct GitContentObservations {
    pub paths: BTreeMap<RepoRelativePath, GitPathVersions>,
    /// Both ends of every rename in base→HEAD→index→worktree.
    pub renamed_paths: BTreeSet<RepoRelativePath>,
    pub stats: GitObjectReadStats,
}

type TreeEntries = BTreeMap<RepoRelativePath, (u32, String)>;

/// One operation-local read of a fixed candidate's tree and requested blobs.
/// This reader validates the real index but does not inventory untracked or
/// ignored paths, read HEAD/index contents, or classify workspace renames.
/// Call finish before using the observations. The complete candidate tree is
/// read once; work still grows with its entries and with the index entries.
/// Blob sharing is limited to each read_paths call, never another operation.
/// Regular objects use one lazily opened Git process. Config/replace refs are
/// interpreted by that session, not re-read per blob; finish guards HEAD/index
/// and identities, not concurrent changes to Git's interpretation settings.
pub struct GitFixedCandidateRead<'a> {
    authority: &'a WorkspaceAuthority,
    accepted_head: GitHead,
    index_stamp: FileStamp,
    tree: TreeEntries,
    objects: Option<git::CatFileBatch>,
    stats: GitObjectReadStats,
}

impl GitFixedCandidateRead<'_> {
    pub fn read_path(
        &mut self,
        path: &RepoRelativePath,
    ) -> Result<Option<GitFileObject>, GitAuthorityError> {
        observe_object(
            InventoryCommand::Workspace(self.authority.implementation_root()),
            &mut self.objects,
            self.tree.get(path),
            &mut BTreeMap::new(),
            &mut self.stats,
        )
    }

    pub fn read_paths(
        &mut self,
        paths: &[RepoRelativePath],
    ) -> Result<BTreeMap<RepoRelativePath, Option<GitFileObject>>, GitAuthorityError> {
        let mut blobs = BTreeMap::<String, Arc<[u8]>>::new();
        let mut result = BTreeMap::new();
        for path in paths {
            if result.contains_key(path) {
                continue;
            }
            result.insert(
                path.clone(),
                observe_object(
                    InventoryCommand::Workspace(self.authority.implementation_root()),
                    &mut self.objects,
                    self.tree.get(path),
                    &mut blobs,
                    &mut self.stats,
                )?,
            );
        }
        Ok(result)
    }

    pub fn finish(self) -> Result<GitObjectReadStats, GitAuthorityError> {
        if let Some(objects) = self.objects {
            objects
                .finish()
                .map_err(|error| error.into_authority(self.authority.implementation_root()))?;
        }
        let current = self
            .authority
            .revalidate(RevalidationMode::PinnedHead)
            .map_err(|error| match error.code {
                GitAuthorityErrorCode::HeadChanged
                | GitAuthorityErrorCode::BranchChanged
                | GitAuthorityErrorCode::StaleBase => GitAuthorityError::new(
                    GitAuthorityErrorCode::PathUniverseStale,
                    "workspace HEAD no longer matches the fixed candidate read",
                ),
                _ => error,
            })?;
        let index_path = self.authority.index_path();
        if current != self.accepted_head || stamp(&index_path)? != self.index_stamp {
            return Err(GitAuthorityError::at_path(
                GitAuthorityErrorCode::PathUniverseStale,
                index_path,
                "fixed candidate read accepted HEAD or index stamp is stale",
            ));
        }
        Ok(self.stats)
    }
}

impl WorkspaceAuthority {
    /// Read only an explicit fixed candidate. This does not replace workspace
    /// inventory, scope checks, or a caller's later live-input revalidation.
    pub fn read_fixed_candidate(
        &self,
        candidate: &GitCommitId,
    ) -> Result<GitFixedCandidateRead<'_>, GitAuthorityError> {
        let accepted_head = self.revalidate(RevalidationMode::PinnedHead)?;
        let index_path = self.index_path();
        let index_stamp = stamp(&index_path)?;
        let command = InventoryCommand::Workspace(self.implementation_root());
        // Retain the existing mode/OID/path/stage/duplicate validation. An
        // unmerged or malformed index cannot become a valid fixed-input read.
        parse_tracked(&command.read(&["ls-files", "-z", "--stage"])?)?;
        let final_head = self.revalidate(RevalidationMode::PinnedHead)?;
        if final_head != accepted_head || stamp(&index_path)? != index_stamp {
            return Err(GitAuthorityError::at_path(
                GitAuthorityErrorCode::PathUniverseStale,
                index_path,
                "HEAD or index changed while fixed candidate inputs were being acquired",
            ));
        }
        let tree = read_tree(command, candidate)?;
        Ok(GitFixedCandidateRead {
            authority: self,
            accepted_head,
            index_stamp,
            tree,
            objects: None,
            stats: GitObjectReadStats {
                tree_reads: 1,
                ..GitObjectReadStats::default()
            },
        })
    }
}

/// One observation of immutable Git objects, consumed in bounded path groups.
/// The caller must finish before using its facts: finish observes renames and
/// performs the same final universe check as observe_file_versions. No blob
/// bytes are retained between read_paths calls. Tree metadata remains pinned
/// to the two explicit commits; this is not a reusable freshness capability.
/// Regular objects share one lazily opened process. Stable configuration and
/// replace interpretation remain supported; neither this session nor finish
/// locks or snapshots ordinary Git config/replace refs for concurrent changes.
pub struct GitFileVersionRead<'a> {
    authority: &'a WorkspaceAuthority,
    universe: &'a PathUniverse,
    command: InventoryCommand<'a>,
    objects: Option<git::CatFileBatch>,
    base: GitCommitId,
    head: GitCommitId,
    base_tree: TreeEntries,
    head_tree: Option<TreeEntries>,
    stats: GitObjectReadStats,
}

impl GitFileVersionRead<'_> {
    /// Paths from the already pinned base tree, without another Git scan.
    pub fn base_paths(&self) -> impl Iterator<Item = &RepoRelativePath> {
        self.base_tree.keys()
    }

    /// Modes from the already pinned trees/index; no object process or content
    /// read. Useful when one stage needs a body and the others only presence.
    pub fn path_modes(&self, path: &RepoRelativePath) -> [Option<u32>; 3] {
        [
            self.base_tree.get(path).map(|entry| entry.0),
            self.head_tree
                .as_ref()
                .unwrap_or(&self.base_tree)
                .get(path)
                .map(|entry| entry.0),
            self.universe
                .tracked
                .get(path)
                .zip(self.universe.objects.get(path))
                .map(|(mode, _)| *mode),
        ]
    }

    pub fn read_base_path(
        &mut self,
        path: &RepoRelativePath,
    ) -> Result<Option<GitFileObject>, GitAuthorityError> {
        observe_object(
            self.command,
            &mut self.objects,
            self.base_tree.get(path),
            &mut BTreeMap::new(),
            &mut self.stats,
        )
    }

    pub fn read_head_path(
        &mut self,
        path: &RepoRelativePath,
    ) -> Result<Option<GitFileObject>, GitAuthorityError> {
        observe_object(
            self.command,
            &mut self.objects,
            self.head_tree.as_ref().unwrap_or(&self.base_tree).get(path),
            &mut BTreeMap::new(),
            &mut self.stats,
        )
    }

    pub fn read_index_path(
        &mut self,
        path: &RepoRelativePath,
    ) -> Result<Option<GitFileObject>, GitAuthorityError> {
        let entry = self
            .universe
            .tracked
            .get(path)
            .zip(self.universe.objects.get(path))
            .map(|(mode, oid)| (*mode, oid.clone()));
        observe_object(
            self.command,
            &mut self.objects,
            entry.as_ref(),
            &mut BTreeMap::new(),
            &mut self.stats,
        )
    }

    pub fn read_paths(
        &mut self,
        paths: &[RepoRelativePath],
    ) -> Result<BTreeMap<RepoRelativePath, GitPathVersions>, GitAuthorityError> {
        let head_tree = self.head_tree.as_ref().unwrap_or(&self.base_tree);
        let mut blobs = BTreeMap::<String, Arc<[u8]>>::new();
        let mut result = BTreeMap::new();
        for path in paths {
            if result.contains_key(path) {
                continue;
            }
            let index = self
                .universe
                .tracked
                .get(path)
                .zip(self.universe.objects.get(path))
                .map(|(mode, oid)| (*mode, oid.clone()));
            let mut observe = |entry: Option<&(u32, String)>| {
                observe_object(
                    self.command,
                    &mut self.objects,
                    entry,
                    &mut blobs,
                    &mut self.stats,
                )
            };
            result.insert(
                path.clone(),
                GitPathVersions {
                    base: observe(self.base_tree.get(path))?,
                    head: observe(head_tree.get(path))?,
                    index: observe(index.as_ref())?,
                },
            );
        }
        Ok(result)
    }

    pub fn finish(
        self,
    ) -> Result<(BTreeSet<RepoRelativePath>, GitObjectReadStats), GitAuthorityError> {
        if let Some(objects) = self.objects {
            objects
                .finish()
                .map_err(|error| self.command.batch_error(error))?;
        }
        let mut renamed_paths = BTreeSet::new();
        for range in [
            vec![self.base.as_str(), self.head.as_str()],
            vec!["--cached", self.head.as_str()],
            vec![],
        ] {
            // Keep porcelain's stat-only refresh disabled. These are the same
            // three observations, after the object reads, as the batch API.
            let mut args = vec![
                "-c",
                "diff.autoRefreshIndex=false",
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--name-status",
                "-z",
                "--find-renames",
            ];
            args.extend(range);
            args.push("--");
            renamed_paths.extend(parse_renames(&self.command.read(&args)?)?);
        }
        self.authority.validate_universe(self.universe)?;
        Ok((renamed_paths, self.stats))
    }
}

impl WorkspaceAuthority {
    /// Stream bounded groups within one checked observation. Its returned
    /// reader borrows this authority and inventory and must be finished.
    pub fn read_file_versions<'a>(
        &'a self,
        universe: &'a PathUniverse,
        base: &GitCommitId,
    ) -> Result<GitFileVersionRead<'a>, GitAuthorityError> {
        self.read_file_versions_using(
            universe,
            base,
            InventoryCommand::Workspace(self.implementation_root()),
        )
    }

    fn read_file_versions_using<'a>(
        &'a self,
        universe: &'a PathUniverse,
        base: &GitCommitId,
        command: InventoryCommand<'a>,
    ) -> Result<GitFileVersionRead<'a>, GitAuthorityError> {
        self.validate_universe(universe)?;
        let head = match universe.accepted_head() {
            GitHead::Branch { commit, .. } | GitHead::Detached { commit } => commit,
        };
        let base_tree = read_tree(command, base)?;
        let head_tree = (base != head)
            .then(|| read_tree(command, head))
            .transpose()?;
        let stats = GitObjectReadStats {
            tree_reads: if head_tree.is_some() { 2 } else { 1 },
            ..GitObjectReadStats::default()
        };
        Ok(GitFileVersionRead {
            authority: self,
            universe,
            command,
            objects: None,
            base: base.clone(),
            head: head.clone(),
            base_tree,
            head_tree,
            stats,
        })
    }

    /// One bounded operation-local acquisition. HEAD/index freshness is checked
    /// at both boundaries; identical immutable blobs are read only once.
    /// Live authority bytes belong to Store, not this Git observer.
    pub fn observe_file_versions(
        &self,
        universe: &PathUniverse,
        base: &GitCommitId,
        paths: &[RepoRelativePath],
    ) -> Result<GitContentObservations, GitAuthorityError> {
        self.observe_file_versions_using(
            universe,
            base,
            paths,
            InventoryCommand::Workspace(self.implementation_root()),
        )
    }

    fn observe_file_versions_using(
        &self,
        universe: &PathUniverse,
        base: &GitCommitId,
        paths: &[RepoRelativePath],
        command: InventoryCommand<'_>,
    ) -> Result<GitContentObservations, GitAuthorityError> {
        if paths.is_empty() {
            self.validate_universe(universe)?;
            self.validate_universe(universe)?;
            return Ok(GitContentObservations {
                paths: BTreeMap::new(),
                renamed_paths: BTreeSet::new(),
                stats: GitObjectReadStats::default(),
            });
        }
        let mut reader = self.read_file_versions_using(universe, base, command)?;
        let paths = reader.read_paths(paths)?;
        let (renamed_paths, stats) = reader.finish()?;
        Ok(GitContentObservations {
            paths,
            renamed_paths,
            stats,
        })
    }
}

fn read_tree(
    command: InventoryCommand<'_>,
    commit: &GitCommitId,
) -> Result<TreeEntries, GitAuthorityError> {
    let bytes = command.read(&["ls-tree", "-rz", "--full-tree", commit.as_str(), "--"])?;
    parse_tree_entries(&bytes, false)
}

fn parse_tree_entries(bytes: &[u8], include_trees: bool) -> Result<TreeEntries, GitAuthorityError> {
    let mut entries = BTreeMap::new();
    for record in nul_records(bytes)? {
        let tab = record
            .iter()
            .position(|b| *b == b'\t')
            .ok_or_else(invalid_object)?;
        let header = std::str::from_utf8(&record[..tab]).map_err(|_| invalid_object())?;
        let fields: Vec<_> = header.split(' ').collect();
        if fields.len() != 3
            || !valid_object_id(fields[2])
            || !(matches!(
                (fields[0], fields[1]),
                ("100644" | "100755" | "120000", "blob") | ("160000", "commit")
            ) || (include_trees && fields[0] == "040000" && fields[1] == "tree"))
        {
            return Err(invalid_object());
        }
        let mode = u32::from_str_radix(fields[0], 8).map_err(|_| invalid_object())?;
        let path = parse_path(&record[tab + 1..])?;
        if entries.insert(path, (mode, fields[2].to_owned())).is_some() {
            return Err(invalid_object());
        }
    }
    Ok(entries)
}

fn observe_object(
    command: InventoryCommand<'_>,
    objects: &mut Option<git::CatFileBatch>,
    entry: Option<&(u32, String)>,
    blobs: &mut BTreeMap<String, Arc<[u8]>>,
    stats: &mut GitObjectReadStats,
) -> Result<Option<GitFileObject>, GitAuthorityError> {
    let Some((mode, oid)) = entry else {
        return Ok(None);
    };
    let bytes = if matches!(mode, 0o100644 | 0o100755) {
        if let Some(bytes) = blobs.get(oid) {
            stats.blob_reuses += 1;
            Some(bytes.clone())
        } else {
            if objects.is_none() {
                *objects = Some(command.batch()?);
            }
            let session = objects.as_mut().expect("opened object session");
            let response = session
                .read(oid, &["blob", "tag"])
                .map_err(|error| command.batch_read_error(error))?;
            let bytes: Arc<[u8]> = if response.kind == "tag" {
                // Legacy cat-file blob peels tag replacements. Keep that exact
                // Git behavior without adding a tag parser or relaxing Save's
                // type/checksum contract. Only a complete tag response enters
                // this branch; missing/corrupt responses never fall back.
                match command.read(&["cat-file", "blob", oid]) {
                    Ok(bytes) => bytes.into(),
                    Err(error) => {
                        session.poison();
                        return Err(error);
                    }
                }
            } else {
                response.bytes.into()
            };
            stats.blob_reads += 1;
            blobs.insert(oid.clone(), bytes.clone());
            Some(bytes)
        }
    } else {
        None
    };
    Ok(Some(GitFileObject {
        mode: *mode,
        object_id: oid.clone(),
        bytes,
    }))
}

fn parse_renames(bytes: &[u8]) -> Result<BTreeSet<RepoRelativePath>, GitAuthorityError> {
    let fields = nul_records(bytes)?;
    let mut iter = fields.into_iter();
    let mut renamed = BTreeSet::new();
    while let Some(status) = iter.next() {
        let pair = status.first().is_some_and(|c| matches!(c, b'R' | b'C'));
        if !(pair && status.len() > 1 && status[1..].iter().all(u8::is_ascii_digit))
            && !matches!(status, b"A" | b"D" | b"M" | b"T" | b"U" | b"X" | b"B")
        {
            return Err(invalid_object());
        }
        let path = parse_path(iter.next().ok_or_else(invalid_object)?)?;
        if pair {
            renamed.insert(path);
            renamed.insert(parse_path(iter.next().ok_or_else(invalid_object)?)?);
        }
    }
    Ok(renamed)
}

fn invalid_object() -> GitAuthorityError {
    GitAuthorityError::new(
        GitAuthorityErrorCode::InvalidGitOutput,
        "invalid tree/object/diff observation",
    )
}

fn parse_paths(bytes: &[u8]) -> Result<BTreeSet<RepoRelativePath>, GitAuthorityError> {
    let mut paths = BTreeSet::new();
    for record in nul_records(bytes)? {
        let path = parse_path(record)?;
        if !paths.insert(path) {
            return Err(GitAuthorityError::new(
                GitAuthorityErrorCode::InvalidGitOutput,
                "Git inventory contains a duplicate path",
            ));
        }
    }
    Ok(paths)
}

fn nul_records(bytes: &[u8]) -> Result<Vec<&[u8]>, GitAuthorityError> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.last() != Some(&0) {
        return Err(GitAuthorityError::new(
            GitAuthorityErrorCode::InvalidGitOutput,
            "NUL-delimited Git output has an unterminated final record",
        ));
    }
    let records = bytes[..bytes.len() - 1]
        .split(|byte| *byte == 0)
        .collect::<Vec<_>>();
    if records.iter().any(|record| record.is_empty()) {
        return Err(GitAuthorityError::new(
            GitAuthorityErrorCode::InvalidGitOutput,
            "NUL-delimited Git output contains an empty record",
        ));
    }
    Ok(records)
}

pub(crate) fn parse_path(bytes: &[u8]) -> Result<RepoRelativePath, GitAuthorityError> {
    if bytes.iter().any(|byte| *byte < b' ' || *byte == 0x7f) {
        return Err(GitAuthorityError::new(
            GitAuthorityErrorCode::InvalidGitOutput,
            "Git path contains a C0 or DEL control byte",
        ));
    }
    let value = std::str::from_utf8(bytes).map_err(|_| {
        GitAuthorityError::new(GitAuthorityErrorCode::NonUtf8Path, "Git path is not UTF-8")
    })?;
    RepoRelativePath::new(value).map_err(|error| {
        GitAuthorityError::new(GitAuthorityErrorCode::InvalidGitOutput, error.to_string())
    })
}

fn valid_object_id(value: &str) -> bool {
    matches!(value.len(), 40 | 64)
        && value
            .as_bytes()
            .iter()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tracked(path: &[u8]) -> Vec<u8> {
        let mut record = format!("100644 {} 0\t", "0".repeat(40)).into_bytes();
        record.extend_from_slice(path);
        record.push(0);
        record
    }

    #[test]
    fn raw_inventory_parser_rejects_malformed_bytes() {
        let valid = tracked(b"src/lib.rs");
        let parsed = parse_inventory(&valid, b"new.txt\0", b".DS_Store\0").unwrap();
        assert_eq!(parsed.tracked.len(), 1);
        assert_eq!(parsed.untracked.len(), 1);
        assert_eq!(parsed.ignored.len(), 1);

        let malformed = [
            format!("100644 {} 0\tsrc/lib.rs", "0".repeat(40)).into_bytes(),
            format!("100644 {} 0 src/lib.rs\0", "0".repeat(40)).into_bytes(),
            format!("100644 {} 1\tsrc/lib.rs\0", "0".repeat(40)).into_bytes(),
            format!("100600 {} 0\tsrc/lib.rs\0", "0".repeat(40)).into_bytes(),
            format!("100644 {} 0\tsrc/lib.rs\0", "A".repeat(40)).into_bytes(),
            [valid.clone(), valid.clone()].concat(),
            [valid.clone(), b"trailing".to_vec()].concat(),
            tracked(b"bad\npath"),
            tracked(&[b'b', b'a', b'd', 0xff]),
            tracked(b"/absolute"),
            tracked(b"src/../escape"),
            tracked(b"src\\file"),
        ];
        for bytes in malformed {
            assert!(
                parse_inventory(&bytes, b"", b"").is_err(),
                "malformed bytes were accepted: {bytes:?}"
            );
        }
        assert!(parse_inventory(&valid, b"new.txt", b"").is_err());
        assert!(parse_inventory(&valid, b"new.txt\0new.txt\0", b"").is_err());
        assert!(parse_inventory(&valid, b"src/lib.rs\0", b"").is_err());
        assert!(parse_inventory(&valid, b"new.txt\0", b"new.txt\0").is_err());

        let gitlink = format!("160000 {} 0\tvendor/sub\0", "1".repeat(40));
        let parsed = parse_inventory(gitlink.as_bytes(), b"", b"").unwrap();
        assert!(
            parsed
                .gitlinks
                .contains(&RepoRelativePath::new("vendor/sub").unwrap())
        );
    }
}
