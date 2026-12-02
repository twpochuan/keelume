use std::{
    collections::{BTreeMap, BTreeSet},
    fs::Metadata,
    path::{Path, PathBuf},
};

use crate::{
    PathUniverse, WorkspaceAuthority,
    error::{GitAuthorityError, GitAuthorityErrorCode},
    git,
    inventory::{
        MaterialHeadCut, material_index_stamp, parse_path, read_material_head, read_material_index,
        read_material_tree,
    },
};
use keelume_model::RepoRelativePath;
use keelume_model::path::{PathClass, PathTargetKind};
use keelume_model::workspace::FileStamp;

/// Exact canonical material facts with their operation-local freshness guards.
/// Filesystem content and publication guards remain with the Store caller.
#[derive(Debug)]
pub struct MaterialGitReadObservationV1 {
    roots: crate::PhysicalRoots,
    index_stamp: Option<FileStamp>,
    head: Option<MaterialHeadCut>,
    facts: Vec<keelume_model::materials::MaterialGitFactsV1>,
    resolved_paths: BTreeMap<RepoRelativePath, RepoRelativePath>,
    reserved_names: BTreeMap<RepoRelativePath, ReservedNameCaseObservationV1>,
    report_peer_paths: BTreeSet<RepoRelativePath>,
    name_peer_guards: NamePeerGuards,
}

impl MaterialGitReadObservationV1 {
    pub fn facts(&self) -> &[keelume_model::materials::MaterialGitFactsV1] {
        &self.facts
    }

    pub fn revalidate(&self, roots: &crate::PhysicalRoots) -> Result<(), GitAuthorityError> {
        use keelume_model::materials::MaterialHeadNameV1;

        self.revalidate_inputs(roots)?;
        if let Some(MaterialHeadCut::Commit(commit)) = &self.head {
            let paths = self
                .facts
                .iter()
                .filter(|facts| !matches!(facts.head_name, MaterialHeadNameV1::NotRequested))
                .map(|facts| facts.path.clone())
                .collect::<BTreeSet<_>>();
            let tree = read_material_tree(roots.canonical_root(), commit, &paths)?;
            let mut peer_guards = NamePeerGuards::default();
            check_material_name_peers(
                roots.canonical_root(),
                Some(commit),
                &self.report_peer_paths,
                &mut peer_guards,
            )?;
            peer_guards.revalidate(roots.canonical_root())?;
            for facts in &self.facts {
                let same_name = match &facts.head_name {
                    MaterialHeadNameV1::Present { mode, .. } => tree
                        .get(&facts.path)
                        .is_some_and(|(observed, _)| observed == mode),
                    MaterialHeadNameV1::Absent { .. } => !tree.contains_key(&facts.path),
                    _ => true,
                };
                if !same_name {
                    return Err(material_stale(
                        "current Git report name changed after observation",
                    ));
                }
            }
        }
        Ok(())
    }

    fn revalidate_inputs(&self, roots: &crate::PhysicalRoots) -> Result<(), GitAuthorityError> {
        if roots.canonical_root() != self.roots.canonical_root()
            || roots.canonical_root_identity() != self.roots.canonical_root_identity()
            || roots.canonical_git_dir() != self.roots.canonical_git_dir()
            || roots.canonical_git_dir_identity() != self.roots.canonical_git_dir_identity()
            || roots.repository() != self.roots.repository()
        {
            return Err(material_stale(
                "material observation belongs to another physical root",
            ));
        }
        roots.revalidate()?;
        self.name_peer_guards.revalidate(roots.canonical_root())?;
        for observed in self.reserved_names.values() {
            observed.revalidate()?;
        }
        for (path, resolved) in &self.resolved_paths {
            if &inspect_material_boundary(roots.canonical_root(), path)? != resolved {
                return Err(material_stale(
                    "material target spelling changed after observation",
                ));
            }
        }
        if material_index_stamp(roots)? != self.index_stamp {
            return Err(material_stale("material index changed after observation"));
        }
        if let Some(head) = &self.head {
            if &read_material_head(roots.canonical_root())? != head {
                return Err(material_stale("material HEAD changed after observation"));
            }
        }
        Ok(())
    }
}

/// Operation-local case facts for ASCII variants of Git-reserved names.
/// Ordinary paths require no filesystem observation. Callers retain their own
/// namespace, scope and physical effect guards.
#[derive(Debug)]
pub struct ReservedNameCaseObservationV1 {
    family: ReservedNameFamily,
    root: PathBuf,
    path: RepoRelativePath,
    fact: keelume_model::materials::MaterialReservedNameCaseV1,
    namespace_aliases: BTreeSet<PathBuf>,
    ancestors: BTreeMap<PathBuf, keelume_model::workspace::FileIdentity>,
}

impl ReservedNameCaseObservationV1 {
    pub fn fact(&self) -> keelume_model::materials::MaterialReservedNameCaseV1 {
        self.fact
    }

    pub fn aliases_keelume_namespace(&self) -> bool {
        !self.namespace_aliases.is_empty()
    }

    pub fn revalidate(&self) -> Result<(), GitAuthorityError> {
        if self.ancestors.is_empty() {
            return Ok(());
        }
        let current = observe_name_case(&self.root, &self.path, self.family)?;
        if current.fact != self.fact
            || current.namespace_aliases != self.namespace_aliases
            || self
                .ancestors
                .iter()
                .any(|(path, identity)| current.ancestors.get(path) != Some(identity))
        {
            return Err(material_stale(
                "reserved-name parent or case capability changed",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
enum ReservedNameFamily {
    GitControl,
    KeelumeNamespace,
}

impl ReservedNameFamily {
    fn requires_observation(self, path: &RepoRelativePath) -> bool {
        match self {
            Self::GitControl => keelume_model::materials::requires_reserved_name_case(path),
            Self::KeelumeNamespace => path
                .as_str()
                .split('/')
                .any(|part| part != ".keelume" && part.eq_ignore_ascii_case(".keelume")),
        }
    }

    fn may_have_existing_namespace_alias(self, segment: &str) -> bool {
        matches!(self, Self::KeelumeNamespace) && segment.starts_with('.') && !segment.is_ascii()
    }

    fn component_requires_observation(self, segment: &str, last: bool) -> bool {
        match self {
            Self::GitControl => {
                (last
                    || segment.eq_ignore_ascii_case(".git")
                    || (segment.starts_with('.') && !segment.is_ascii()))
                    && keelume_model::materials::requires_reserved_name_case(
                        &RepoRelativePath::new(segment).expect("validated path component"),
                    )
            }
            Self::KeelumeNamespace => {
                segment != ".keelume" && segment.eq_ignore_ascii_case(".keelume")
            }
        }
    }
}

/// Raw-output acquisition uses this second fixed name family to prevent a
/// metadata alias from taking its ordinary external-directory route. The raw
/// caller retains its existing-parent and create-new-leaf effect guards; this
/// observation does not prove prospective Unicode collation.
pub fn observe_keelume_namespace_case(
    root: &Path,
    path: &RepoRelativePath,
) -> Result<ReservedNameCaseObservationV1, GitAuthorityError> {
    observe_name_case(root, path, ReservedNameFamily::KeelumeNamespace)
}

/// Qualify reserved-name spellings against the fixed Git-control name set.
/// Missing parents use their nearest existing directory. Revalidation retains
/// those original identities while allowing the caller to create missing parents.
pub fn observe_reserved_name_case(
    root: &Path,
    path: &RepoRelativePath,
) -> Result<ReservedNameCaseObservationV1, GitAuthorityError> {
    observe_name_case(root, path, ReservedNameFamily::GitControl)
}

fn observe_name_case(
    root: &Path,
    path: &RepoRelativePath,
    family: ReservedNameFamily,
) -> Result<ReservedNameCaseObservationV1, GitAuthorityError> {
    use keelume_model::materials::MaterialReservedNameCaseV1 as Case;
    let mut observed = ReservedNameCaseObservationV1 {
        family,
        root: root.to_owned(),
        path: path.clone(),
        fact: Case::NotRequired,
        namespace_aliases: BTreeSet::new(),
        ancestors: BTreeMap::new(),
    };
    let case_required = family.requires_observation(path);
    if !case_required
        && !path
            .as_str()
            .split('/')
            .any(|part| family.may_have_existing_namespace_alias(part))
    {
        return Ok(observed);
    }
    if !root.is_absolute() {
        return Err(GitAuthorityError::new(
            GitAuthorityErrorCode::InvalidRoot,
            "reserved-name observation requires an absolute root",
        ));
    }
    parse_path(path.as_str().as_bytes())?;
    let segments = path.as_str().split('/').collect::<Vec<_>>();
    if case_required {
        observed.fact = Case::NoReservedNameMatch;
    }
    for (index, segment) in segments.iter().enumerate() {
        let case_component =
            family.component_requires_observation(segment, index + 1 == segments.len());
        let alias_component = family.may_have_existing_namespace_alias(segment);
        if !case_component && !alias_component {
            continue;
        }
        if case_component && matches!(family, ReservedNameFamily::GitControl) && !segment.is_ascii()
        {
            let comparison =
                match compare_reserved_unicode_name(segment, index + 1 == segments.len()) {
                    Ok(comparison) => comparison,
                    Err(_) => Some(Case::Unknown),
                };
            if let Some(comparison) = comparison {
                observed.fact = merge_reserved_name_case(observed.fact, comparison);
                continue;
            }
        }
        let (parent, complete) =
            observe_reserved_parent(root, &segments[..index], &mut observed.ancestors)?;
        if case_component {
            observed.fact = merge_reserved_name_case(observed.fact, directory_name_case(&parent));
        }
        if alias_component {
            let target = root.join(segments[..=index].join("/"));
            let requested = if complete {
                nofollow_child_identity(&parent, segment, &target)?
            } else {
                None
            };
            if let Some(identity) = requested {
                if observed
                    .ancestors
                    .insert(target.clone(), identity)
                    .is_some_and(|prior| prior != identity)
                {
                    return Err(material_stale("namespace alias changed during observation"));
                }
                if nofollow_child_identity(&parent, ".keelume", &target)? == Some(identity) {
                    observed.namespace_aliases.insert(target);
                }
            }
        }
    }
    Ok(observed)
}

/// None means a case-only match still requires the actual parent capability.
/// Results describe this closed native comparison, not general filesystem names.
fn compare_reserved_unicode_name(
    segment: &str,
    last: bool,
) -> Result<Option<keelume_model::materials::MaterialReservedNameCaseV1>, GitAuthorityError> {
    use keelume_model::materials::MaterialReservedNameCaseV1 as Case;
    let controls: &[&str] = if last {
        &[".git", ".gitignore", ".gitattributes"]
    } else {
        &[".git"]
    };
    let mut case_match = false;
    for control in controls {
        if material_name_comparison(segment, control, true)? {
            case_match = true;
            if material_name_comparison(segment, control, false)? {
                return Ok(Some(Case::ReservedNameMatch));
            }
        }
    }
    Ok((!case_match).then_some(Case::NoReservedNameMatch))
}

fn merge_reserved_name_case(
    left: keelume_model::materials::MaterialReservedNameCaseV1,
    right: keelume_model::materials::MaterialReservedNameCaseV1,
) -> keelume_model::materials::MaterialReservedNameCaseV1 {
    use keelume_model::materials::MaterialReservedNameCaseV1 as Case;
    match (left, right) {
        (Case::ReservedNameMatch, _) | (_, Case::ReservedNameMatch) => Case::ReservedNameMatch,
        (Case::Insensitive, _) | (_, Case::Insensitive) => Case::Insensitive,
        (Case::Unknown, _) | (_, Case::Unknown) => Case::Unknown,
        (Case::Sensitive, _) | (_, Case::Sensitive) => Case::Sensitive,
        _ => Case::NoReservedNameMatch,
    }
}

fn observe_reserved_parent(
    root: &Path,
    segments: &[&str],
    ancestors: &mut BTreeMap<PathBuf, keelume_model::workspace::FileIdentity>,
) -> Result<(std::fs::File, bool), GitAuthorityError> {
    use std::os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::OpenOptionsExt,
    };
    let mut directory = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(root)
        .map_err(|error| GitAuthorityError::io(root, error))?;
    let mut current = root.to_owned();
    let mut complete = true;
    let mut metadata = directory
        .metadata()
        .map_err(|error| GitAuthorityError::io(root, error))?;
    let identity = crate::identity::identity_from_metadata(&metadata);
    if ancestors
        .insert(current.clone(), identity)
        .is_some_and(|prior| prior != identity)
    {
        return Err(material_stale(
            "reserved-name root changed during observation",
        ));
    }
    for segment in segments {
        let name = std::ffi::CString::new(*segment).expect("validated path component has no NUL");
        // SAFETY: directory owns a live descriptor and name is NUL-terminated.
        // O_NOFOLLOW applies to each component opened relative to that descriptor.
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::NotFound {
                complete = false;
                break;
            }
            return Err(GitAuthorityError::io(current.join(segment), error));
        }
        // SAFETY: successful openat returns a new descriptor owned by this File.
        directory = unsafe { std::fs::File::from_raw_fd(fd) };
        current.push(segment);
        metadata = directory
            .metadata()
            .map_err(|error| GitAuthorityError::io(&current, error))?;
        let identity = crate::identity::identity_from_metadata(&metadata);
        if ancestors
            .insert(current.clone(), identity)
            .is_some_and(|prior| prior != identity)
        {
            return Err(material_stale(
                "reserved-name ancestor changed during observation",
            ));
        }
    }
    Ok((directory, complete))
}

fn nofollow_child_identity(
    directory: &std::fs::File,
    name: &str,
    target: &Path,
) -> Result<Option<keelume_model::workspace::FileIdentity>, GitAuthorityError> {
    use std::os::fd::AsRawFd;
    let name = std::ffi::CString::new(name).expect("validated component has no NUL");
    let mut metadata = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: directory is live, name is NUL-terminated, and metadata is a
    // correctly sized output. The value is read only after fstatat succeeds.
    let result = unsafe {
        libc::fstatat(
            directory.as_raw_fd(),
            name.as_ptr(),
            metadata.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result != 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(GitAuthorityError::io(target, error));
    }
    // SAFETY: the successful fstatat call initialized the entire stat value.
    let metadata = unsafe { metadata.assume_init() };
    Ok(Some(keelume_model::workspace::FileIdentity {
        device: metadata.st_dev as u64,
        inode: metadata.st_ino as u64,
    }))
}

#[cfg(target_os = "macos")]
fn directory_name_case(
    directory: &std::fs::File,
) -> keelume_model::materials::MaterialReservedNameCaseV1 {
    use keelume_model::materials::MaterialReservedNameCaseV1 as Case;
    use std::os::fd::AsRawFd;
    #[repr(C)]
    struct VolumeCapabilities {
        length: u32,
        capabilities: libc::vol_capabilities_attr_t,
    }
    let mut attributes = libc::attrlist {
        bitmapcount: libc::ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr: 0,
        volattr: libc::ATTR_VOL_INFO | libc::ATTR_VOL_CAPABILITIES,
        dirattr: 0,
        fileattr: 0,
        forkattr: 0,
    };
    let mut result = VolumeCapabilities {
        length: 0,
        capabilities: libc::vol_capabilities_attr_t {
            capabilities: [0; 4],
            valid: [0; 4],
        },
    };
    // SAFETY: both pointers refer to live, correctly sized C-layout values.
    // Only volume capabilities are requested, with the required volume-info bit.
    let status = unsafe {
        libc::fgetattrlist(
            directory.as_raw_fd(),
            std::ptr::from_mut(&mut attributes).cast(),
            std::ptr::from_mut(&mut result).cast(),
            std::mem::size_of::<VolumeCapabilities>(),
            0,
        )
    };
    let format = libc::VOL_CAPABILITIES_FORMAT;
    let flag = libc::VOL_CAP_FMT_CASE_SENSITIVE;
    if status != 0
        || result.length as usize != std::mem::size_of::<VolumeCapabilities>()
        || result.capabilities.valid[format] & flag == 0
    {
        Case::Unknown
    } else if result.capabilities.capabilities[format] & flag != 0 {
        Case::Sensitive
    } else {
        Case::Insensitive
    }
}

#[cfg(not(target_os = "macos"))]
fn directory_name_case(
    _directory: &std::fs::File,
) -> keelume_model::materials::MaterialReservedNameCaseV1 {
    // A platform-wide assumption cannot prove Linux per-directory casefold state.
    keelume_model::materials::MaterialReservedNameCaseV1::Unknown
}

/// Physical parent facts used only when a concrete peer could differ by case.
#[derive(Debug, Default)]
struct NamePeerGuards {
    ancestors: BTreeMap<PathBuf, keelume_model::workspace::FileIdentity>,
    // None identifies the actual worktree root, not an unknown parent.
    parent_cases:
        BTreeMap<Option<RepoRelativePath>, keelume_model::materials::MaterialReservedNameCaseV1>,
}

impl NamePeerGuards {
    fn parent_case(
        &mut self,
        root: &Path,
        parent: Option<&RepoRelativePath>,
    ) -> Result<keelume_model::materials::MaterialReservedNameCaseV1, GitAuthorityError> {
        let key = parent.cloned();
        if let Some(case) = self.parent_cases.get(&key) {
            return Ok(*case);
        }
        let segments = parent
            .map(|parent| parent.as_str().split('/').collect::<Vec<_>>())
            .unwrap_or_default();
        let (directory, _) = observe_reserved_parent(root, &segments, &mut self.ancestors)?;
        let case = directory_name_case(&directory);
        self.parent_cases.insert(key, case);
        Ok(case)
    }

    fn revalidate(&self, root: &Path) -> Result<(), GitAuthorityError> {
        let mut current = Self::default();
        for (parent, expected) in &self.parent_cases {
            if current.parent_case(root, parent.as_ref())? != *expected {
                return Err(material_stale(
                    "Git name peer parent case capability changed",
                ));
            }
        }
        if self
            .ancestors
            .iter()
            .any(|(path, identity)| current.ancestors.get(path) != Some(identity))
        {
            return Err(material_stale("Git name peer parent identity changed"));
        }
        Ok(())
    }
}

fn material_peer_prefix(path: &RepoRelativePath) -> Result<RepoRelativePath, GitAuthorityError> {
    let parts = path.as_str().split('/').collect::<Vec<_>>();
    let first = parts
        .iter()
        .position(|part| !part.is_ascii())
        .unwrap_or(parts.len() - 1);
    if first < 3 || parts[..2] != [".keelume", "materials"] {
        return Err(GitAuthorityError::new(
            GitAuthorityErrorCode::UnknownPath,
            "unproven material name lacks a bounded material prefix",
        ));
    }
    Ok(RepoRelativePath::new(parts[..first].join("/")).expect("validated material prefix"))
}

fn check_material_name_peers(
    root: &Path,
    commit: Option<&keelume_model::GitCommitId>,
    paths: &BTreeSet<RepoRelativePath>,
    guards: &mut NamePeerGuards,
) -> Result<(), GitAuthorityError> {
    if paths.is_empty() {
        return Ok(());
    }
    let include_descendants =
        commit.is_none() || paths.iter().any(|path| !path.as_str().is_ascii());
    let mut prefixes = BTreeSet::<RepoRelativePath>::new();
    for path in paths {
        let prefix = material_peer_prefix(path)?;
        if !include_descendants {
            // Direct-child reads need each distinct parent, including nested parents.
            prefixes.insert(prefix);
            continue;
        }
        if !prefixes.iter().any(|prior| {
            prefix == *prior
                || prefix
                    .as_str()
                    .strip_prefix(prior.as_str())
                    .is_some_and(|tail| tail.starts_with('/'))
        }) {
            prefixes.retain(|prior| {
                !prior
                    .as_str()
                    .strip_prefix(prefix.as_str())
                    .is_some_and(|tail| tail.starts_with('/'))
            });
            prefixes.insert(prefix);
        }
    }
    let peers =
        crate::inventory::read_material_peer_names(root, commit, &prefixes, include_descendants)?;
    let selection = if commit.is_some() {
        PeerMatch::SameDepth
    } else {
        PeerMatch::Boundary
    };
    check_name_peers(root, paths, &peers, selection, guards)
}

fn check_workspace_name_peers(
    root: &Path,
    facts: &[keelume_model::materials::MaterialGitFactsV1],
    guards: &mut NamePeerGuards,
) -> Result<(), GitAuthorityError> {
    let paths = facts
        .iter()
        .filter(|facts| facts.gitlink_ancestor.is_none())
        .collect::<Vec<_>>();
    if paths.is_empty() {
        return Ok(());
    }
    // Even an ASCII tracked leaf can have a Unicode-equivalent indexed
    // ancestor. Exact leaf membership cannot prove that boundary absent.
    // Acquire all names/modes once, without requiring unrelated entries to be
    // merged. The selected exact index read retains its stricter contract.
    let peers = crate::inventory::read_workspace_index_peers(root)?;
    for facts in paths {
        let depth = facts.path.as_str().split('/').count();
        let relevant = peers
            .iter()
            .filter(|(peer, mode)| {
                facts.index_mode.is_none() || *mode == 0o160000 || peer.split('/').count() < depth
            })
            .map(|(peer, _)| peer.clone())
            .collect::<Vec<_>>();
        // An ordinary tracked leaf keeps its existing exact/same-target proof.
        // Every indexed strict ancestor and every gitlink remain relevant.
        check_name_peers(
            root,
            &BTreeSet::from([facts.path.clone()]),
            &relevant,
            PeerMatch::Boundary,
            guards,
        )?;
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PeerMatch {
    SameDepth,
    Boundary,
    Untracked,
    DeclaredUntracked,
}

fn check_name_peers(
    root: &Path,
    paths: &BTreeSet<RepoRelativePath>,
    peers: &[String],
    selection: PeerMatch,
    guards: &mut NamePeerGuards,
) -> Result<(), GitAuthorityError> {
    for path in paths {
        let wanted = path.as_str().split('/').collect::<Vec<_>>();
        for peer in peers {
            if selection == PeerMatch::DeclaredUntracked && path.as_str() == peer {
                continue;
            }
            let actual = peer.split('/').collect::<Vec<_>>();
            // Tree observations include explicit directories. A different leaf
            // beneath an equivalent directory is a distinct report name.
            if selection == PeerMatch::SameDepth && actual.len() != wanted.len() {
                continue;
            }
            let mut different = Vec::new();
            let mut equivalent = true;
            for (index, (wanted_part, peer_part)) in wanted.iter().zip(&actual).enumerate() {
                if wanted_part == peer_part {
                    continue;
                }
                if !material_name_comparison(wanted_part, peer_part, true)? {
                    equivalent = false;
                    break;
                }
                different.push(index);
            }
            if equivalent
                && different.is_empty()
                && matches!(
                    selection,
                    PeerMatch::Untracked | PeerMatch::DeclaredUntracked
                )
            {
                return Err(private_overlap(&root.join(path.as_str())));
            }
            if !equivalent || different.is_empty() {
                continue;
            }
            for index in different {
                let parent = (index != 0).then(|| {
                    RepoRelativePath::new(wanted[..index].join("/")).expect("validated peer parent")
                });
                let case = guards.parent_case(root, parent.as_ref())?;
                if case == keelume_model::materials::MaterialReservedNameCaseV1::Sensitive
                    && !material_name_comparison(wanted[index], actual[index], false)?
                {
                    equivalent = false;
                    break;
                }
            }
            if equivalent {
                return Err(GitAuthorityError::at_path(
                    GitAuthorityErrorCode::CaseCollision,
                    root.join(path.as_str()),
                    "a concrete Git name peer has an unproven distinct path spelling",
                ));
            }
        }
    }
    Ok(())
}

fn material_name_comparison(
    left: &str,
    right: &str,
    ignore_case: bool,
) -> Result<bool, GitAuthorityError> {
    if left.is_ascii() && right.is_ascii() {
        return Ok(if ignore_case {
            left.eq_ignore_ascii_case(right)
        } else {
            left == right
        });
    }
    unicode_material_name_comparison(left, right, ignore_case)
}

#[cfg(target_os = "macos")]
fn unicode_material_name_comparison(
    left: &str,
    right: &str,
    ignore_case: bool,
) -> Result<bool, GitAuthorityError> {
    use std::ffi::c_void;
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFStringCreateWithBytes(
            allocator: *const c_void,
            bytes: *const u8,
            length: isize,
            encoding: u32,
            external: u8,
        ) -> *const c_void;
        fn CFStringCompare(left: *const c_void, right: *const c_void, options: usize) -> isize;
        fn CFRelease(value: *const c_void);
    }
    // SDK CFString.h defines UTF-8=0x08000100, CaseInsensitive=1 and
    // Nonliteral=16 (canonical composed/decomposed equivalence). This comparison
    // can reject an unproven peer; it never establishes a tracked filesystem alias.
    let flags = 16 | usize::from(ignore_case);
    // SAFETY: both strings are valid UTF-8 with live buffers and bounded lengths.
    // Each non-null Create result is released exactly once after comparison.
    unsafe {
        let left_value = CFStringCreateWithBytes(
            std::ptr::null(),
            left.as_ptr(),
            left.len() as isize,
            0x08000100,
            0,
        );
        let right_value = CFStringCreateWithBytes(
            std::ptr::null(),
            right.as_ptr(),
            right.len() as isize,
            0x08000100,
            0,
        );
        let result = if left_value.is_null() || right_value.is_null() {
            Err(GitAuthorityError::new(
                GitAuthorityErrorCode::UnknownPath,
                "material peer name comparison is unavailable",
            ))
        } else {
            Ok(CFStringCompare(left_value, right_value, flags) == 0)
        };
        if !left_value.is_null() {
            CFRelease(left_value);
        }
        if !right_value.is_null() {
            CFRelease(right_value);
        }
        result
    }
}

#[cfg(not(target_os = "macos"))]
fn unicode_material_name_comparison(
    _left: &str,
    _right: &str,
    _ignore_case: bool,
) -> Result<bool, GitAuthorityError> {
    Err(GitAuthorityError::new(
        GitAuthorityErrorCode::UnknownPath,
        "this platform has no qualified Unicode material-peer comparison",
    ))
}

enum PathObservationPurpose {
    Materials,
    Workspace,
    UntrackedWorkspace,
}

impl crate::PhysicalRoots {
    /// Observe a nonempty set of exact canonical paths and their index ancestors.
    /// Only ReportName requests acquire HEAD and exact current-tree names.
    pub fn observe_material_paths(
        &self,
        requests: &[keelume_model::materials::MaterialGitReadV1],
    ) -> Result<MaterialGitReadObservationV1, GitAuthorityError> {
        self.observe_paths(requests, PathObservationPurpose::Materials)
    }

    fn observe_paths(
        &self,
        requests: &[keelume_model::materials::MaterialGitReadV1],
        purpose: PathObservationPurpose,
    ) -> Result<MaterialGitReadObservationV1, GitAuthorityError> {
        use keelume_model::materials::{MaterialGitFactsV1, MaterialHeadNameV1};

        if requests.is_empty() {
            return Err(GitAuthorityError::new(
                GitAuthorityErrorCode::UnknownPath,
                "material observation requires at least one exact path",
            ));
        }
        let mut components = BTreeSet::new();
        let mut reports = BTreeSet::new();
        for request in requests {
            parse_path(request.path().as_str().as_bytes())?;
            components.extend(material_components(request.path()));
            if request.needs_head_name() {
                reports.insert(request.path().clone());
            }
        }
        self.revalidate()?;
        let index_stamp = material_index_stamp(self)?;
        let index = read_material_index(self.canonical_root(), &components)?;
        let head = if reports.is_empty() {
            None
        } else {
            Some(read_material_head(self.canonical_root())?)
        };
        let tree = match &head {
            Some(MaterialHeadCut::Commit(commit)) => {
                read_material_tree(self.canonical_root(), commit, &reports)?
            }
            _ => BTreeMap::new(),
        };
        let mut facts = Vec::with_capacity(requests.len());
        let mut resolved_paths = BTreeMap::new();
        let mut reserved_names = BTreeMap::new();
        for request in requests {
            let path = request.path();
            let mut gitlink_ancestor = None;
            for ancestor in material_components(path) {
                if let Some(mode) = index.get(&ancestor) {
                    if *mode == 0o160000 {
                        gitlink_ancestor = Some(ancestor);
                        break;
                    }
                    if &ancestor != path {
                        return Err(GitAuthorityError::at_path(
                            GitAuthorityErrorCode::UnknownPath,
                            self.canonical_root().join(ancestor.as_str()),
                            "an indexed non-directory ancestor blocks the material path",
                        ));
                    }
                }
            }
            if gitlink_ancestor.is_none() && !resolved_paths.contains_key(path) {
                resolved_paths.insert(
                    path.clone(),
                    inspect_material_boundary(self.canonical_root(), path)?,
                );
            }
            let head_name = if request.needs_head_name() {
                match head.as_ref().expect("report requests acquire HEAD") {
                    MaterialHeadCut::Unborn { .. } => MaterialHeadNameV1::Unborn,
                    MaterialHeadCut::Commit(commit) => match tree.get(path) {
                        Some((mode, _)) => MaterialHeadNameV1::Present {
                            commit: commit.clone(),
                            mode: *mode,
                        },
                        None => MaterialHeadNameV1::Absent {
                            commit: commit.clone(),
                        },
                    },
                }
            } else {
                MaterialHeadNameV1::NotRequested
            };
            if !reserved_names.contains_key(path) {
                reserved_names.insert(
                    path.clone(),
                    observe_reserved_name_case(self.canonical_root(), path)?,
                );
            }
            facts.push(MaterialGitFactsV1 {
                root_identity: self.canonical_root_identity(),
                path: path.clone(),
                index_mode: index.get(path).copied(),
                reserved_name_case: reserved_names[path].fact(),
                gitlink_ancestor,
                head_name,
            });
        }
        let aliases = resolved_paths
            .iter()
            .filter(|(requested, resolved)| requested != resolved)
            .flat_map(|(_, resolved)| material_components(resolved))
            .collect::<BTreeSet<_>>();
        if !aliases.is_empty() {
            let alias_index = read_material_index(self.canonical_root(), &aliases)?;
            for path_facts in &mut facts {
                let Some(resolved) = resolved_paths.get(&path_facts.path) else {
                    continue;
                };
                if resolved == &path_facts.path {
                    continue;
                }
                for ancestor in material_components(resolved) {
                    if let Some(mode) = alias_index.get(&ancestor) {
                        if *mode == 0o160000 {
                            path_facts.gitlink_ancestor = Some(ancestor);
                            break;
                        }
                        if &ancestor != resolved {
                            return Err(GitAuthorityError::at_path(
                                GitAuthorityErrorCode::UnknownPath,
                                self.canonical_root().join(ancestor.as_str()),
                                "an indexed alias ancestor blocks the material path",
                            ));
                        }
                    }
                }
                if let Some(mode) = alias_index.get(resolved) {
                    if path_facts.index_mode.is_some_and(|prior| prior != *mode) {
                        return Err(material_stale(
                            "material target has conflicting indexed aliases",
                        ));
                    }
                    path_facts.index_mode = Some(*mode);
                }
            }
        }
        let mut index_peer_paths = BTreeSet::new();
        let mut report_peer_paths = BTreeSet::new();
        for path_facts in &facts {
            if path_facts.gitlink_ancestor.is_some() {
                continue;
            }
            if !path_facts.path.as_str().is_ascii() && path_facts.index_mode.is_none() {
                index_peer_paths.insert(path_facts.path.clone());
            }
            if matches!(path_facts.head_name, MaterialHeadNameV1::Absent { .. }) {
                report_peer_paths.insert(path_facts.path.clone());
            }
        }
        let mut name_peer_guards = NamePeerGuards::default();
        match purpose {
            PathObservationPurpose::Materials => check_material_name_peers(
                self.canonical_root(),
                None,
                &index_peer_paths,
                &mut name_peer_guards,
            )?,
            PathObservationPurpose::Workspace => {
                check_workspace_name_peers(self.canonical_root(), &facts, &mut name_peer_guards)?
            }
            PathObservationPurpose::UntrackedWorkspace => {
                let paths = resolved_paths.keys().cloned().collect::<BTreeSet<_>>();
                if facts
                    .iter()
                    .any(|fact| fact.index_mode.is_some() || fact.gitlink_ancestor.is_some())
                    || resolved_paths.iter().any(|(path, actual)| path != actual)
                {
                    return Err(private_overlap(self.canonical_root()));
                }
                // Include every index stage. A directory need not itself have
                // an index entry to contain a tracked or conflicted descendant.
                let peers = crate::inventory::read_workspace_index_peers(self.canonical_root())?
                    .into_iter()
                    .map(|(name, _)| name)
                    .collect::<Vec<_>>();
                check_name_peers(
                    self.canonical_root(),
                    &paths,
                    &peers,
                    PeerMatch::Untracked,
                    &mut name_peer_guards,
                )?;
            }
        }
        if let Some(MaterialHeadCut::Commit(commit)) = &head {
            check_material_name_peers(
                self.canonical_root(),
                Some(commit),
                &report_peer_paths,
                &mut name_peer_guards,
            )?;
        }
        let observed = MaterialGitReadObservationV1 {
            roots: self.clone(),
            index_stamp,
            head,
            facts,
            resolved_paths,
            reserved_names,
            report_peer_paths,
            name_peer_guards,
        };
        observed.revalidate_inputs(self)?;
        Ok(observed)
    }
}

fn material_stale(detail: &str) -> GitAuthorityError {
    GitAuthorityError::new(GitAuthorityErrorCode::PathUniverseStale, detail)
}

fn material_components(path: &RepoRelativePath) -> Vec<RepoRelativePath> {
    let mut components = Vec::new();
    let mut current = String::new();
    for segment in path.as_str().split('/') {
        if !current.is_empty() {
            current.push('/');
        }
        current.push_str(segment);
        components.push(RepoRelativePath::new(current.clone()).expect("validated path component"));
    }
    components
}

impl WorkspaceAuthority {
    /// Git's regular-file mode plus physical no-follow boundary facts. Content
    /// acquisition is separate and must retain its own source freshness guard.
    pub fn observe_regular_file_mode(
        &self,
        universe: &PathUniverse,
        path: &RepoRelativePath,
    ) -> Result<Option<u32>, GitAuthorityError> {
        self.check_gitlink_boundary(universe, path)?;
        observe_regular_file_mode_at(self.implementation_root(), path)
    }

    /// Physical mode for the live canonical stage. Store supplies its bytes
    /// and source freshness guard from this same bound canonical root.
    pub fn observe_canonical_regular_file_mode(
        &self,
        universe: &PathUniverse,
        path: &RepoRelativePath,
    ) -> Result<Option<u32>, GitAuthorityError> {
        if self.canonical_root() == self.implementation_root() {
            return self.observe_regular_file_mode(universe, path);
        }
        observe_regular_file_mode_at(self.canonical_root(), path)
    }

    /// A no-follow observation at the first target-read point. No scope policy.
    pub fn observe_path_target(
        &self,
        path: &RepoRelativePath,
    ) -> Result<PathTargetKind, GitAuthorityError> {
        let absolute = self.implementation_root().join(path.as_str());
        match std::fs::symlink_metadata(&absolute) {
            Ok(metadata) => Ok(target_kind(Some(&metadata))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Ok(PathTargetKind::Absent)
            }
            Err(error) => Err(GitAuthorityError::io(&absolute, error)),
        }
    }
    /// Caller chooses the original conditional read point; this only runs Git.
    pub fn observe_path_ignored(&self, path: &RepoRelativePath) -> Result<bool, GitAuthorityError> {
        check_ignored(self, path)
    }
    /// Physical boundary checks retain their original order and early exits.
    pub fn inspect_path_boundary(
        &self,
        path: &RepoRelativePath,
    ) -> Result<PathTargetKind, GitAuthorityError> {
        let boundary = inspect_boundary(self.implementation_root(), path, false)?;
        Ok(target_kind(boundary.target.as_ref()))
    }
    pub fn check_gitlink_boundary(
        &self,
        universe: &PathUniverse,
        path: &RepoRelativePath,
    ) -> Result<(), GitAuthorityError> {
        if universe.gitlinks.iter().any(|root| {
            path == root
                || path
                    .as_str()
                    .strip_prefix(root.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        }) {
            return Err(path_error(
                GitAuthorityErrorCode::GitlinkBoundary,
                self.implementation_root(),
                path,
                "path is a gitlink or lies below one",
            ));
        }
        Ok(())
    }
}
impl PathUniverse {
    /// Inventory classification only; not scope, intent or current ignore policy.
    pub fn path_class(&self, path: &RepoRelativePath) -> Option<PathClass> {
        if self.tracked.contains_key(path) {
            Some(PathClass::Tracked)
        } else if self.untracked.contains(path) {
            Some(PathClass::Untracked)
        } else if self.ignored.contains(path) {
            Some(PathClass::Ignored)
        } else {
            None
        }
    }
}
fn target_kind(metadata: Option<&Metadata>) -> PathTargetKind {
    match metadata {
        None => PathTargetKind::Absent,
        Some(value) if value.is_file() => PathTargetKind::RegularFile,
        Some(_) => PathTargetKind::Other,
    }
}

fn observe_regular_file_mode_at(
    root: &Path,
    path: &RepoRelativePath,
) -> Result<Option<u32>, GitAuthorityError> {
    use std::os::unix::fs::PermissionsExt;
    let boundary = inspect_boundary(root, path, false)?;
    Ok(boundary.target.as_ref().filter(|m| m.is_file()).map(|m| {
        let permissions = m.permissions().mode();
        if permissions & 0o7000 != 0 {
            permissions
        } else if permissions & 0o111 != 0 {
            0o100755
        } else {
            0o100644
        }
    }))
}

struct BoundaryState {
    target: Option<Metadata>,
    resolved_path: PathBuf,
}

pub(crate) fn inspect_material_boundary(
    root: &Path,
    path: &RepoRelativePath,
) -> Result<RepoRelativePath, GitAuthorityError> {
    let boundary = inspect_boundary(root, path, true)?;
    let relative = boundary
        .resolved_path
        .strip_prefix(root)
        .expect("walk stays below root");
    let text = relative.to_str().expect("validated UTF-8 path components");
    RepoRelativePath::new(text).map_err(|error| {
        GitAuthorityError::new(GitAuthorityErrorCode::InvalidGitOutput, error.to_string())
    })
}

fn inspect_boundary(
    root: &Path,
    path: &RepoRelativePath,
    exact_spelling: bool,
) -> Result<BoundaryState, GitAuthorityError> {
    let mut current = root.to_owned();
    let segments = path.as_str().split('/').collect::<Vec<_>>();
    for (index, segment) in segments.iter().enumerate() {
        let actual = check_case_collision(&current, segment, root, path, exact_spelling)?;
        current.push(actual.as_deref().unwrap_or(segment));
        let metadata = match std::fs::symlink_metadata(&current) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if exact_spelling {
                    current.extend(&segments[index + 1..]);
                }
                return Ok(BoundaryState {
                    target: None,
                    resolved_path: current,
                });
            }
            Err(error) => return Err(GitAuthorityError::io(&current, error)),
        };
        if metadata.file_type().is_symlink() {
            return Err(path_error(
                GitAuthorityErrorCode::SymlinkBoundary,
                root,
                path,
                "path crosses or targets a symbolic link",
            ));
        }
        if metadata.is_dir() {
            let marker = current.join(".git");
            match std::fs::symlink_metadata(&marker) {
                Ok(_) => {
                    return Err(path_error(
                        GitAuthorityErrorCode::NestedRepositoryBoundary,
                        root,
                        path,
                        "path crosses or targets a nested Git repository",
                    ));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(GitAuthorityError::io(marker, error)),
            }
        }
        if index + 1 < segments.len() && !metadata.is_dir() {
            return Err(path_error(
                GitAuthorityErrorCode::UnknownPath,
                root,
                path,
                "a non-directory existing component blocks the requested path",
            ));
        }
        if index + 1 == segments.len() {
            return Ok(BoundaryState {
                target: Some(metadata),
                resolved_path: current,
            });
        }
    }
    unreachable!("validated repository path contains at least one segment")
}

fn check_case_collision(
    parent: &std::path::Path,
    wanted: &str,
    root: &Path,
    requested: &RepoRelativePath,
    exact_spelling: bool,
) -> Result<Option<String>, GitAuthorityError> {
    use std::os::unix::fs::MetadataExt;
    if !parent.is_dir() {
        return Ok(None);
    }
    let entries =
        std::fs::read_dir(parent).map_err(|error| GitAuthorityError::io(parent, error))?;
    let alias_target = if exact_spelling {
        let target = parent.join(wanted);
        match std::fs::symlink_metadata(&target) {
            Ok(metadata) => Some(metadata),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(GitAuthorityError::io(target, error)),
        }
    } else {
        None
    };
    let mut actual_spelling = None;
    for entry in entries {
        let entry = entry.map_err(|error| GitAuthorityError::io(parent, error))?;
        let actual = entry.file_name().into_string().map_err(|_| {
            GitAuthorityError::at_path(
                GitAuthorityErrorCode::NonUtf8Path,
                entry.path(),
                "sibling path is not UTF-8",
            )
        })?;
        if actual != wanted && actual.eq_ignore_ascii_case(wanted) {
            return Err(path_error(
                GitAuthorityErrorCode::CaseCollision,
                root,
                requested,
                "ASCII case-insensitive sibling collision",
            ));
        }
        if actual != wanted && (!actual.is_ascii() || !wanted.is_ascii()) {
            if let Some(target) = &alias_target {
                let observed = entry
                    .metadata()
                    .map_err(|error| GitAuthorityError::io(entry.path(), error))?;
                if target.dev() == observed.dev() && target.ino() == observed.ino() {
                    actual_spelling = Some(actual);
                }
            }
        }
    }
    Ok(actual_spelling)
}

fn check_ignored(
    authority: &WorkspaceAuthority,
    path: &RepoRelativePath,
) -> Result<bool, GitAuthorityError> {
    let output = git::run(
        authority.implementation_root(),
        &["check-ignore", "--quiet", "--no-index", "--", path.as_str()],
    )?;
    match output.status {
        0 => Ok(true),
        1 => Ok(false),
        _ => Err(git::command_error(
            authority.implementation_root(),
            &["check-ignore", "--quiet", "--no-index"],
            &output,
        )),
    }
}

fn path_error(
    code: GitAuthorityErrorCode,
    root: &Path,
    path: &RepoRelativePath,
    detail: &str,
) -> GitAuthorityError {
    GitAuthorityError::at_path(code, root.join(path.as_str()), detail)
}

/// Exact implementation-path observations retain the actual two-root binding.
/// The canonical-shaped acquisition view stays private to this Git owner.
#[derive(Debug)]
pub struct WorkspaceGitReadObservationV1 {
    roots: crate::PhysicalRoots,
    observed: MaterialGitReadObservationV1,
    untracked: Option<UntrackedWorkspaceCut>,
}

#[derive(Debug)]
struct UntrackedWorkspaceCut {
    head: MaterialHeadCut,
    original_names: BTreeMap<RepoRelativePath, keelume_model::workspace::FileIdentity>,
}

fn private_overlap(path: &Path) -> GitAuthorityError {
    GitAuthorityError::at_path(
        GitAuthorityErrorCode::ProtectedPath,
        path,
        "a local tool path overlaps a Git name or a physical alias",
    )
}

// Check only direct children of HEAD directories on the requested paths.
// Git's tree names remain observable even after a staged deletion, and the
// fixed object probe neither replaces an object nor fetches a missing one.
fn check_untracked_head(
    root: &Path,
    head: &keelume_model::GitCommitId,
    paths: &BTreeMap<RepoRelativePath, RepoRelativePath>,
    guards: &mut NamePeerGuards,
) -> Result<(), GitAuthorityError> {
    let mut children = BTreeMap::<Option<RepoRelativePath>, BTreeSet<RepoRelativePath>>::new();
    for path in paths.keys() {
        let mut parent = None;
        for part in material_components(path) {
            children.entry(parent).or_default().insert(part.clone());
            parent = Some(part);
        }
    }
    let mut present_directories = BTreeSet::from([None]);
    for (parent, wanted) in children {
        if !present_directories.contains(&parent) {
            continue;
        }
        let prefix = parent.as_ref().map_or("", |p| p.as_str());
        let tree = format!("{}:{prefix}", head.as_str());
        let args = ["ls-tree", "-z", &tree];
        let output = git::fixed_local_probe(root, &args)?;
        if output.status != 0 {
            return Err(git::command_error(root, &args, &output));
        }
        let mut peers = Vec::new();
        for record in output.stdout.split_inclusive(|byte| *byte == 0) {
            let (header, name) = record
                .strip_suffix(&[0])
                .and_then(|record| {
                    record
                        .iter()
                        .position(|b| *b == b'\t')
                        .map(|tab| (&record[..tab], &record[tab + 1..]))
                })
                .ok_or_else(|| material_stale("invalid fixed HEAD tree entry"))?;
            let name = parse_path(name)?;
            let full = match &parent {
                Some(_) => format!("{prefix}/{}", name.as_str()),
                None => name.as_str().to_owned(),
            };
            if let Some(path) = wanted.iter().find(|path| path.as_str() == full) {
                if paths.contains_key(path) || !header.starts_with(b"040000 tree ") {
                    return Err(private_overlap(&root.join(&full)));
                }
                present_directories.insert(Some(path.clone()));
            }
            peers.push(full);
        }
        check_name_peers(root, &wanted, &peers, PeerMatch::SameDepth, guards)?;
    }
    Ok(())
}

fn untracked_name_identities(
    root: &Path,
    paths: &BTreeMap<RepoRelativePath, RepoRelativePath>,
) -> Result<BTreeMap<RepoRelativePath, keelume_model::workspace::FileIdentity>, GitAuthorityError> {
    use std::os::unix::fs::MetadataExt;
    let components = paths
        .keys()
        .flat_map(material_components)
        .collect::<BTreeSet<_>>();
    let mut identities = BTreeMap::new();
    for path in components {
        let absolute = root.join(path.as_str());
        match std::fs::symlink_metadata(&absolute) {
            Ok(metadata) if metadata.is_dir() || metadata.is_file() && metadata.nlink() == 1 => {
                identities.insert(path, crate::identity::identity_from_metadata(&metadata));
            }
            Ok(_) => return Err(private_overlap(&absolute)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(GitAuthorityError::io(absolute, error)),
        }
    }
    Ok(identities)
}
impl WorkspaceGitReadObservationV1 {
    pub fn facts(&self) -> &[keelume_model::materials::MaterialGitFactsV1] {
        self.observed.facts()
    }
    pub fn revalidate(&self, roots: &crate::PhysicalRoots) -> Result<(), GitAuthorityError> {
        if roots.canonical_root() != self.roots.canonical_root()
            || roots.canonical_root_identity() != self.roots.canonical_root_identity()
            || roots.implementation_root() != self.roots.implementation_root()
            || roots.implementation_root_identity() != self.roots.implementation_root_identity()
            || roots.repository() != self.roots.repository()
        {
            return Err(material_stale(
                "workspace path observation belongs to another roots binding",
            ));
        }
        roots.revalidate()?;
        self.observed
            .revalidate(&roots.implementation_path_view())?;
        if let Some(cut) = &self.untracked {
            let root = roots.implementation_root();
            let current = untracked_name_identities(root, &self.observed.resolved_paths)?;
            if read_material_head(root)? != cut.head
                || cut
                    .original_names
                    .iter()
                    .any(|(path, identity)| current.get(path) != Some(identity))
            {
                return Err(material_stale(
                    "local tool Git HEAD or physical path identity changed",
                ));
            }
        }
        Ok(())
    }
}
impl crate::PhysicalRoots {
    pub fn observe_implementation_paths(
        &self,
        paths: &[RepoRelativePath],
    ) -> Result<WorkspaceGitReadObservationV1, GitAuthorityError> {
        self.observe_workspace_paths(
            paths,
            PathObservationPurpose::Workspace,
            &[],
            PeerMatch::Boundary,
        )
    }

    /// Observe exact proposed private roots/effects. A tracked descendant,
    /// non-directory tracked ancestor, name alias or linked target refuses
    /// the acquisition. Ordinary directory ancestors may have tracked siblings.
    pub fn observe_untracked_implementation_paths(
        &self,
        paths: &[RepoRelativePath],
    ) -> Result<WorkspaceGitReadObservationV1, GitAuthorityError> {
        self.observe_untracked_implementation_paths_disjoint(paths, &[])
    }

    /// Also keep each proposed local path disjoint from the supplied exact
    /// delivery/Evidence scopes, under the implementation parent's name rules.
    pub fn observe_untracked_implementation_paths_disjoint(
        &self,
        paths: &[RepoRelativePath],
        protected: &[RepoRelativePath],
    ) -> Result<WorkspaceGitReadObservationV1, GitAuthorityError> {
        self.observe_workspace_paths(
            paths,
            PathObservationPurpose::UntrackedWorkspace,
            protected,
            PeerMatch::Untracked,
        )
    }

    /// Keep exact declared files in the ordinary delivery inventory while checking
    /// their physical names, all Git entries and every other declaration.
    pub fn observe_declared_untracked_implementation_paths(
        &self,
        paths: &[RepoRelativePath],
        declared: &[RepoRelativePath],
    ) -> Result<WorkspaceGitReadObservationV1, GitAuthorityError> {
        self.observe_workspace_paths(
            paths,
            PathObservationPurpose::UntrackedWorkspace,
            declared,
            PeerMatch::DeclaredUntracked,
        )
    }

    fn observe_workspace_paths(
        &self,
        paths: &[RepoRelativePath],
        purpose: PathObservationPurpose,
        protected: &[RepoRelativePath],
        protected_match: PeerMatch,
    ) -> Result<WorkspaceGitReadObservationV1, GitAuthorityError> {
        self.revalidate()?;
        let private = matches!(purpose, PathObservationPurpose::UntrackedWorkspace);
        let requests = paths
            .iter()
            .cloned()
            .map(|path| keelume_model::materials::MaterialGitReadV1::Path { path })
            .collect::<Vec<_>>();
        let mut observed = self
            .implementation_path_view()
            .observe_paths(&requests, purpose)?;
        let untracked = if private {
            let root = self.implementation_root();
            if !protected.is_empty() {
                let peers = protected
                    .iter()
                    .map(|path| path.as_str().to_owned())
                    .collect::<Vec<_>>();
                let requested = observed.resolved_paths.keys().cloned().collect();
                check_name_peers(
                    root,
                    &requested,
                    &peers,
                    protected_match,
                    &mut observed.name_peer_guards,
                )?;
            }
            let head = read_material_head(root)?;
            if let MaterialHeadCut::Commit(commit) = &head {
                check_untracked_head(
                    root,
                    commit,
                    &observed.resolved_paths,
                    &mut observed.name_peer_guards,
                )?;
            }
            Some(UntrackedWorkspaceCut {
                head,
                original_names: untracked_name_identities(root, &observed.resolved_paths)?,
            })
        } else {
            None
        };
        let result = WorkspaceGitReadObservationV1 {
            roots: self.clone(),
            observed,
            untracked,
        };
        if private {
            result.revalidate(self)?;
        }
        Ok(result)
    }
}
