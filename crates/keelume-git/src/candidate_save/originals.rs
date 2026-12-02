//! Self-contained originals and construction-closed checked acquisition.
//! Content sharing never merges path roles or grants save authority.
use super::{
    batch::ObjectBatch,
    error::{SaveGitError, io},
    hash::{object_id, parse_hex},
    index::SaveIndexImageV1,
    repository::{SaveRepositoryV1, read_regular},
    tree::{self, Entry, invalid},
};
use crate::WorkspaceAuthority;
use keelume_model::{RepoRelativePath, candidate_save::*};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::CString,
    fs,
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
    process::Stdio,
};

type Trees = BTreeMap<Vec<u8>, BTreeMap<Vec<u8>, Entry>>;

/// Neither Deserialize nor a public constructor can create checked originals.
/// This proves immutable content correspondence, not current admission, HEAD,
/// worktree freshness, visibility or durability at a later effect boundary.
#[derive(Debug)]
pub struct SaveOriginalsV1 {
    package: SaveOriginalPackageV1,
    head: SaveHeadOriginalV1,
    index: SaveIndexImageV1,
    paths: Vec<SavePathOriginalV1>,
    root: Vec<u8>,
    trees: Trees,
    conversions: Vec<SavePathConversionV1>,
}
impl SaveOriginalsV1 {
    pub fn package(&self) -> &SaveOriginalPackageV1 {
        &self.package
    }
    pub fn head(&self) -> &SaveHeadOriginalV1 {
        &self.head
    }
    pub fn index(&self) -> &SaveIndexImageV1 {
        &self.index
    }
    pub fn paths(&self) -> &[SavePathOriginalV1] {
        &self.paths
    }
    pub fn object_format(&self) -> SaveObjectFormatV1 {
        self.package.environment.object_format
    }
    pub fn conversions(&self) -> &[SavePathConversionV1] {
        &self.conversions
    }
    pub(crate) fn root_tree(&self) -> &[u8] {
        &self.root
    }
    pub(crate) fn trees(&self) -> &Trees {
        &self.trees
    }
}

impl SaveRepositoryV1 {
    /// Exact original-base -> candidate changed paths before writing candidate
    /// objects. Overlay the fixed delta on Git's base -> original-HEAD facts;
    /// a reverted path disappears, unlike a union of dirty and committed paths.
    /// No content conversion, index update or temporary Git object is needed.
    pub fn candidate_changed_paths(
        &self,
        originals: &SaveOriginalsV1,
        base: &keelume_model::GitCommitId,
        delta: &[keelume_model::candidate_save::SaveIndexChangeV1],
    ) -> Result<Vec<RepoRelativePath>, SaveGitError> {
        if !delta.windows(2).all(|p| p[0].path < p[1].path) {
            return Err(invalid("candidate delta is not sorted and unique"));
        }
        let parent = super::hash::hex(&originals.head().commit.object_id);
        let raw = self.read(&[
            "diff-tree",
            "--no-commit-id",
            "--raw",
            "--full-index",
            "--no-abbrev",
            "-r",
            "--no-renames",
            "--no-ext-diff",
            "-z",
            base.as_str(),
            &parent,
            "--",
        ])?;
        let format = originals.object_format();
        let mut differences = BTreeMap::new();
        let mut fields = raw.split(|b| *b == 0);
        loop {
            let header = fields
                .next()
                .ok_or_else(|| invalid("missing diff-tree delimiter"))?;
            if header.is_empty() {
                if fields.next().is_some() {
                    return Err(invalid("trailing diff-tree fields"));
                }
                break;
            }
            let header =
                std::str::from_utf8(header).map_err(|_| invalid("non-ASCII diff header"))?;
            let columns = header
                .strip_prefix(':')
                .ok_or_else(|| invalid("invalid diff header"))?
                .split(' ')
                .collect::<Vec<_>>();
            if columns.len() != 5 || !matches!(columns[4], "A" | "D" | "M" | "T") {
                return Err(invalid("unsupported cumulative diff record"));
            }
            let entry = |mode: &str, oid: &str| -> Result<Option<SaveTreeEntryV1>, SaveGitError> {
                let mode =
                    u32::from_str_radix(mode, 8).map_err(|_| invalid("invalid diff mode"))?;
                let oid = parse_hex(oid, format.oid_bytes())?;
                if mode == 0 {
                    if oid.iter().any(|b| *b != 0) {
                        return Err(invalid("absent diff entry has OID"));
                    }
                    Ok(None)
                } else {
                    if oid.iter().all(|b| *b == 0) {
                        return Err(invalid("present diff entry has zero OID"));
                    }
                    Ok(Some(SaveTreeEntryV1 {
                        mode,
                        object_id: oid,
                    }))
                }
            };
            let before = entry(columns[0], columns[2])?;
            let after = entry(columns[1], columns[3])?;
            let path = fields.next().ok_or_else(|| invalid("diff path missing"))?;
            let path = std::str::from_utf8(path)
                .map_err(|_| unsupported("non-UTF-8 cumulative delivery path"))?;
            let path =
                RepoRelativePath::new(path).map_err(|_| invalid("invalid cumulative path"))?;
            if before == after || differences.insert(path, (before, after)).is_some() {
                return Err(invalid("duplicate or unchanged diff entry"));
            }
        }
        for change in delta {
            let path =
                std::str::from_utf8(&change.path).map_err(|_| invalid("non-UTF-8 save path"))?;
            let path = RepoRelativePath::new(path).map_err(|_| invalid("invalid save path"))?;
            let row = originals
                .package
                .paths
                .binary_search_by(|row| row.path.cmp(&path))
                .map(|i| &originals.package.paths[i])
                .map_err(|_| invalid("delta lacks original path"))?;
            let before = if let Some((base, head)) = differences.remove(&path) {
                if head != row.head {
                    return Err(invalid("diff HEAD differs from checked original"));
                }
                base
            } else {
                row.head.clone()
            };
            if before != change.after {
                differences.insert(path, (before, change.after.clone()));
            }
        }
        Ok(differences.into_keys().collect())
    }

    pub fn observe_originals(
        &self,
        authority: &WorkspaceAuthority,
        paths: &[RepoRelativePath],
    ) -> Result<SaveOriginalsV1, SaveGitError> {
        self.check_authority(authority)?;
        check_paths(paths)?;
        let index = self.read_index()?;
        let reference = self.head_reference()?;
        let format = self.facts().object_format;
        let mut batch = ObjectBatch::open(self)?;
        let commit = batch.read(SaveObjectKindV1::Commit, &reference.commit_id)?;
        let root = tree::commit_tree(&commit, format)?;
        let mut table = BTreeMap::from([(commit.object_id.clone(), commit)]);
        let mut trees = Trees::new();
        let attributes = self.observe_attributes(paths)?;
        let mut references = Vec::with_capacity(paths.len());
        for path in paths {
            authority.inspect_path_boundary(path)?;
            let mut oid = root.clone();
            let components = path
                .as_str()
                .as_bytes()
                .split(|b| *b == b'/')
                .collect::<Vec<_>>();
            let mut found = None;
            for (position, name) in components.iter().enumerate() {
                if !trees.contains_key(&oid) {
                    let object = batch.read(SaveObjectKindV1::Tree, &oid)?;
                    let entries = tree::decode(&object.bytes, format)?;
                    trees.insert(
                        oid.clone(),
                        entries
                            .into_iter()
                            .map(|entry| (entry.name.clone(), entry))
                            .collect(),
                    );
                    table.insert(oid.clone(), object);
                }
                let Some(entry) = trees[&oid].get(*name) else {
                    break;
                };
                if position + 1 == components.len() {
                    found = Some(entry.clone());
                    break;
                }
                if entry.mode != 0o040000 {
                    break;
                }
                oid = entry.oid.clone();
            }
            let h = found.map(|entry| SaveTreeEntryV1 {
                mode: entry.mode,
                object_id: entry.oid,
            });
            let i = index_entry(&index, path);
            for entry in [&h, &i].into_iter().flatten() {
                regular_mode(entry.mode)?;
                let object = batch.read(SaveObjectKindV1::Blob, &entry.object_id)?;
                table.insert(object.object_id.clone(), object);
            }
            let w = read_worktree(authority.implementation_root(), path)?.map(|file| {
                let oid = object_id(format, SaveObjectKindV1::Blob, &file.bytes);
                table.entry(oid.clone()).or_insert(SaveObjectOriginalV1 {
                    kind: SaveObjectKindV1::Blob,
                    object_id: oid.clone(),
                    bytes: file.bytes,
                });
                SaveTreeEntryV1 {
                    mode: file.mode,
                    object_id: oid,
                }
            });
            references.push(SavePathReferenceV1 {
                path: path.clone(),
                head: h,
                index: i,
                worktree: w,
                attributes: attributes
                    .get(path.as_str().as_bytes())
                    .cloned()
                    .ok_or_else(|| invalid("missing attribute observation"))?,
            });
        }
        batch.finish()?;
        let package = SaveOriginalPackageV1 {
            schema_version: 1,
            repository: self.repository_identity()?,
            environment: self.facts().clone(),
            raw_index: index.shared_raw().clone(),
            head: reference,
            objects: table.into_values().collect(),
            paths: references,
        };
        let checked = assemble(package, index, trees)?;
        if self.read_index()?.projection() != checked.index().projection() {
            return Err(changed("index changed while acquiring originals"));
        }
        self.check_head(checked.head())?;
        self.revalidate_environment()?;
        Ok(checked)
    }

    /// Validate a complete original request once in this invocation. Live
    /// before/partial/after classification is separate: recovery may follow a
    /// successful ref effect, so this does not demand HEAD is still before.
    pub fn check_original_package(
        &self,
        package: SaveOriginalPackageV1,
    ) -> Result<SaveOriginalsV1, SaveGitError> {
        self.check_original_package_at_issuance(package, Some(&self.repository_identity()?))
    }

    /// The caller supplies the repository independently witnessed by the
    /// resolved intent for this live workspace. Keep every original field in
    /// the package, including the device numbers used in the fixed intent.
    pub fn check_original_package_at_issuance(
        &self,
        package: SaveOriginalPackageV1,
        issued: Option<&SaveRepositoryIdentityV1>,
    ) -> Result<SaveOriginalsV1, SaveGitError> {
        let live = self.repository_identity()?;
        if package.schema_version != 1
            || issued != Some(&package.repository)
            || live.root != package.repository.root
            || live.root_identity.inode != package.repository.root_identity.inode
            || live.git_dir != package.repository.git_dir
            || live.git_dir_identity.inode != package.repository.git_dir_identity.inode
            || live.common_dir != package.repository.common_dir
            || live.common_dir_identity.inode != package.repository.common_dir_identity.inode
            || !self.same_interpretation(&package.environment)
        {
            return Err(invalid("original repository or interpretation differs"));
        }
        validate_head_reference(&package.head)?;
        if self.git_path(&package.head.symbolic_target)? != package.head.branch_path {
            return Err(invalid("original branch path differs"));
        }
        let format = self.facts().object_format;
        let index = SaveIndexImageV1::from_shared(format, package.raw_index.clone())?;
        let mut trees = Trees::new();
        for object in &package.objects {
            tree::checked(object, format)?;
            if object.kind == SaveObjectKindV1::Tree {
                trees.insert(
                    object.object_id.clone(),
                    tree::decode(&object.bytes, format)?
                        .into_iter()
                        .map(|entry| (entry.name.clone(), entry))
                        .collect(),
                );
            }
        }
        assemble(package, index, trees)
    }

    fn head_reference(&self) -> Result<SaveHeadReferenceV1, SaveGitError> {
        let symbolic_target = one_line(self.read(&["symbolic-ref", "--quiet", "HEAD"])?)?;
        let result = SaveHeadReferenceV1 {
            raw_head: read_regular(Path::new(&self.facts().head_path))?.into(),
            branch_path: self.git_path(&symbolic_target)?,
            commit_id: parse_hex(
                &one_line(self.read(&["show-ref", "--verify", "--hash", &symbolic_target])?)?,
                self.facts().object_format.oid_bytes(),
            )?,
            symbolic_target,
        };
        validate_head_reference(&result)?;
        Ok(result)
    }

    pub fn check_head(&self, expected: &SaveHeadOriginalV1) -> Result<(), SaveGitError> {
        let actual = self.head_reference()?;
        if actual.raw_head.as_ref() != expected.raw_head
            || actual.symbolic_target != expected.symbolic_target
            || actual.branch_path != expected.branch_path
            || actual.commit_id != expected.commit.object_id
        {
            return Err(changed("exact HEAD/branch observation changed"));
        }
        Ok(())
    }

    /// Reobserve only W at the locked effect boundary. Index locks do not lock
    /// editors; callers must retain this check and the independent admission.
    pub fn check_worktree(
        &self,
        authority: &WorkspaceAuthority,
        originals: &[SavePathOriginalV1],
    ) -> Result<(), SaveGitError> {
        self.check_authority(authority)?;
        for original in originals {
            authority.inspect_path_boundary(&original.path)?;
            if read_worktree(authority.implementation_root(), &original.path)? != original.worktree
            {
                return Err(changed("working bytes/type/mode/absence changed"));
            }
        }
        let paths = originals
            .iter()
            .map(|original| original.path.clone())
            .collect::<Vec<_>>();
        let attributes = self.observe_attributes(&paths)?;
        for original in originals {
            if attributes.get(original.path.as_str().as_bytes()) != Some(&original.attributes) {
                return Err(changed("effective attributes changed"));
            }
        }
        Ok(())
    }

    fn observe_attributes(
        &self,
        paths: &[RepoRelativePath],
    ) -> Result<BTreeMap<Vec<u8>, Vec<SaveAttributeV1>>, SaveGitError> {
        const NAMES: [&str; 6] = [
            "text",
            "eol",
            "working-tree-encoding",
            "ident",
            "filter",
            "crlf",
        ];
        let mut child = self
            .command()
            .args(["check-attr", "-z", "--stdin"])
            .args(NAMES)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| io(Path::new(&self.facts().head_path), error))?;
        let mut input = child.stdin.take().expect("piped stdin");
        // Bounded paths are sent concurrently with output collection by using a
        // writer thread: neither pipe can deadlock on a large allowed workset.
        let bytes = paths
            .iter()
            .flat_map(|path| path.as_str().bytes().chain([0]))
            .collect::<Vec<_>>();
        let writer = std::thread::spawn(move || input.write_all(&bytes));
        let output = child
            .wait_with_output()
            .map_err(|error| io(Path::new(&self.facts().head_path), error))?;
        writer
            .join()
            .map_err(|_| changed("attribute input writer failed"))?
            .map_err(|error| io(Path::new(&self.facts().head_path), error))?;
        if !output.status.success() {
            return Err(SaveGitError::CommandFailed(format!(
                "check-attr: {}",
                crate::git::stderr_detail(&output.stderr)
            )));
        }
        let mut fields = output.stdout.split(|byte| *byte == 0);
        let mut result = BTreeMap::new();
        for path in paths {
            let mut values = Vec::new();
            for name in NAMES {
                if fields.next() != Some(path.as_str().as_bytes())
                    || fields.next() != Some(name.as_bytes())
                {
                    return Err(changed("unexpected attribute output coordinates"));
                }
                let value = std::str::from_utf8(
                    fields
                        .next()
                        .ok_or_else(|| changed("truncated attribute output"))?,
                )
                .map_err(|_| unsupported("non-UTF-8 effective attribute"))?;
                values.push(SaveAttributeV1 {
                    name: name.into(),
                    value: value.into(),
                });
            }
            result.insert(path.as_str().as_bytes().to_vec(), values);
        }
        if fields.next() != Some(&[][..]) || fields.next().is_some() {
            return Err(changed("unexpected trailing attribute output"));
        }
        Ok(result)
    }
}

fn validate_head_reference(head: &SaveHeadReferenceV1) -> Result<(), SaveGitError> {
    if !head.symbolic_target.starts_with("refs/heads/")
        || !(head.raw_head.as_ref() == format!("ref: {}\n", head.symbolic_target).as_bytes()
            || head.raw_head.as_ref() == format!("ref: {}", head.symbolic_target).as_bytes())
    {
        return Err(invalid("raw HEAD and ordinary symbolic branch disagree"));
    }
    Ok(())
}
fn check_paths(paths: &[RepoRelativePath]) -> Result<(), SaveGitError> {
    if paths.is_empty() || !paths.windows(2).all(|pair| pair[0] < pair[1]) {
        return Err(invalid(
            "original paths must be nonempty, sorted and unique",
        ));
    }
    Ok(())
}
fn regular_mode(mode: u32) -> Result<(), SaveGitError> {
    if matches!(mode, 0o100644 | 0o100755) {
        Ok(())
    } else {
        Err(unsupported("affected path is not regular"))
    }
}
fn index_entry(index: &SaveIndexImageV1, path: &RepoRelativePath) -> Option<SaveTreeEntryV1> {
    let entries = &index.projection().entries;
    entries
        .binary_search_by(|entry| entry.path.as_slice().cmp(path.as_str().as_bytes()))
        .ok()
        .map(|position| SaveTreeEntryV1 {
            mode: entries[position].mode,
            object_id: entries[position].object_id.clone(),
        })
}
fn assemble(
    package: SaveOriginalPackageV1,
    index: SaveIndexImageV1,
    trees: Trees,
) -> Result<SaveOriginalsV1, SaveGitError> {
    check_paths(
        &package
            .paths
            .iter()
            .map(|p| p.path.clone())
            .collect::<Vec<_>>(),
    )?;
    validate_head_reference(&package.head)?;
    if !package
        .objects
        .windows(2)
        .all(|pair| pair[0].object_id < pair[1].object_id)
    {
        return Err(invalid("object table is not sorted and unique"));
    }
    let table = package
        .objects
        .iter()
        .map(|object| (object.object_id.clone(), object))
        .collect::<BTreeMap<_, _>>();
    let mut used = BTreeSet::new();
    let mut lookup = |oid: &[u8], kind| -> Result<SaveObjectOriginalV1, SaveGitError> {
        let object = table
            .get(oid)
            .ok_or_else(|| invalid("missing referenced original"))?;
        if object.kind != kind {
            return Err(invalid("referenced original type differs"));
        }
        used.insert(oid.to_vec());
        Ok((*object).clone())
    };
    let commit = lookup(&package.head.commit_id, SaveObjectKindV1::Commit)?;
    let root = tree::commit_tree(&commit, package.environment.object_format)?;
    let mut paths = Vec::with_capacity(package.paths.len());
    let mut needed_trees = BTreeSet::new();
    for reference in &package.paths {
        let mut oid = root.clone();
        let parts = reference
            .path
            .as_str()
            .as_bytes()
            .split(|b| *b == b'/')
            .collect::<Vec<_>>();
        let mut h = None;
        for (position, name) in parts.iter().enumerate() {
            needed_trees.insert(oid.clone());
            lookup(&oid, SaveObjectKindV1::Tree)?;
            let entries = trees
                .get(&oid)
                .ok_or_else(|| invalid("missing parsed ancestor"))?;
            let Some(entry) = entries.get(*name) else {
                break;
            };
            if position + 1 == parts.len() {
                h = Some(SaveTreeEntryV1 {
                    mode: entry.mode,
                    object_id: entry.oid.clone(),
                });
                break;
            }
            if entry.mode != 0o040000 {
                break;
            }
            oid = entry.oid.clone();
        }
        if h != reference.head || index_entry(&index, &reference.path) != reference.index {
            return Err(invalid("path H/I role differs from original tree/index"));
        }
        let mut tracked = |entry: &Option<SaveTreeEntryV1>| -> Result<Option<SaveTrackedOriginalV1>, SaveGitError> {
            entry.as_ref().map(|entry| { regular_mode(entry.mode)?;
                Ok(SaveTrackedOriginalV1 { mode: entry.mode, object: lookup(&entry.object_id, SaveObjectKindV1::Blob)? })
            }).transpose()
        };
        let head = tracked(&reference.head)?;
        let index = tracked(&reference.index)?;
        let worktree = tracked(&reference.worktree)?.map(|entry| SaveFileOriginalV1 {
            mode: entry.mode,
            bytes: entry.object.bytes,
        });
        if reference
            .attributes
            .iter()
            .map(|a| a.name.as_str())
            .collect::<Vec<_>>()
            != [
                "text",
                "eol",
                "working-tree-encoding",
                "ident",
                "filter",
                "crlf",
            ]
        {
            return Err(invalid("incomplete or unordered conversion facts"));
        }
        paths.push(SavePathOriginalV1 {
            path: reference.path.clone(),
            head,
            index,
            worktree,
            attributes: reference.attributes.clone(),
        });
    }
    if used.len() != table.len() || needed_trees.len() != trees.len() {
        return Err(invalid(
            "unreferenced object or nonancestor tree in package",
        ));
    }
    let head = SaveHeadOriginalV1 {
        raw_head: package.head.raw_head.to_vec(),
        symbolic_target: package.head.symbolic_target.clone(),
        branch_path: package.head.branch_path.clone(),
        commit,
        tree_objects: needed_trees
            .iter()
            .map(|oid| (*table[oid]).clone())
            .collect(),
    };
    let conversions = conversion_facts(&package.environment, &paths)?;
    Ok(SaveOriginalsV1 {
        package,
        head,
        index,
        paths,
        root,
        trees,
        conversions,
    })
}

fn conversion_facts(
    environment: &SaveGitEnvironmentV1,
    paths: &[SavePathOriginalV1],
) -> Result<Vec<SavePathConversionV1>, SaveGitError> {
    // config's documented -z --show-origin framing. Later occurrences override
    // earlier ones; retain the original bytes/locations in the external package.
    let fields = environment
        .config_with_origins
        .split(|b| *b == 0)
        .collect::<Vec<_>>();
    if fields.last() != Some(&&[][..]) || fields.len() % 2 != 1 {
        return Err(unsupported("invalid conversion config framing"));
    }
    let mut autocrlf = false;
    for pair in fields[..fields.len() - 1].chunks_exact(2) {
        let split = pair[1].iter().position(|b| *b == b'\n');
        let (key, value) = split.map_or((pair[1], &[][..]), |p| (&pair[1][..p], &pair[1][p + 1..]));
        if key == b"core.autocrlf" {
            autocrlf = match value.to_ascii_lowercase().as_slice() {
                b"true" | b"yes" | b"on" | b"1" | b"input" => true,
                b"" => split.is_none(),
                b"false" | b"no" | b"off" | b"0" => false,
                _ => return Err(unsupported("invalid core.autocrlf value")),
            };
        }
    }
    let inactive = |value: &str| matches!(value, "unspecified" | "unset");
    paths
        .iter()
        .map(|path| {
            let mut required = Vec::new();
            if let Some(worktree) = &path.worktree {
                let attr = |name: &str| {
                    path.attributes
                        .iter()
                        .find(|a| a.name == name)
                        .map(|a| a.value.as_str())
                        .ok_or_else(|| invalid("missing conversion attribute"))
                };
                let filter = attr("filter")?;
                if !inactive(filter) {
                    required.push(SaveConversionV1::ExternalFilter);
                }
                let encoding = attr("working-tree-encoding")?;
                if !inactive(encoding) {
                    required.push(SaveConversionV1::WorkingTreeEncoding);
                }
                let ident = attr("ident")?;
                if ident == "set" && worktree.bytes.windows(4).any(|w| w == b"$Id:") {
                    required.push(SaveConversionV1::Ident);
                } else if !matches!(ident, "set" | "unset" | "unspecified") {
                    required.push(SaveConversionV1::UnknownInterpretation);
                }
                let text = attr("text")?;
                let crlf = attr("crlf")?;
                let eol = attr("eol")?;
                let disabled = text == "unset" || (text == "unspecified" && crlf == "unset");
                let configured = matches!(text, "set" | "auto")
                    || matches!(crlf, "set" | "input")
                    || matches!(eol, "lf" | "crlf")
                    || autocrlf;
                if !matches!(text, "set" | "auto" | "unset" | "unspecified")
                    || !matches!(crlf, "set" | "input" | "unset" | "unspecified")
                    || !matches!(eol, "lf" | "crlf" | "unset" | "unspecified")
                {
                    required.push(SaveConversionV1::UnknownInterpretation);
                } else if !disabled && configured && worktree.bytes.windows(2).any(|w| w == b"\r\n")
                {
                    // Conservative where Git's auto-text/binary/index heuristics
                    // could suppress cleaning. Do not run a filter to decide.
                    required.push(SaveConversionV1::LineEndings);
                }
            }
            Ok(SavePathConversionV1 {
                path: path.path.clone(),
                required,
            })
        })
        .collect()
}
fn read_worktree(
    root: &Path,
    path: &RepoRelativePath,
) -> Result<Option<SaveFileOriginalV1>, SaveGitError> {
    let mut directory = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(root)
        .map_err(|error| io(root, error))?;
    let parts = path.as_str().split('/').collect::<Vec<_>>();
    for (position, part) in parts.iter().enumerate() {
        let name = CString::new(*part).map_err(|_| unsupported("NUL in original path"))?;
        let last = position + 1 == parts.len();
        let flags = libc::O_RDONLY
            | libc::O_CLOEXEC
            | libc::O_NOFOLLOW
            | if last {
                libc::O_NONBLOCK
            } else {
                libc::O_DIRECTORY
            };
        // Each ancestor is opened relative to the retained directory descriptor;
        // neither a target symlink nor a symlink parent can redirect this read.
        let fd = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(io(&root.join(path.as_str()), error));
        }
        let mut file = unsafe { fs::File::from_raw_fd(fd) };
        if !last {
            directory = file;
            continue;
        }
        let before = file.metadata().map_err(|error| io(root, error))?;
        if !before.is_file() || before.mode() & 0o7000 != 0 {
            return Err(unsupported(
                "working original is not a regular supported mode",
            ));
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|error| io(root, error))?;
        let after = file.metadata().map_err(|error| io(root, error))?;
        let stamp = |value: &fs::Metadata| {
            (
                value.dev(),
                value.ino(),
                value.len(),
                value.mode(),
                value.mtime(),
                value.mtime_nsec(),
                value.ctime(),
                value.ctime_nsec(),
            )
        };
        if stamp(&before) != stamp(&after) || bytes.len() as u64 != before.len() {
            return Err(changed("working original changed during read"));
        }
        return Ok(Some(SaveFileOriginalV1 {
            mode: if before.mode() & 0o111 != 0 {
                0o100755
            } else {
                0o100644
            },
            bytes: bytes.into(),
        }));
    }
    Err(unsupported("empty original path"))
}

fn one_line(bytes: Vec<u8>) -> Result<String, SaveGitError> {
    let bytes = bytes
        .strip_suffix(b"\n")
        .ok_or_else(|| changed("missing Git line delimiter"))?;
    if bytes.is_empty() || bytes.iter().any(|byte| *byte < 32 || *byte == 127) {
        return Err(changed("invalid Git line"));
    }
    String::from_utf8(bytes.to_vec()).map_err(|_| unsupported("non-UTF-8 Git ref"))
}
fn unsupported(detail: &str) -> SaveGitError {
    SaveGitError::UnsupportedEnvironment(detail.into())
}
fn changed(detail: &str) -> SaveGitError {
    SaveGitError::EnvironmentChanged(detail.into())
}
