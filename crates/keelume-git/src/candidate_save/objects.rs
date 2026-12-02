//! Pure construction of the one fixed candidate. No process, clock or Git
//! effect is used here. Attempt owns which content and metadata are admitted.
use super::{
    error::SaveGitError,
    hash::{hex, object_id},
    originals::SaveOriginalsV1,
    tree::{self, Entry, invalid},
};
use keelume_model::candidate_save::{
    SaveBytesV1, SaveCommitIdentityV1, SaveCommitMetadataV1, SaveIndexChangeV1, SaveObjectFormatV1,
    SaveObjectKindV1, SaveObjectOriginalV1, SavePathContentV1, SaveTreeEntryV1,
};
use std::collections::BTreeMap;

#[derive(Debug)]
pub struct SaveCandidateObjectsV1 {
    format: SaveObjectFormatV1,
    parent: Vec<u8>,
    delta: Vec<SaveIndexChangeV1>,
    tree: Vec<u8>,
    commit: SaveObjectOriginalV1,
    objects: Vec<SaveObjectOriginalV1>,
    originals: Vec<SaveObjectOriginalV1>,
}

#[derive(Default)]
struct Directory {
    leaves: BTreeMap<Vec<u8>, Entry>,
    directories: BTreeMap<Vec<u8>, Directory>,
    // Preserve empty directories already present in HEAD, which ls-tree -r
    // alone cannot represent. Empty directories created only by deletions go.
    originally_empty: bool,
    original_oid: Option<Vec<u8>>,
}

impl SaveCandidateObjectsV1 {
    /// The tree/index shape is independent of the intent-bearing commit
    /// message. Bind the final metadata without rebuilding or rereading trees.
    /// This is pure construction and does not create visible Git objects.
    pub fn with_metadata(mut self, metadata: &SaveCommitMetadataV1) -> Result<Self, SaveGitError> {
        let author = identity(&metadata.author)?;
        let committer = identity(&metadata.committer)?;
        if metadata.message.contains(&0) {
            return Err(invalid("NUL in commit message"));
        }
        let mut bytes = format!(
            "tree {}\nparent {}\nauthor {author}\ncommitter {committer}\n\n",
            hex(&self.tree),
            hex(&self.parent),
        )
        .into_bytes();
        bytes.extend_from_slice(&metadata.message);
        let commit = make_object(self.format, SaveObjectKindV1::Commit, bytes.into());
        self.objects
            .retain(|object| object.object_id != self.commit.object_id);
        self.objects.push(commit.clone());
        self.objects.sort_by(|a, b| a.object_id.cmp(&b.object_id));
        self.commit = commit;
        Ok(self)
    }

    pub fn prepare(
        originals: &SaveOriginalsV1,
        changes: &[SavePathContentV1],
        metadata: &SaveCommitMetadataV1,
    ) -> Result<Self, SaveGitError> {
        let format = originals.object_format();
        let head = originals.head();
        if changes.is_empty() || !changes.windows(2).all(|pair| pair[0].path < pair[1].path) {
            return Err(invalid("save changes must be nonempty, sorted and unique"));
        }
        for change in changes {
            if originals
                .paths()
                .binary_search_by(|original| original.path.cmp(&change.path))
                .is_err()
            {
                return Err(invalid("candidate path lacks checked originals"));
            }
        }
        let mut directory = load_directory(originals.root_tree(), originals)?;
        // Expand only changed ancestors. Other entries, including empty trees,
        // symlinks and gitlinks remain opaque OIDs in the parent's entry map.
        for change in changes {
            expand(&mut directory, change.path.as_str().as_bytes(), originals)?;
        }
        let mut delta = Vec::new();
        let mut objects = BTreeMap::new();
        // The complete index original is preserved as a fixed blob at the
        // first effect. It is not a semantic-index comparator or a pin grant.
        let raw_index = make_object(
            format,
            SaveObjectKindV1::Blob,
            originals.package().raw_index.clone(),
        );
        objects.insert(raw_index.object_id.clone(), raw_index);
        // Delete first so regular file/directory replacements can be expressed
        // by the complete path delta without destroying unrelated entries.
        for change in changes.iter().filter(|change| change.after.is_none()) {
            remove(&mut directory, change.path.as_str().as_bytes())?;
            delta.push(SaveIndexChangeV1 {
                path: change.path.as_str().as_bytes().to_vec(),
                after: None,
            });
        }
        prune(&mut directory);
        for change in changes.iter().filter(|change| change.after.is_some()) {
            let after = change.after.as_ref().expect("selected present");
            if !matches!(after.mode, 0o100644 | 0o100755) {
                return Err(invalid("saved content is not regular"));
            }
            let blob = make_object(format, SaveObjectKindV1::Blob, after.bytes.clone());
            insert(
                &mut directory,
                change.path.as_str().as_bytes(),
                after.mode,
                &blob.object_id,
            )?;
            delta.push(SaveIndexChangeV1 {
                path: change.path.as_str().as_bytes().to_vec(),
                after: Some(SaveTreeEntryV1 {
                    mode: after.mode,
                    object_id: blob.object_id.clone(),
                }),
            });
            objects.insert(blob.object_id.clone(), blob);
        }
        delta.sort_by(|a, b| a.path.cmp(&b.path));
        let tree = write_directory(directory, format, &mut objects);
        let author = identity(&metadata.author)?;
        let committer = identity(&metadata.committer)?;
        if metadata.message.contains(&0) {
            return Err(invalid("NUL in commit message"));
        }
        let mut bytes = format!(
            "tree {}\nparent {}\nauthor {author}\ncommitter {committer}\n\n",
            hex(&tree),
            hex(&head.commit.object_id)
        )
        .into_bytes();
        bytes.extend_from_slice(&metadata.message);
        let commit = make_object(format, SaveObjectKindV1::Commit, bytes.into());
        objects.insert(commit.object_id.clone(), commit.clone());
        Ok(Self {
            format,
            parent: head.commit.object_id.clone(),
            delta,
            tree,
            commit,
            objects: objects.into_values().collect(),
            originals: originals.package().objects.clone(),
        })
    }

    pub fn object_format(&self) -> SaveObjectFormatV1 {
        self.format
    }
    pub fn parent(&self) -> &[u8] {
        &self.parent
    }
    pub fn delta(&self) -> &[SaveIndexChangeV1] {
        &self.delta
    }
    pub fn tree_id(&self) -> &[u8] {
        &self.tree
    }
    pub fn commit(&self) -> &SaveObjectOriginalV1 {
        &self.commit
    }
    pub fn objects(&self) -> &[SaveObjectOriginalV1] {
        &self.objects
    }
    pub(crate) fn originals(&self) -> &[SaveObjectOriginalV1] {
        &self.originals
    }
}

fn make_object(
    format: SaveObjectFormatV1,
    kind: SaveObjectKindV1,
    bytes: SaveBytesV1,
) -> SaveObjectOriginalV1 {
    SaveObjectOriginalV1 {
        object_id: object_id(format, kind, &bytes),
        kind,
        bytes,
    }
}

fn identity(value: &SaveCommitIdentityV1) -> Result<String, SaveGitError> {
    if value.name.trim().is_empty()
        || value.email.is_empty()
        || value
            .name
            .chars()
            .chain(value.email.chars())
            .any(|c| c.is_control() || matches!(c, '<' | '>'))
        || value.email.contains(' ')
        || value.utc_offset_minutes.unsigned_abs() >= 24 * 60
    {
        return Err(invalid("invalid fixed commit identity"));
    }
    let offset = value.utc_offset_minutes.unsigned_abs();
    Ok(format!(
        "{} <{}> {} {}{:02}{:02}",
        value.name,
        value.email,
        value.seconds_since_epoch,
        if value.utc_offset_minutes < 0 {
            '-'
        } else {
            '+'
        },
        offset / 60,
        offset % 60
    ))
}

fn load_directory(oid: &[u8], originals: &SaveOriginalsV1) -> Result<Directory, SaveGitError> {
    let entries = originals
        .trees()
        .get(oid)
        .ok_or_else(|| invalid("missing checked ancestor"))?;
    Ok(Directory {
        leaves: entries.clone(),
        directories: BTreeMap::new(),
        originally_empty: entries.is_empty(),
        original_oid: Some(oid.to_vec()),
    })
}
fn expand(
    directory: &mut Directory,
    path: &[u8],
    originals: &SaveOriginalsV1,
) -> Result<(), SaveGitError> {
    if let Some(slash) = path.iter().position(|b| *b == b'/') {
        let name = &path[..slash];
        if directory
            .leaves
            .get(name)
            .is_some_and(|entry| entry.mode == 0o040000)
        {
            let entry = directory.leaves.remove(name).expect("present tree");
            directory
                .directories
                .insert(name.to_vec(), load_directory(&entry.oid, originals)?);
        }
        if let Some(child) = directory.directories.get_mut(name) {
            expand(child, &path[slash + 1..], originals)?;
        }
    }
    Ok(())
}

fn remove(directory: &mut Directory, path: &[u8]) -> Result<(), SaveGitError> {
    if let Some(slash) = path.iter().position(|b| *b == b'/') {
        if let Some(child) = directory.directories.get_mut(&path[..slash]) {
            remove(child, &path[slash + 1..])?;
        }
    } else if let Some(entry) = directory.leaves.remove(path) {
        if !matches!(entry.mode, 0o100644 | 0o100755) {
            return Err(invalid("deletion changes nonregular HEAD path"));
        }
    } else if directory.directories.contains_key(path) {
        return Err(invalid("directory is not a file delta"));
    }
    // An index-only addition subsequently deleted is absent from HEAD.
    Ok(())
}

fn prune(directory: &mut Directory) {
    directory.directories.retain(|_, child| {
        prune(child);
        child.originally_empty || !child.leaves.is_empty() || !child.directories.is_empty()
    });
}

fn insert(
    directory: &mut Directory,
    path: &[u8],
    mode: u32,
    oid: &[u8],
) -> Result<(), SaveGitError> {
    if let Some(slash) = path.iter().position(|b| *b == b'/') {
        let name = &path[..slash];
        if directory.leaves.contains_key(name) {
            return Err(invalid("file/directory conflict in candidate"));
        }
        insert(
            directory.directories.entry(name.to_vec()).or_default(),
            &path[slash + 1..],
            mode,
            oid,
        )
    } else {
        if directory.directories.contains_key(path)
            || directory
                .leaves
                .get(path)
                .is_some_and(|entry| !matches!(entry.mode, 0o100644 | 0o100755))
        {
            return Err(invalid(
                "candidate overwrites nonregular or retained directory",
            ));
        }
        directory.leaves.insert(
            path.to_vec(),
            Entry {
                name: path.to_vec(),
                mode,
                oid: oid.to_vec(),
            },
        );
        Ok(())
    }
}

fn write_directory(
    directory: Directory,
    format: SaveObjectFormatV1,
    objects: &mut BTreeMap<Vec<u8>, SaveObjectOriginalV1>,
) -> Vec<u8> {
    let mut entries = directory.leaves.into_values().collect::<Vec<_>>();
    for (name, child) in directory.directories {
        entries.push(Entry {
            name,
            mode: 0o040000,
            oid: write_directory(child, format, objects),
        });
    }
    let tree = make_object(format, SaveObjectKindV1::Tree, tree::encode(entries).into());
    let oid = tree.object_id.clone();
    if directory.original_oid.as_deref() != Some(oid.as_slice()) {
        objects.insert(oid.clone(), tree);
    }
    oid
}
