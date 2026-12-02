//! Exact Git tree bytes. No index cache, filters or worktree traversal.
use super::{
    error::SaveGitError,
    hash::{object_id, parse_hex},
};
use keelume_model::candidate_save::{SaveObjectFormatV1, SaveObjectKindV1, SaveObjectOriginalV1};

#[derive(Clone, Debug)]
pub(crate) struct Entry {
    pub name: Vec<u8>,
    pub mode: u32,
    pub oid: Vec<u8>,
}

pub(crate) fn invalid(detail: &str) -> SaveGitError {
    SaveGitError::InvalidObjects(detail.into())
}

pub(crate) fn checked(
    object: &SaveObjectOriginalV1,
    format: SaveObjectFormatV1,
) -> Result<(), SaveGitError> {
    if object_id(format, object.kind, &object.bytes) != object.object_id {
        return Err(invalid("object checksum differs"));
    }
    Ok(())
}

pub(crate) fn commit_tree(
    commit: &SaveObjectOriginalV1,
    format: SaveObjectFormatV1,
) -> Result<Vec<u8>, SaveGitError> {
    // Callers hold checked originals; hashing belongs to the acquisition
    // boundary, not each consumer of an immutable object.
    if commit.kind != SaveObjectKindV1::Commit {
        return Err(invalid("parent is not a commit"));
    }
    let line = commit
        .bytes
        .split(|b| *b == b'\n')
        .next()
        .unwrap_or_default();
    let oid = line
        .strip_prefix(b"tree ")
        .ok_or_else(|| invalid("commit has no leading tree"))?;
    parse_hex(
        std::str::from_utf8(oid).map_err(|_| invalid("invalid commit tree"))?,
        format.oid_bytes(),
    )
}

fn key(entry: &Entry) -> Vec<u8> {
    let mut key = entry.name.clone();
    key.push(if entry.mode == 0o040000 { b'/' } else { 0 });
    key
}

pub(crate) fn decode(bytes: &[u8], format: SaveObjectFormatV1) -> Result<Vec<Entry>, SaveGitError> {
    let mut rest = bytes;
    let mut entries: Vec<Entry> = Vec::new();
    let mut names = std::collections::BTreeSet::new();
    while !rest.is_empty() {
        let space = rest
            .iter()
            .position(|b| *b == b' ')
            .ok_or_else(|| invalid("tree mode delimiter missing"))?;
        let mode = match &rest[..space] {
            b"40000" => 0o040000,
            b"100644" => 0o100644,
            b"100755" => 0o100755,
            b"120000" => 0o120000,
            b"160000" => 0o160000,
            _ => return Err(invalid("unsupported tree mode")),
        };
        rest = &rest[space + 1..];
        let nul = rest
            .iter()
            .position(|b| *b == 0)
            .ok_or_else(|| invalid("tree path delimiter missing"))?;
        let name = rest[..nul].to_vec();
        if name.is_empty()
            || name.contains(&b'/')
            || matches!(name.as_slice(), b"." | b"..")
            || !names.insert(name.clone())
        {
            return Err(invalid("invalid or duplicate tree name"));
        }
        rest = &rest[nul + 1..];
        let width = format.oid_bytes();
        if rest.len() < width {
            return Err(invalid("truncated tree object ID"));
        }
        let oid = rest[..width].to_vec();
        if oid.iter().all(|b| *b == 0) {
            return Err(invalid("null tree object ID"));
        }
        rest = &rest[width..];
        let entry = Entry { name, mode, oid };
        if entries
            .last()
            .is_some_and(|previous| key(previous) >= key(&entry))
        {
            return Err(invalid("unordered tree"));
        }
        entries.push(entry);
    }
    Ok(entries)
}

pub(crate) fn encode(mut entries: Vec<Entry>) -> Vec<u8> {
    entries.sort_by_key(key);
    let mut bytes = Vec::new();
    for entry in entries {
        bytes.extend_from_slice(format!("{:o} ", entry.mode).as_bytes());
        bytes.extend(entry.name);
        bytes.push(0);
        bytes.extend(entry.oid);
    }
    bytes
}
