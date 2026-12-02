//! Bounded, read-only decoding of full Git index v2/v3/v4. Git remains the
//! index writer. No diagnostic parser, stat equality or lossy path decoding is
//! used as the semantic before/after comparator.

use std::collections::{BTreeMap, BTreeSet};

use keelume_model::candidate_save::{
    SaveBytesV1, SaveIndexChangeV1, SaveIndexEntryV1, SaveIndexProjectionV1, SaveObjectFormatV1,
};

use super::{
    error::{SaveGitError, invalid, unsupported},
    hash::checksum,
};

#[derive(Clone, Debug, Eq, PartialEq)]
struct DecodedEntry {
    semantic: SaveIndexEntryV1,
    // ctime, mtime, dev, ino, mode, uid, gid and size, exactly as stored.
    // Mode is also in P. Encoding flags/name compression are not stat fields.
    stat: [u32; 10],
}

/// A complete checked original. Construction validates checksum, framing,
/// ordering, modes, flags and the save-supported extension set. It does not
/// authorize the files, the delta, or an effect at a later point in time.
#[derive(Clone, Debug)]
pub struct SaveIndexImageV1 {
    raw: SaveBytesV1,
    version: u32,
    projection: SaveIndexProjectionV1,
    decoded: Vec<DecodedEntry>,
}

impl SaveIndexImageV1 {
    pub fn from_bytes(format: SaveObjectFormatV1, raw: &[u8]) -> Result<Self, SaveGitError> {
        Self::from_shared(format, raw.to_vec().into())
    }

    pub(crate) fn from_shared(
        format: SaveObjectFormatV1,
        raw: SaveBytesV1,
    ) -> Result<Self, SaveGitError> {
        let hash_len = format.oid_bytes();
        if raw.len() < 12 + hash_len {
            return Err(invalid("truncated index header/checksum"));
        }
        let (body, trailer) = raw.split_at(raw.len() - hash_len);
        if checksum(format, body) != trailer {
            return Err(invalid("index checksum mismatch"));
        }
        let mut input = Reader::new(body);
        if input.take(4)? != b"DIRC" {
            return Err(invalid("index signature differs"));
        }
        let version = input.u32()?;
        if !(2..=4).contains(&version) {
            return Err(unsupported("index must be full v2, v3 or v4"));
        }
        let count = input.u32()? as usize;
        // Every entry needs at least its fixed fields, one name byte and NUL.
        // Bound allocations by actual input rather than an untrusted count.
        if count > input.remaining() / (40 + hash_len + 2 + 2) {
            return Err(invalid("entry count exceeds the complete index"));
        }
        let mut decoded: Vec<DecodedEntry> = Vec::with_capacity(count);
        for _ in 0..count {
            let start = input.offset;
            let mut stat = [0; 10];
            for field in &mut stat {
                *field = input.u32()?;
            }
            let mode = stat[6];
            if mode == 0o040000 {
                return Err(unsupported("sparse directory entry"));
            }
            check_mode(mode)?;
            let object_id = input.take(hash_len)?.to_vec();
            if object_id.iter().all(|byte| *byte == 0) {
                return Err(invalid("null entry object ID"));
            }
            let flags = input.u16()?;
            let extended = if flags & 0x4000 != 0 {
                if version == 2 {
                    return Err(invalid("v2 entry has extended flags"));
                }
                input.u16()?
            } else {
                0
            };
            if extended & !0x6000 != 0 {
                return Err(unsupported("unknown extended index flags"));
            }
            let stage = ((flags >> 12) & 3) as u8;
            if stage != 0 {
                return Err(unsupported("unmerged index"));
            }
            let path = if version == 4 {
                let remove = input.offset_varint()?;
                let previous = decoded.last().map_or(&[][..], |entry| &entry.semantic.path);
                let retain = previous
                    .len()
                    .checked_sub(remove)
                    .ok_or_else(|| invalid("v4 prefix exceeds previous path"))?;
                let suffix = input.nul()?;
                let mut path = previous[..retain].to_vec();
                path.extend_from_slice(suffix);
                path
            } else {
                let path = input.nul()?.to_vec();
                let padding = (8 - ((input.offset - start) % 8)) % 8;
                if input.take(padding)?.iter().any(|byte| *byte != 0) {
                    return Err(invalid("nonzero index entry padding"));
                }
                path
            };
            check_path(&path)?;
            if usize::from(flags & 0x0fff) != path.len().min(0x0fff) {
                return Err(invalid("index path length flag differs"));
            }
            if decoded
                .last()
                .is_some_and(|entry| entry.semantic.path >= path)
            {
                return Err(invalid("index paths are not strictly ordered"));
            }
            decoded.push(DecodedEntry {
                semantic: SaveIndexEntryV1 {
                    path,
                    stage,
                    mode,
                    object_id,
                    assume_valid: flags & 0x8000 != 0,
                    skip_worktree: extended & 0x4000 != 0,
                    intent_to_add: extended & 0x2000 != 0,
                },
                stat,
            });
        }
        let mut signatures = BTreeSet::new();
        let mut resolve_undo = Vec::new();
        while input.remaining() != 0 {
            let signature: [u8; 4] = input.take(4)?.try_into().expect("four bytes");
            let length = input.u32()? as usize;
            let data = input.take(length)?;
            if !signatures.insert(signature) {
                return Err(invalid("duplicate index extension"));
            }
            match &signature {
                b"REUC" => {
                    check_resolve_undo(format, data)?;
                    resolve_undo = data.to_vec();
                }
                // These are representation caches. Their framed bytes remain
                // in the raw original, but do not participate in P. Product
                // tree construction must not use a cached TREE as authority.
                b"TREE" | b"UNTR" | b"FSMN" | b"EOIE" | b"IEOT" => {}
                b"link" | b"sdir" => return Err(unsupported("split or sparse index")),
                _ => {
                    return Err(unsupported(format!(
                        "unknown index extension {signature:?}"
                    )));
                }
            }
        }
        let projection = SaveIndexProjectionV1 {
            object_format: format,
            entries: decoded.iter().map(|entry| entry.semantic.clone()).collect(),
            resolve_undo,
        };
        Ok(Self {
            raw,
            version,
            projection,
            decoded,
        })
    }

    pub fn raw_bytes(&self) -> &[u8] {
        &self.raw
    }

    pub(crate) fn shared_raw(&self) -> &SaveBytesV1 {
        &self.raw
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn projection(&self) -> &SaveIndexProjectionV1 {
        &self.projection
    }

    /// Compute P_after mechanically from a fixed delta. This performs no I/O,
    /// index encoding, scope decision or governance admission.
    pub fn project_delta(
        &self,
        delta: &[SaveIndexChangeV1],
    ) -> Result<SaveIndexProjectionV1, SaveGitError> {
        let mut entries: BTreeMap<Vec<u8>, SaveIndexEntryV1> = self
            .projection
            .entries
            .iter()
            .cloned()
            .map(|entry| (entry.path.clone(), entry))
            .collect();
        let mut previous: Option<&[u8]> = None;
        for change in delta {
            check_path(&change.path)?;
            if previous.is_some_and(|path| path >= change.path.as_slice()) {
                return Err(invalid("save delta paths are not strictly ordered"));
            }
            previous = Some(&change.path);
            if let Some(before) = entries.get(&change.path)
                && (before.assume_valid
                    || before.skip_worktree
                    || before.intent_to_add
                    || !matches!(before.mode, 0o100644 | 0o100755))
            {
                return Err(unsupported("saved path has special flags or mode"));
            }
            match &change.after {
                Some(after) => {
                    if !matches!(after.mode, 0o100644 | 0o100755)
                        || after.object_id.len() != self.projection.object_format.oid_bytes()
                        || after.object_id.iter().all(|byte| *byte == 0)
                    {
                        return Err(invalid("invalid regular saved entry"));
                    }
                    entries.insert(
                        change.path.clone(),
                        SaveIndexEntryV1 {
                            path: change.path.clone(),
                            stage: 0,
                            mode: after.mode,
                            object_id: after.object_id.clone(),
                            assume_valid: false,
                            skip_worktree: false,
                            intent_to_add: false,
                        },
                    );
                }
                None => {
                    entries.remove(&change.path);
                }
            }
        }
        Ok(SaveIndexProjectionV1 {
            object_format: self.projection.object_format,
            entries: entries.into_values().collect(),
            resolve_undo: self.projection.resolve_undo.clone(),
        })
    }

    /// Check Git's actual output against the freshly locked input copy, not
    /// the earlier prepare-time raw bytes. Stat refresh before locking is legal;
    /// changes to unrelated decoded fields/stat while applying our delta are not.
    pub fn check_postimage(
        &self,
        after: &Self,
        delta: &[SaveIndexChangeV1],
    ) -> Result<(), SaveGitError> {
        if self.project_delta(delta)? != after.projection {
            return Err(SaveGitError::IndexChanged(
                "Git postimage differs from fixed P_after".into(),
            ));
        }
        let paths: BTreeSet<&[u8]> = delta.iter().map(|change| change.path.as_slice()).collect();
        let before_unaffected = self
            .decoded
            .iter()
            .filter(|entry| !paths.contains(entry.semantic.path.as_slice()));
        let after_unaffected = after
            .decoded
            .iter()
            .filter(|entry| !paths.contains(entry.semantic.path.as_slice()));
        if !before_unaffected.eq(after_unaffected) {
            return Err(SaveGitError::IndexChanged(
                "Git changed an unrelated entry/stat field".into(),
            ));
        }
        Ok(())
    }
}

fn check_mode(mode: u32) -> Result<(), SaveGitError> {
    if matches!(mode, 0o100644 | 0o100755 | 0o120000 | 0o160000) {
        Ok(())
    } else {
        Err(unsupported("unknown index entry mode"))
    }
}

fn check_path(path: &[u8]) -> Result<(), SaveGitError> {
    if path.contains(&0)
        || path
            .split(|byte| *byte == b'/')
            .any(|part| part.is_empty() || matches!(part, b"." | b".." | b".git"))
    {
        Err(invalid("invalid raw Git index path"))
    } else {
        Ok(())
    }
}

fn check_resolve_undo(format: SaveObjectFormatV1, bytes: &[u8]) -> Result<(), SaveGitError> {
    let mut input = Reader::new(bytes);
    let mut previous: Option<&[u8]> = None;
    while input.remaining() != 0 {
        let path = input.nul()?;
        check_path(path)?;
        if previous.is_some_and(|previous| previous >= path) {
            return Err(invalid("resolve-undo paths are not strictly ordered"));
        }
        previous = Some(path);
        let mut modes = [0u32; 3];
        for mode in &mut modes {
            let raw = input.nul()?;
            if raw.is_empty() || raw.iter().any(|byte| !(b'0'..=b'7').contains(byte)) {
                return Err(invalid("invalid resolve-undo octal mode"));
            }
            for byte in raw {
                *mode = mode
                    .checked_mul(8)
                    .and_then(|value| value.checked_add(u32::from(*byte - b'0')))
                    .ok_or_else(|| invalid("resolve-undo mode overflow"))?;
            }
            if *mode != 0 {
                check_mode(*mode)?;
            }
        }
        if modes == [0; 3] {
            return Err(invalid("empty resolve-undo entry"));
        }
        for mode in modes {
            if mode != 0
                && input
                    .take(format.oid_bytes())?
                    .iter()
                    .all(|byte| *byte == 0)
            {
                return Err(invalid("null resolve-undo object ID"));
            }
        }
    }
    Ok(())
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }
    fn remaining(&self) -> usize {
        self.bytes.len() - self.offset
    }
    fn take(&mut self, length: usize) -> Result<&'a [u8], SaveGitError> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or_else(|| invalid("index offset overflow"))?;
        let result = self
            .bytes
            .get(self.offset..end)
            .ok_or_else(|| invalid("truncated index field"))?;
        self.offset = end;
        Ok(result)
    }
    fn u16(&mut self) -> Result<u16, SaveGitError> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().expect("two bytes"),
        ))
    }
    fn u32(&mut self) -> Result<u32, SaveGitError> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().expect("four bytes"),
        ))
    }
    fn nul(&mut self) -> Result<&'a [u8], SaveGitError> {
        let length = self.bytes[self.offset..]
            .iter()
            .position(|byte| *byte == 0)
            .ok_or_else(|| invalid("unterminated index field"))?;
        let result = self.take(length)?;
        self.take(1)?;
        Ok(result)
    }
    fn offset_varint(&mut self) -> Result<usize, SaveGitError> {
        let mut byte = self.take(1)?[0];
        let mut value = usize::from(byte & 0x7f);
        while byte & 0x80 != 0 {
            byte = self.take(1)?[0];
            value = value
                .checked_add(1)
                .and_then(|value| value.checked_mul(128))
                .and_then(|value| value.checked_add(usize::from(byte & 0x7f)))
                .ok_or_else(|| invalid("v4 path offset overflow"))?;
        }
        Ok(value)
    }
}

#[cfg(test)]
#[path = "index_tests.rs"]
mod tests;
