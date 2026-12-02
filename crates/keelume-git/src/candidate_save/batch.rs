//! One B2-local cat-file session. Exact OIDs only; no revision parser or cache
//! survives the acquisition. Save owns sharing and object checksum validation.
use super::{
    error::{SaveGitError, io},
    hash::{hex, object_id},
    repository::SaveRepositoryV1,
    tree::invalid,
};
use crate::git::{CatFileBatch, CatFileError};
use keelume_model::candidate_save::{SaveObjectFormatV1, SaveObjectKindV1, SaveObjectOriginalV1};
use std::{collections::BTreeMap, path::Path};

pub(crate) struct ObjectBatch {
    transport: CatFileBatch,
    format: SaveObjectFormatV1,
    objects: BTreeMap<Vec<u8>, SaveObjectOriginalV1>,
}

impl ObjectBatch {
    pub(crate) fn open(repo: &SaveRepositoryV1) -> Result<Self, SaveGitError> {
        Ok(Self {
            transport: CatFileBatch::open(repo.command()).map_err(batch_error)?,
            format: repo.facts().object_format,
            objects: BTreeMap::new(),
        })
    }

    pub(crate) fn read(
        &mut self,
        kind: SaveObjectKindV1,
        oid: &[u8],
    ) -> Result<SaveObjectOriginalV1, SaveGitError> {
        if oid.len() != self.format.oid_bytes() || oid.iter().all(|b| *b == 0) {
            self.transport.poison();
            return Err(invalid("invalid batch object ID"));
        }
        if let Some(object) = self.objects.get(oid) {
            if object.kind != kind {
                self.transport.poison();
                return Err(invalid("batch object type differs"));
            }
            return Ok(object.clone());
        }
        let response = self
            .transport
            .read(&hex(oid), &[kind.git_name()])
            .map_err(batch_error)?;
        let object = match checked_object(self.format, kind, oid, response.bytes) {
            Ok(object) => object,
            Err(error) => {
                self.transport.poison();
                return Err(error);
            }
        };
        self.objects.insert(oid.to_vec(), object.clone());
        Ok(object)
    }

    pub(crate) fn finish(self) -> Result<(), SaveGitError> {
        self.transport.finish().map_err(batch_error)
    }
}

fn batch_error(error: CatFileError) -> SaveGitError {
    match error {
        CatFileError::Io(error) => io(Path::new("git-cat-file"), error),
        CatFileError::Invalid(detail) => invalid(detail),
        CatFileError::Missing => invalid("batch object is missing"),
        CatFileError::UnexpectedType => invalid("batch object type differs"),
        CatFileError::CommandFailed(detail) => SaveGitError::CommandFailed(detail),
    }
}

fn checked_object(
    format: SaveObjectFormatV1,
    kind: SaveObjectKindV1,
    oid: &[u8],
    bytes: Vec<u8>,
) -> Result<SaveObjectOriginalV1, SaveGitError> {
    if object_id(format, kind, &bytes) != oid {
        return Err(invalid("batch object checksum mismatch"));
    }
    Ok(SaveObjectOriginalV1 {
        kind,
        object_id: oid.to_vec(),
        bytes: bytes.into(),
    })
}

#[cfg(test)]
pub(crate) fn decode_response(
    output: &mut impl std::io::BufRead,
    format: SaveObjectFormatV1,
    kind: SaveObjectKindV1,
    oid: &[u8],
) -> Result<SaveObjectOriginalV1, SaveGitError> {
    let response = crate::git::decode_cat_file_response(output, &hex(oid), &[kind.git_name()])
        .map_err(batch_error)?;
    checked_object(format, kind, oid, response.bytes)
}
