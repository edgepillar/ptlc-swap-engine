//! A preselected NoM collection attempt and its durable manifest reference.

use std::{
    io::{self, Write},
    path::PathBuf,
};

use sha2::{Digest, Sha256};

use crate::{Hash, archive::PrivateDirectory, log::LockedFile, view_history::Checkpoint};

use super::CaptureArchive;

const MAGIC: &[u8] = b"PTLC-NOM-COLLECTION-ATTEMPT-v1\0";
const HEADER_BYTES: usize = MAGIC.len() + 32;
const REFERENCE_BYTES: usize = 3 * 32;
const MAX_BYTES: usize = HEADER_BYTES + REFERENCE_BYTES + 32;

#[derive(Debug)]
pub enum AttemptError {
    InvalidId,
    Exists,
    Missing,
    Incomplete,
    InvalidRecord,
    Selection,
    Storage(io::Error),
}

impl From<io::Error> for AttemptError {
    fn from(error: io::Error) -> Self {
        Self::Storage(error)
    }
}

pub(in crate::exchange) struct Reference {
    pub manifest: Hash,
    pub snapshot: Hash,
    pub checkpoint: Hash,
}

pub(in crate::exchange) struct Writer<'a> {
    directory: &'a PrivateDirectory,
    path: PathBuf,
    file: LockedFile,
    header: Vec<u8>,
}

fn header(binding: Hash) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(HEADER_BYTES);
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&binding);
    bytes
}

impl CaptureArchive {
    pub(in crate::exchange) fn begin_collection_attempt(
        &self,
        id: Hash,
        binding: Hash,
    ) -> Result<Writer<'_>, AttemptError> {
        if id == [0; 32] {
            return Err(AttemptError::InvalidId);
        }
        let path = self.directory.digest_path(&id, "ncollect");
        let mut file =
            self.directory
                .open_file(&path, true)
                .map_err(|error| match error.kind() {
                    io::ErrorKind::AlreadyExists => AttemptError::Exists,
                    _ => AttemptError::Storage(error),
                })?;
        let header = header(binding);
        file.write_all(&header)?;
        file.sync_all()?;
        self.directory.sync()?;
        if self.directory.read_file(&path, &file, HEADER_BYTES)? != header {
            return Err(AttemptError::InvalidRecord);
        }
        Ok(Writer {
            directory: &self.directory,
            path,
            file,
            header,
        })
    }

    pub(in crate::exchange) fn read_collection_attempt(
        &self,
        id: Hash,
        binding: Hash,
    ) -> Result<Option<Reference>, AttemptError> {
        if id == [0; 32] {
            return Err(AttemptError::InvalidId);
        }
        let path = self.directory.digest_path(&id, "ncollect");
        let file = self
            .directory
            .open_read(&path)
            .map_err(|error| match error.kind() {
                io::ErrorKind::NotFound => AttemptError::Missing,
                _ => AttemptError::Storage(error),
            })?;
        let bytes = self.directory.read_file(&path, &file, MAX_BYTES)?;
        if bytes.len() < HEADER_BYTES || !bytes.starts_with(MAGIC) {
            return Err(AttemptError::InvalidRecord);
        }
        if bytes[..HEADER_BYTES] != header(binding) {
            return Err(AttemptError::Selection);
        }
        if bytes.len() < MAX_BYTES {
            return Ok(None);
        }
        let (payload, checksum) = bytes.split_at(HEADER_BYTES + REFERENCE_BYTES);
        let expected: Hash = Sha256::digest(payload).into();
        if expected.as_slice() != checksum {
            return Err(AttemptError::InvalidRecord);
        }
        let field = |index: usize| {
            let start = HEADER_BYTES + index * 32;
            payload[start..start + 32]
                .try_into()
                .map_err(|_| AttemptError::InvalidRecord)
        };
        Ok(Some(Reference {
            manifest: field(0)?,
            snapshot: field(1)?,
            checkpoint: field(2)?,
        }))
    }
}

impl Writer<'_> {
    pub(in crate::exchange) fn record(
        mut self,
        manifest: Hash,
        checkpoint: Checkpoint,
    ) -> Result<(), AttemptError> {
        if self
            .directory
            .read_file(&self.path, &self.file, HEADER_BYTES)?
            != self.header
        {
            return Err(AttemptError::InvalidRecord);
        }
        let mut content = self.header;
        content.extend_from_slice(&manifest);
        content.extend_from_slice(&checkpoint.snapshot);
        content.extend_from_slice(&checkpoint.digest);
        let checksum = Sha256::digest(&content);
        content.extend_from_slice(&checksum);
        self.file.write_all(&content[HEADER_BYTES..])?;
        self.file.sync_all()?;
        if self
            .directory
            .read_file(&self.path, &self.file, MAX_BYTES)?
            != content
        {
            return Err(AttemptError::InvalidRecord);
        }
        Ok(())
    }
}
