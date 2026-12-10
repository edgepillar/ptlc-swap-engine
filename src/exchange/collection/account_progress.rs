//! The durable prefix of matched account reads for a named collection attempt.

#![allow(
    clippy::result_large_err,
    reason = "Phase 1 code, frozen: the change would alter its public API"
)]

use std::{io::Write, path::PathBuf};

use sha2::{Digest, Sha256};

use crate::{
    Hash, account_rpc,
    archive::{ExchangeArchive, PrivateDirectory},
    log::LockedFile,
    scan::{self, Receipt},
};

use super::{AttemptError, CollectionError, CollectionPlan, MAX_ACCOUNT_READS};

const MAGIC: &[u8] = b"PTLC-NOM-COLLECTION-ACCOUNTS-v1\0";
const HEADER_BYTES: usize = MAGIC.len() + 32;
const FRAME_BYTES: usize = 64;
const MAX_BYTES: usize = HEADER_BYTES + MAX_ACCOUNT_READS as usize * FRAME_BYTES;

pub struct AccountReadProgress {
    pub receipts: Vec<Receipt>,
    pub trailing_bytes: usize,
}

pub(super) struct Writer<'a> {
    directory: &'a PrivateDirectory,
    path: PathBuf,
    file: LockedFile,
    bytes: Vec<u8>,
    tail: Hash,
}

fn header(binding: Hash) -> Vec<u8> {
    [MAGIC, &binding].concat()
}

fn checksum(previous: &Hash, receipt: &Hash) -> Hash {
    let mut digest = Sha256::new();
    digest.update(previous);
    digest.update(receipt);
    digest.finalize().into()
}

impl<'a> Writer<'a> {
    pub(super) fn create(
        directory: &'a PrivateDirectory,
        id: Hash,
        binding: Hash,
    ) -> Result<Self, AttemptError> {
        let path = directory.digest_path(&id, "ncollect-accounts");
        let mut file = directory.open_file(&path, true)?;
        let bytes = header(binding);
        file.write_all(&bytes)?;
        file.sync_all()?;
        directory.sync()?;
        if directory.read_file(&path, &file, MAX_BYTES)? != bytes {
            return Err(AttemptError::InvalidRecord);
        }
        let tail = Sha256::digest(&bytes).into();
        Ok(Self {
            directory,
            path,
            file,
            bytes,
            tail,
        })
    }

    pub(super) fn record(&mut self, receipt: &Hash) -> Result<(), AttemptError> {
        if self.bytes.len() + FRAME_BYTES > MAX_BYTES {
            return Err(AttemptError::InvalidRecord);
        }
        let next = checksum(&self.tail, receipt);
        let offset = self.bytes.len();
        self.bytes.extend_from_slice(receipt);
        self.bytes.extend_from_slice(&next);
        self.file.write_all(&self.bytes[offset..])?;
        self.file.sync_all()?;
        if self
            .directory
            .read_file(&self.path, &self.file, MAX_BYTES)?
            != self.bytes
        {
            return Err(AttemptError::InvalidRecord);
        }
        self.tail = next;
        Ok(())
    }
}

pub(super) fn read(
    directory: &PrivateDirectory,
    archive: &ExchangeArchive,
    id: Hash,
    binding: Hash,
    plan: &CollectionPlan,
    source_id: Hash,
) -> Result<Option<AccountReadProgress>, CollectionError> {
    let path = directory.digest_path(&id, "ncollect-accounts");
    let file = match directory.open_read(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(CollectionError::Attempt(error.into())),
    };
    let raw = directory
        .read_file(&path, &file, MAX_BYTES)
        .map_err(|error| CollectionError::Attempt(error.into()))?;
    let header = header(binding);
    let frames = raw
        .strip_prefix(header.as_slice())
        .ok_or(CollectionError::Attempt(AttemptError::InvalidRecord))?;
    let mut planned: Vec<_> = plan
        .planned_reads()
        .into_iter()
        .flatten()
        .flatten()
        .collect();
    planned.sort_unstable_by_key(|&(_, request_id)| request_id);
    planned.dedup();
    if frames.len() > planned.len() * FRAME_BYTES {
        return Err(CollectionError::Attempt(AttemptError::InvalidRecord));
    }
    let mut previous = Sha256::digest(&header).into();
    let mut receipts = Vec::new();
    for (frame, (hash, request_id)) in frames.as_chunks::<FRAME_BYTES>().0.iter().zip(planned) {
        let digest = frame[..32].try_into().expect("fixed receipt digest size");
        let next = checksum(&previous, &digest);
        if next.as_slice() != &frame[32..] {
            return Err(CollectionError::Attempt(AttemptError::InvalidRecord));
        }
        let capture = account_rpc::load(archive, source_id, &digest)
            .map_err(|error| CollectionError::Account { hash, error })?;
        let expected = <Hash>::from(Sha256::digest(scan::account_by_hash_request(
            request_id, hash,
        )));
        if capture.receipt.block_hash != hash || capture.receipt.request_digest != expected {
            return Err(CollectionError::Attempt(AttemptError::Selection));
        }
        receipts.push(capture.receipt);
        previous = next;
    }
    Ok(Some(AccountReadProgress {
        receipts,
        trailing_bytes: frames.len() % FRAME_BYTES,
    }))
}
