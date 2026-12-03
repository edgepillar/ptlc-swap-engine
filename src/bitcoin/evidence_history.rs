//! Bounded, append-only retention of verified Bitcoin evidence receipts.

use std::{io::{self, Seek, SeekFrom, Write}, path::{Path, PathBuf}};

use sha2::{Digest, Sha256};

use crate::{Hash, archive::PrivateDirectory, log::LockedFile};

#[cfg(test)]
mod tests;

pub const MAX_RECEIPT_BYTES: usize = 128 * 1024;
const MAGIC: &[u8] = b"PTLC-BITCOIN-EVIDENCE-HISTORY-v1\0";
const DOMAIN: &[u8] = b"Zenon/PTLC/Bitcoin/evidence-history/v1\0";
const LOG_NAME: &str = "bitcoin-evidence-history-v1.log";
const PROOF: &str = "bproof";
const COMPARISON: &str = "bcmp";
const RECORD_BYTES: usize = 96;
const MAX_TRANSITIONS: usize = 64;
const MAX_LOG_BYTES: usize = MAGIC.len() + 32 + MAX_TRANSITIONS * RECORD_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Checkpoint {
    pub digest: Hash,
    pub proof_sha256: Hash,
    pub comparison_sha256: Option<Hash>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Append {
    pub checkpoint: Checkpoint,
    pub already_recorded: bool,
}

pub struct Review {
    pub initial: Checkpoint,
    pub head: Checkpoint,
    pub transitions: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Relation {
    Same,
    LeftIsPrefix,
    RightIsPrefix,
    Diverged,
}

pub struct Comparison {
    pub relation: Relation,
    pub required: Checkpoint,
    pub common: Checkpoint,
    pub left: Review,
    pub right: Review,
}

pub struct TailInspection {
    pub log_sha256: Hash,
    pub required: Checkpoint,
    pub verified_head: Checkpoint,
    pub verified_transitions: usize,
    pub verified_bytes: usize,
    pub trailing_bytes: usize,
}

#[derive(Debug)]
pub enum Error {
    InvalidHistory,
    InvalidReceipt,
    ReceiptSize,
    MissingCheckpoint,
    HeadMismatch,
    PriorReceiptMismatch,
    Capacity,
    WriteOutcomeUnknown,
    Storage(io::Error),
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self { Self::Storage(error) }
}

pub struct History {
    directory: PrivateDirectory,
    path: PathBuf,
    log: LockedFile,
    log_bytes: Vec<u8>,
    checkpoints: Vec<Checkpoint>,
    uncertain: bool,
}

/// Receipts that the caller has replayed against the selected proof inputs.
pub struct Transition<'a> {
    pub previous_proof: &'a [u8],
    pub next_proof: &'a [u8],
    pub comparison: &'a [u8],
}

impl History {
    /// Create a new history in a provisioned private directory.
    pub fn create(directory: &Path, initial_proof: &[u8]) -> Result<Self, Error> {
        let proof_sha256 = receipt_digest(initial_proof)?;
        let directory = PrivateDirectory::open(directory)?;
        let path = directory.path(LOG_NAME);
        let mut log = directory.open_file(&path, true)?;
        retain(&directory, PROOF, proof_sha256, initial_proof)?;
        let mut log_bytes = MAGIC.to_vec();
        log_bytes.extend(proof_sha256);
        let initial = Checkpoint {
            digest: Sha256::digest(&log_bytes).into(), proof_sha256, comparison_sha256: None,
        };
        log.write_all(&log_bytes)?;
        log.sync_all()?;
        directory.sync()?;
        let history = Self { directory, path, log, log_bytes, checkpoints: vec![initial], uncertain: false };
        history.check()?;
        Ok(history)
    }

    pub fn open(directory: &Path) -> Result<Self, Error> {
        Self::open_using(directory, false)
    }

    /// Check a retained independent checkpoint and the complete recorded tail.
    /// This rechecks receipt bytes and links. Proof replay is a separate operation.
    pub fn inspect(directory: &Path, checkpoint: Hash) -> Result<(Review, Checkpoint), Error> {
        let history = Self::open_using(directory, true)?;
        let selected = select_checkpoint(&history.checkpoints, checkpoint)?;
        Ok((history.summary()?, selected))
    }

    /// Diagnose an incomplete final record without changing the log or retained receipts.
    /// Every complete record and its receipt digests must validate under the shared lock.
    pub fn inspect_tail(directory: &Path, required: Hash) -> Result<TailInspection, Error> {
        let directory = PrivateDirectory::open(directory)?;
        let path = directory.path(LOG_NAME);
        let log = directory.open_read(&path)?;
        let log_bytes = directory.read_file(&path, &log, MAX_LOG_BYTES)?;
        let (checkpoints, trailing_bytes) = read_checkpoints(&directory, &log_bytes, true)?;
        let required = select_checkpoint(&checkpoints, required)?;
        check_log_bytes(&directory, &path, &log, &log_bytes)?;
        Ok(TailInspection {
            log_sha256: Sha256::digest(&log_bytes).into(), required,
            verified_head: checkpoints[checkpoints.len() - 1],
            verified_transitions: checkpoints.len() - 1,
            verified_bytes: log_bytes.len() - trailing_bytes,
            trailing_bytes,
        })
    }

    /// Compare two complete histories containing an independently retained common checkpoint.
    /// Both log locks are shared. The relation describes history structure only.
    pub fn compare(left: &Path, right: &Path, required: Hash) -> Result<Comparison, Error> {
        let left = Self::open_using(left, true)?;
        let right = Self::open_using(right, true)?;
        let mut shared = left.checkpoints.iter().zip(&right.checkpoints).take_while(|(a, b)| a == b);
        let required = shared.find(|(entry, _)| entry.digest == required)
            .map(|(entry, _)| *entry).ok_or(Error::MissingCheckpoint)?;
        let common = shared.last().map_or(required, |(entry, _)| *entry);
        let left_review = left.summary()?;
        let right_review = right.summary()?;
        let relation = match (left_review.head == common, right_review.head == common) {
            (true, true) => Relation::Same,
            (true, false) => Relation::LeftIsPrefix,
            (false, true) => Relation::RightIsPrefix,
            (false, false) => Relation::Diverged,
        };
        Ok(Comparison { relation, required, common, left: left_review, right: right_review })
    }

    fn open_using(directory: &Path, read_only: bool) -> Result<Self, Error> {
        let directory = PrivateDirectory::open(directory)?;
        let path = directory.path(LOG_NAME);
        let log = if read_only { directory.open_read(&path)? } else { directory.open_file(&path, false)? };
        let log_bytes = directory.read_file(&path, &log, MAX_LOG_BYTES)?;
        let (checkpoints, _) = read_checkpoints(&directory, &log_bytes, false)?;
        let history = Self { directory, path, log, log_bytes, checkpoints, uncertain: false };
        if !read_only {
            history.log.sync_all()?;
            history.directory.sync()?;
        }
        history.check()?;
        Ok(history)
    }

    pub fn summary(&self) -> Result<Review, Error> {
        self.check()?;
        Ok(Review {
            initial: self.checkpoints[0],
            head: self.checkpoints[self.checkpoints.len() - 1],
            transitions: self.checkpoints.len() - 1,
        })
    }

    pub fn append(&mut self, expected: Hash, transition: Transition<'_>) -> Result<Append, Error> {
        self.append_with(expected, transition, |log, record| log.write_all(record))
    }

    fn append_with(
        &mut self,
        expected: Hash,
        transition: Transition<'_>,
        write_record: impl FnOnce(&mut LockedFile, &[u8; RECORD_BYTES]) -> io::Result<()>,
    ) -> Result<Append, Error> {
        let head = self.summary()?.head;
        let before = receipt_digest(transition.previous_proof)?;
        let next = receipt_digest(transition.next_proof)?;
        let comparison = receipt_digest(transition.comparison)?;
        if head.digest != expected {
            if let [.., penultimate, current] = self.checkpoints.as_slice() {
                if penultimate.digest == expected && penultimate.proof_sha256 == before
                    && *current == advance(*penultimate, next, comparison)
                {
                    return Ok(Append { checkpoint: *current, already_recorded: true });
                }
            }
            return Err(Error::HeadMismatch);
        }
        if head.proof_sha256 != before {
            return Err(Error::PriorReceiptMismatch);
        }
        if self.checkpoints.len() - 1 >= MAX_TRANSITIONS {
            return Err(Error::Capacity);
        }
        let prior_path = self.directory.digest_path(&before, PROOF);
        let prior = self.directory.open_read(&prior_path)?;
        if self.directory.read_file(&prior_path, &prior, MAX_RECEIPT_BYTES)? != transition.previous_proof {
            return Err(Error::InvalidReceipt);
        }
        if next == before {
            if transition.next_proof != transition.previous_proof {
                return Err(Error::InvalidReceipt);
            }
        } else {
            retain(&self.directory, PROOF, next, transition.next_proof)?;
        }
        retain(&self.directory, COMPARISON, comparison, transition.comparison)?;
        self.check()?;
        let checkpoint = advance(head, next, comparison);
        let mut record = [0; RECORD_BYTES];
        record[..32].copy_from_slice(&next);
        record[32..64].copy_from_slice(&comparison);
        record[64..].copy_from_slice(&checkpoint.digest);

        self.uncertain = true;
        self.log.seek(SeekFrom::End(0)).map_err(|_| Error::WriteOutcomeUnknown)?;
        write_record(&mut self.log, &record).map_err(|_| Error::WriteOutcomeUnknown)?;
        self.log.sync_all().map_err(|_| Error::WriteOutcomeUnknown)?;
        self.log_bytes.extend(record);
        self.check_bytes().map_err(|_| Error::WriteOutcomeUnknown)?;
        self.checkpoints.push(checkpoint);
        self.uncertain = false;
        Ok(Append { checkpoint, already_recorded: false })
    }

    fn check(&self) -> Result<(), Error> {
        if self.uncertain { return Err(Error::WriteOutcomeUnknown) }
        self.check_bytes()
    }

    fn check_bytes(&self) -> Result<(), Error> {
        check_log_bytes(&self.directory, &self.path, &self.log, &self.log_bytes)
    }
}

fn read_checkpoints(directory: &PrivateDirectory, bytes: &[u8], allow_incomplete: bool)
    -> Result<(Vec<Checkpoint>, usize), Error>
{
    let payload = bytes.strip_prefix(MAGIC).ok_or(Error::InvalidHistory)?;
    let (proof, records) = payload.split_at_checked(32).ok_or(Error::InvalidHistory)?;
    let proof_sha256 = proof.try_into().map_err(|_| Error::InvalidHistory)?;
    let records = records.chunks_exact(RECORD_BYTES);
    let trailing_bytes = records.remainder().len();
    if trailing_bytes != 0 && !allow_incomplete {
        return Err(Error::InvalidHistory);
    }

    check_retained(directory, PROOF, proof_sha256)?;
    let mut head = Checkpoint {
        digest: Sha256::digest(&bytes[..MAGIC.len() + 32]).into(), proof_sha256, comparison_sha256: None,
    };
    let mut checkpoints = vec![head];
    for record in records {
        let next = record[..32].try_into().map_err(|_| Error::InvalidHistory)?;
        let comparison = record[32..64].try_into().map_err(|_| Error::InvalidHistory)?;
        head = advance(head, next, comparison);
        if record[64..] != head.digest {
            return Err(Error::InvalidHistory);
        }
        check_retained(directory, PROOF, next)?;
        check_retained(directory, COMPARISON, comparison)?;
        checkpoints.push(head);
    }
    Ok((checkpoints, trailing_bytes))
}

fn select_checkpoint(checkpoints: &[Checkpoint], required: Hash) -> Result<Checkpoint, Error> {
    checkpoints.iter().find(|entry| entry.digest == required).copied().ok_or(Error::MissingCheckpoint)
}

fn check_log_bytes(directory: &PrivateDirectory, path: &Path, log: &LockedFile, expected: &[u8]) -> Result<(), Error> {
    if directory.read_file(path, log, MAX_LOG_BYTES)? != expected {
        return Err(Error::InvalidHistory);
    }
    Ok(())
}

fn advance(previous: Checkpoint, next: Hash, comparison: Hash) -> Checkpoint {
    let mut digest = Sha256::new();
    digest.update(DOMAIN);
    digest.update(previous.digest);
    digest.update(previous.proof_sha256);
    digest.update(next);
    digest.update(comparison);
    Checkpoint { digest: digest.finalize().into(), proof_sha256: next, comparison_sha256: Some(comparison) }
}

fn receipt_digest(bytes: &[u8]) -> Result<Hash, Error> {
    if bytes.is_empty() || bytes.len() > MAX_RECEIPT_BYTES {
        return Err(Error::ReceiptSize);
    }
    Ok(Sha256::digest(bytes).into())
}

fn retain(directory: &PrivateDirectory, kind: &str, digest: Hash, bytes: &[u8]) -> Result<(), Error> {
    let path = directory.digest_path(&digest, kind);
    directory.retain(&path, bytes, MAX_RECEIPT_BYTES)?;
    Ok(())
}

fn check_retained(directory: &PrivateDirectory, kind: &str, digest: Hash) -> Result<(), Error> {
    let path = directory.digest_path(&digest, kind);
    let file = directory.open_read(&path)?;
    let bytes = directory.read_file(&path, &file, MAX_RECEIPT_BYTES)?;
    if receipt_digest(&bytes)? != digest {
        return Err(Error::InvalidReceipt);
    }
    Ok(())
}
