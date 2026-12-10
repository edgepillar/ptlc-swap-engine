//! Bounded, append-only retention of verified Bitcoin evidence receipts.

use std::{
    collections::BTreeSet,
    fs::{self, DirBuilder},
    io::{self, Seek, SeekFrom, Write},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};

use sha2::{Digest, Sha256};

use crate::{
    Hash,
    archive::PrivateDirectory,
    log::{LockedFile, open_directory, same_inode},
};

#[cfg(test)]
mod tests;

pub const MAX_RECEIPT_BYTES: usize = 128 * 1024;
const MAGIC: &[u8] = b"PTLC-BITCOIN-EVIDENCE-HISTORY-v1\0";
const DOMAIN: &[u8] = b"Zenon/PTLC/Bitcoin/evidence-history/v1\0";
const LOG_NAME: &str = "bitcoin-evidence-history-v1.log";
const COPY_PENDING: &str = "bitcoin-evidence-history-v1.copy-pending";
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

pub struct RecoveredCopy {
    pub source_log_sha256: Hash,
    pub copy_log_sha256: Hash,
    pub head: Checkpoint,
    pub transitions: usize,
    pub copied_bytes: usize,
    pub source_trailing_bytes: usize,
}

enum RecoveryCopyStep<'a> {
    WriteLog(&'a mut LockedFile, &'a [u8]),
    Checked,
    Published,
}

#[derive(Debug)]
pub enum Error {
    InvalidHistory,
    InvalidReceipt,
    ReceiptReplayMismatch,
    ReceiptSize,
    MissingCheckpoint,
    HeadMismatch,
    PriorReceiptMismatch,
    Capacity,
    WriteOutcomeUnknown,
    SourceLogDigestMismatch,
    NoIncompleteTail,
    InvalidRecoveryDestination,
    RecoveryDestinationExists,
    RecoveryCopyIncomplete,
    Storage(io::Error),
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Storage(error)
    }
}

pub struct History {
    directory: PrivateDirectory,
    path: PathBuf,
    log: LockedFile,
    log_bytes: Vec<u8>,
    checkpoints: Vec<Checkpoint>,
    uncertain: bool,
}

/// Holds a complete, pinned history under a shared lock while its receipts are replayed.
pub struct ReplayHistory(History);

impl ReplayHistory {
    pub fn summary(&self) -> Result<Review, Error> {
        self.0.summary()
    }

    /// Digest of the complete log bytes selected when opening this replay.
    pub fn log_sha256(&self) -> Hash {
        Sha256::digest(&self.0.log_bytes).into()
    }

    /// Match the exact replayed proof and incoming comparison receipts for one checkpoint.
    pub fn verify_receipts(
        &self,
        index: usize,
        proof: &[u8],
        comparison: Option<&[u8]>,
    ) -> Result<(), Error> {
        let checkpoint = self
            .0
            .checkpoints
            .get(index)
            .ok_or(Error::ReceiptReplayMismatch)?;
        let directory = &self.0.directory;
        if read_retained(directory, PROOF, checkpoint.proof_sha256)? != proof {
            return Err(Error::ReceiptReplayMismatch);
        }
        match (checkpoint.comparison_sha256, comparison) {
            (None, None) => Ok(()),
            (Some(digest), Some(raw)) if read_retained(directory, COMPARISON, digest)? == raw => {
                Ok(())
            }
            _ => Err(Error::ReceiptReplayMismatch),
        }
    }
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
        require_complete_copy(&directory)?;
        let path = directory.path(LOG_NAME);
        let mut log = directory.open_file(&path, true)?;
        retain(&directory, PROOF, proof_sha256, initial_proof)?;
        let mut log_bytes = MAGIC.to_vec();
        log_bytes.extend(proof_sha256);
        let initial = Checkpoint {
            digest: Sha256::digest(&log_bytes).into(),
            proof_sha256,
            comparison_sha256: None,
        };
        log.write_all(&log_bytes)?;
        log.sync_all()?;
        directory.sync()?;
        let history = Self {
            directory,
            path,
            log,
            log_bytes,
            checkpoints: vec![initial],
            uncertain: false,
        };
        history.check()?;
        Ok(history)
    }

    pub fn open(directory: &Path) -> Result<Self, Error> {
        Self::open_using(directory, false)
    }

    pub fn open_for_replay(directory: &Path, required_head: Hash) -> Result<ReplayHistory, Error> {
        let history = Self::open_using(directory, true)?;
        if history.summary()?.head.digest != required_head {
            return Err(Error::HeadMismatch);
        }
        Ok(ReplayHistory(history))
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
        require_complete_copy(&directory)?;
        let log_bytes = directory.read_file(&path, &log, MAX_LOG_BYTES)?;
        let (checkpoints, trailing_bytes) = read_checkpoints(&directory, &log_bytes, true)?;
        let required = select_checkpoint(&checkpoints, required)?;
        check_log_bytes(&directory, &path, &log, &log_bytes)?;
        Ok(TailInspection {
            log_sha256: Sha256::digest(&log_bytes).into(),
            required,
            verified_head: checkpoints[checkpoints.len() - 1],
            verified_transitions: checkpoints.len() - 1,
            verified_bytes: log_bytes.len() - trailing_bytes,
            trailing_bytes,
        })
    }

    /// Copy the pinned complete prefix of a torn log into a new private directory.
    /// The source stays read-only and an existing destination is refused.
    pub fn recover_copy(
        source: &Path,
        destination: &Path,
        required_head: Hash,
        expected_log: Hash,
    ) -> Result<RecoveredCopy, Error> {
        Self::recover_copy_with(
            source,
            destination,
            required_head,
            expected_log,
            |step| match step {
                RecoveryCopyStep::WriteLog(log, prefix) => log.write_all(prefix),
                RecoveryCopyStep::Checked | RecoveryCopyStep::Published => Ok(()),
            },
        )
    }

    fn recover_copy_with(
        source: &Path,
        destination: &Path,
        required_head: Hash,
        expected_log: Hash,
        mut on_step: impl FnMut(RecoveryCopyStep<'_>) -> io::Result<()>,
    ) -> Result<RecoveredCopy, Error> {
        let source = PrivateDirectory::open(source)?;
        let path = source.path(LOG_NAME);
        let log = source.open_read(&path)?;
        require_complete_copy(&source)?;
        let bytes = source.read_file(&path, &log, MAX_LOG_BYTES)?;
        let source_log_sha256: Hash = Sha256::digest(&bytes).into();
        if source_log_sha256 != expected_log {
            return Err(Error::SourceLogDigestMismatch);
        }
        let (checkpoints, source_trailing_bytes) = read_checkpoints(&source, &bytes, true)?;
        if source_trailing_bytes == 0 {
            return Err(Error::NoIncompleteTail);
        }
        let head = checkpoints[checkpoints.len() - 1];
        if head.digest != required_head {
            return Err(Error::HeadMismatch);
        }

        let name = destination
            .file_name()
            .ok_or(Error::InvalidRecoveryDestination)?;
        let parent = destination
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let parent = fs::canonicalize(parent)?;
        if parent.starts_with(fs::canonicalize(source.path(""))?) {
            return Err(Error::InvalidRecoveryDestination);
        }
        let parent_directory = open_directory(&parent)?;
        let destination = parent.join(name);
        check_log_bytes(&source, &path, &log, &bytes)?;
        DirBuilder::new()
            .mode(0o700)
            .create(&destination)
            .map_err(|error| {
                if error.kind() == io::ErrorKind::AlreadyExists {
                    Error::RecoveryDestinationExists
                } else {
                    Error::Storage(error)
                }
            })?;
        let target = PrivateDirectory::open(&destination)?;
        let target_path = target.path(LOG_NAME);
        // Reserve the normal log name so initialization cannot claim it while the copy is staged.
        let reserved = target.open_file(&target_path, true)?;
        let pending_path = target.path(COPY_PENDING);
        let mut pending = target.open_file(&pending_path, true)?;
        pending.sync_all()?;
        target.sync()?;
        copy_retained_receipts(&source, &target, &checkpoints)?;

        let copied_bytes = bytes.len() - source_trailing_bytes;
        let prefix = &bytes[..copied_bytes];
        check_log_bytes(&source, &path, &log, &bytes)?;
        on_step(RecoveryCopyStep::WriteLog(&mut pending, prefix))?;
        pending.sync_all()?;
        target.sync()?;
        if !same_inode(
            &fs::symlink_metadata(&parent)?,
            &parent_directory.metadata()?,
        ) {
            return Err(Error::InvalidRecoveryDestination);
        }
        parent_directory.sync_all()?;
        check_log_bytes(&target, &pending_path, &pending, prefix)?;
        read_checkpoints(&target, prefix, false)?;
        on_step(RecoveryCopyStep::Checked)?;
        check_log_bytes(&target, &target_path, &reserved, &[])?;
        target.check_file(&pending_path, &pending)?;
        fs::rename(&pending_path, &target_path)?;
        target.sync()?;
        check_log_bytes(&target, &target_path, &pending, prefix)?;
        on_step(RecoveryCopyStep::Published)?;
        Ok(RecoveredCopy {
            source_log_sha256,
            copy_log_sha256: Sha256::digest(prefix).into(),
            head,
            transitions: checkpoints.len() - 1,
            copied_bytes,
            source_trailing_bytes,
        })
    }

    /// Compare two complete histories containing an independently retained common checkpoint.
    /// Both log locks are shared. The relation describes history structure only.
    pub fn compare(left: &Path, right: &Path, required: Hash) -> Result<Comparison, Error> {
        let left = Self::open_using(left, true)?;
        let right = Self::open_using(right, true)?;
        let mut shared = left
            .checkpoints
            .iter()
            .zip(&right.checkpoints)
            .take_while(|(a, b)| a == b);
        let required = shared
            .find(|(entry, _)| entry.digest == required)
            .map(|(entry, _)| *entry)
            .ok_or(Error::MissingCheckpoint)?;
        let common = shared.last().map_or(required, |(entry, _)| *entry);
        let left_review = left.summary()?;
        let right_review = right.summary()?;
        let relation = match (left_review.head == common, right_review.head == common) {
            (true, true) => Relation::Same,
            (true, false) => Relation::LeftIsPrefix,
            (false, true) => Relation::RightIsPrefix,
            (false, false) => Relation::Diverged,
        };
        Ok(Comparison {
            relation,
            required,
            common,
            left: left_review,
            right: right_review,
        })
    }

    fn open_using(directory: &Path, read_only: bool) -> Result<Self, Error> {
        let directory = PrivateDirectory::open(directory)?;
        let path = directory.path(LOG_NAME);
        let log = if read_only {
            directory.open_read(&path)?
        } else {
            directory.open_file(&path, false)?
        };
        require_complete_copy(&directory)?;
        let log_bytes = directory.read_file(&path, &log, MAX_LOG_BYTES)?;
        let (checkpoints, _) = read_checkpoints(&directory, &log_bytes, false)?;
        let history = Self {
            directory,
            path,
            log,
            log_bytes,
            checkpoints,
            uncertain: false,
        };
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
                if penultimate.digest == expected
                    && penultimate.proof_sha256 == before
                    && *current == advance(*penultimate, next, comparison)
                {
                    return Ok(Append {
                        checkpoint: *current,
                        already_recorded: true,
                    });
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
        if self
            .directory
            .read_file(&prior_path, &prior, MAX_RECEIPT_BYTES)?
            != transition.previous_proof
        {
            return Err(Error::InvalidReceipt);
        }
        if next == before {
            if transition.next_proof != transition.previous_proof {
                return Err(Error::InvalidReceipt);
            }
        } else {
            retain(&self.directory, PROOF, next, transition.next_proof)?;
        }
        retain(
            &self.directory,
            COMPARISON,
            comparison,
            transition.comparison,
        )?;
        self.check()?;
        let checkpoint = advance(head, next, comparison);
        let mut record = [0; RECORD_BYTES];
        record[..32].copy_from_slice(&next);
        record[32..64].copy_from_slice(&comparison);
        record[64..].copy_from_slice(&checkpoint.digest);

        self.uncertain = true;
        self.log
            .seek(SeekFrom::End(0))
            .map_err(|_| Error::WriteOutcomeUnknown)?;
        write_record(&mut self.log, &record).map_err(|_| Error::WriteOutcomeUnknown)?;
        self.log
            .sync_all()
            .map_err(|_| Error::WriteOutcomeUnknown)?;
        self.log_bytes.extend(record);
        self.check_bytes().map_err(|_| Error::WriteOutcomeUnknown)?;
        self.checkpoints.push(checkpoint);
        self.uncertain = false;
        Ok(Append {
            checkpoint,
            already_recorded: false,
        })
    }

    fn check(&self) -> Result<(), Error> {
        if self.uncertain {
            return Err(Error::WriteOutcomeUnknown);
        }
        self.check_bytes()
    }

    fn check_bytes(&self) -> Result<(), Error> {
        check_log_bytes(&self.directory, &self.path, &self.log, &self.log_bytes)
    }
}

fn read_checkpoints(
    directory: &PrivateDirectory,
    bytes: &[u8],
    allow_incomplete: bool,
) -> Result<(Vec<Checkpoint>, usize), Error> {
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
        digest: Sha256::digest(&bytes[..MAGIC.len() + 32]).into(),
        proof_sha256,
        comparison_sha256: None,
    };
    let mut checkpoints = vec![head];
    for record in records {
        let next = record[..32].try_into().map_err(|_| Error::InvalidHistory)?;
        let comparison = record[32..64]
            .try_into()
            .map_err(|_| Error::InvalidHistory)?;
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
    checkpoints
        .iter()
        .find(|entry| entry.digest == required)
        .copied()
        .ok_or(Error::MissingCheckpoint)
}

fn check_log_bytes(
    directory: &PrivateDirectory,
    path: &Path,
    log: &LockedFile,
    expected: &[u8],
) -> Result<(), Error> {
    if directory.read_file(path, log, MAX_LOG_BYTES)? != expected {
        return Err(Error::InvalidHistory);
    }
    Ok(())
}

fn require_complete_copy(directory: &PrivateDirectory) -> Result<(), Error> {
    match fs::symlink_metadata(directory.path(COPY_PENDING)) {
        Ok(_) => Err(Error::RecoveryCopyIncomplete),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(Error::Storage(error)),
    }
}

fn advance(previous: Checkpoint, next: Hash, comparison: Hash) -> Checkpoint {
    let mut digest = Sha256::new();
    digest.update(DOMAIN);
    digest.update(previous.digest);
    digest.update(previous.proof_sha256);
    digest.update(next);
    digest.update(comparison);
    Checkpoint {
        digest: digest.finalize().into(),
        proof_sha256: next,
        comparison_sha256: Some(comparison),
    }
}

fn receipt_digest(bytes: &[u8]) -> Result<Hash, Error> {
    if bytes.is_empty() || bytes.len() > MAX_RECEIPT_BYTES {
        return Err(Error::ReceiptSize);
    }
    Ok(Sha256::digest(bytes).into())
}

fn retain(
    directory: &PrivateDirectory,
    kind: &str,
    digest: Hash,
    bytes: &[u8],
) -> Result<(), Error> {
    let path = directory.digest_path(&digest, kind);
    directory.retain(&path, bytes, MAX_RECEIPT_BYTES)?;
    Ok(())
}

fn check_retained(directory: &PrivateDirectory, kind: &str, digest: Hash) -> Result<(), Error> {
    read_retained(directory, kind, digest).map(|_| ())
}

fn read_retained(directory: &PrivateDirectory, kind: &str, digest: Hash) -> Result<Vec<u8>, Error> {
    let path = directory.digest_path(&digest, kind);
    let file = directory.open_read(&path)?;
    let bytes = directory.read_file(&path, &file, MAX_RECEIPT_BYTES)?;
    if receipt_digest(&bytes)? != digest {
        return Err(Error::InvalidReceipt);
    }
    Ok(bytes)
}

fn copy_retained_receipts(
    source: &PrivateDirectory,
    target: &PrivateDirectory,
    checkpoints: &[Checkpoint],
) -> Result<(), Error> {
    let mut receipts = BTreeSet::new();
    for checkpoint in checkpoints {
        receipts.insert((PROOF, checkpoint.proof_sha256));
        if let Some(digest) = checkpoint.comparison_sha256 {
            receipts.insert((COMPARISON, digest));
        }
    }
    for (kind, digest) in receipts {
        let bytes = read_retained(source, kind, digest)?;
        let path = target.digest_path(&digest, kind);
        let mut file = target.open_file(&path, true)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    target.sync()?;
    Ok(())
}
