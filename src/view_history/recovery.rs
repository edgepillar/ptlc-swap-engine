//! Read-only qualification and separate recovery copies of an incomplete history.

use std::{
    fs::{self, DirBuilder},
    io::{self, Write},
    os::unix::fs::DirBuilderExt,
    path::Path,
};

use sha2::{Digest, Sha256};

use crate::{
    Hash,
    archive::PrivateDirectory,
    log::{open_directory, same_inode},
    view::ProducerPins,
};

use super::{
    AnchorPin, Checkpoint, Error, LOG_NAME, MAX_SNAPSHOT, OpenMode, RECORD, ViewHistory,
    checkpoint_record,
};

const PENDING_LOG: &str = "views-v1.copy";

pub struct TailInspection {
    pub log_sha256: Hash,
    pub verified_tail: Hash,
    pub head: Option<Checkpoint>,
    pub records: usize,
    pub verified_bytes: usize,
    pub trailing_bytes: usize,
}

pub struct RecoveryTarget<'a> {
    pub directory: &'a Path,
    pub log_sha256: Hash,
    pub expected_tail: Hash,
}

pub struct RecoveredHistory {
    pub source: TailInspection,
    pub copy_log_sha256: Hash,
    pub pending: Option<Checkpoint>,
}

/// Holds the source log read-only while validating and copying its complete prefix.
pub struct HistoryRecovery {
    history: ViewHistory,
    bytes: Vec<u8>,
    prefix_bytes: usize,
}

impl HistoryRecovery {
    pub fn open(
        directory: &Path,
        pin: AnchorPin,
        producers: ProducerPins,
        required: Option<Hash>,
    ) -> Result<Self, Error> {
        let header_bytes = pin.header(Some(&producers))?.len();
        let (history, bytes) = ViewHistory::read_using(
            directory,
            pin,
            required,
            Some(producers),
            OpenMode::InspectTail,
        )?;
        let prefix_bytes = header_bytes + history.checkpoints.len() * RECORD;
        let recovered = Self {
            history,
            bytes,
            prefix_bytes,
        };
        recovered.check_source()?;
        Ok(recovered)
    }

    pub fn inspect(&self) -> TailInspection {
        TailInspection {
            log_sha256: Sha256::digest(&self.bytes).into(),
            verified_tail: self.history.tail,
            head: self.history.checkpoints.last().copied(),
            records: self.history.checkpoints.len(),
            verified_bytes: self.prefix_bytes,
            trailing_bytes: self.bytes.len() - self.prefix_bytes,
        }
    }

    /// Copy only the complete, independently selected prefix.
    pub fn recover_copy(&self, target: RecoveryTarget<'_>) -> Result<RecoveredHistory, Error> {
        self.copy(target, None)
    }

    pub(crate) fn history(&self) -> &ViewHistory {
        &self.history
    }

    /// Carry one checked pending snapshot whose record starts with the exact torn bytes.
    pub(crate) fn recover_attempt_copy(
        &self,
        target: RecoveryTarget<'_>,
        pending: Checkpoint,
    ) -> Result<RecoveredHistory, Error> {
        self.copy(target, Some(pending))
    }

    fn check_source(&self) -> Result<(), Error> {
        self.history.check()?;
        if self.history.directory.read_file(
            &self.history.path,
            &self.history.log,
            self.bytes.len(),
        )? != self.bytes
        {
            return Err(Error::RecoveryLogDigest);
        }
        Ok(())
    }

    pub(crate) fn check_target(
        &self,
        target: &RecoveryTarget<'_>,
    ) -> Result<TailInspection, Error> {
        let inspected = self.inspect();
        if inspected.log_sha256 != target.log_sha256 {
            return Err(Error::RecoveryLogDigest);
        }
        if inspected.verified_tail != target.expected_tail {
            return Err(Error::RecoveryTail);
        }
        if inspected.trailing_bytes == 0 {
            return Err(Error::NoIncompleteRecord);
        }
        Ok(inspected)
    }

    fn copy(
        &self,
        target: RecoveryTarget<'_>,
        pending: Option<Checkpoint>,
    ) -> Result<RecoveredHistory, Error> {
        let inspected = self.check_target(&target)?;
        let (prefix, trailing) = self.bytes.split_at(self.prefix_bytes);
        if pending.is_some_and(|checkpoint| !checkpoint_record(checkpoint).starts_with(trailing)) {
            return Err(Error::RecoveryTail);
        }

        let name = target
            .directory
            .file_name()
            .ok_or(Error::RecoveryDestination)?;
        let parent = target
            .directory
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let parent = fs::canonicalize(parent)?;
        if parent.starts_with(fs::canonicalize(self.history.directory.path(""))?) {
            return Err(Error::RecoveryDestination);
        }
        let parent_file = open_directory(&parent)?;
        let destination = parent.join(name);
        self.check_source()?;
        DirBuilder::new()
            .mode(0o700)
            .create(&destination)
            .map_err(|error| match error.kind() {
                io::ErrorKind::AlreadyExists => Error::RecoveryDestinationExists,
                _ => Error::Storage(error),
            })?;
        let destination = PrivateDirectory::open(&destination)?;
        let log_path = destination.path(LOG_NAME);
        let reserved = destination.open_file(&log_path, true)?;
        let copy_path = destination.path(PENDING_LOG);
        let mut copy = destination.open_file(&copy_path, true)?;
        for checkpoint in self.history.checkpoints.iter().copied().chain(pending) {
            let bytes = self.history.load_snapshot(&checkpoint.snapshot)?;
            let path = destination.digest_path(&checkpoint.snapshot, "nview");
            destination.retain(&path, &bytes, MAX_SNAPSHOT)?;
        }
        copy.write_all(prefix)?;
        copy.sync_all()?;
        destination.sync()?;
        self.check_source()?;
        if !same_inode(&fs::symlink_metadata(&parent)?, &parent_file.metadata()?) {
            return Err(Error::RecoveryDestination);
        }
        parent_file.sync_all()?;
        if destination.read_file(&copy_path, &copy, prefix.len())? != prefix
            || !destination.read_file(&log_path, &reserved, 0)?.is_empty()
        {
            return Err(Error::InvalidHistory);
        }
        destination.check_file(&copy_path, &copy)?;
        fs::rename(&copy_path, &log_path)?;
        destination.sync()?;
        if destination.read_file(&log_path, &copy, prefix.len())? != prefix {
            return Err(Error::InvalidHistory);
        }
        Ok(RecoveredHistory {
            source: inspected,
            copy_log_sha256: Sha256::digest(prefix).into(),
            pending,
        })
    }
}
