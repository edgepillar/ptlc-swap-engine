use std::{
    fs::{self, File, Metadata, OpenOptions, TryLockError},
    io::{self, Read, Write},
    ops::{Deref, DerefMut, Range},
    os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use sha2::{Digest, Sha256};

use crate::{Error, Hash, fixed};

const NAME: &str = "nom-recovery-v1.log";
const MAGIC: &[u8] = b"PTLC-NOM-RECOVERY-v1\0";
const HEADER: usize = MAGIC.len() + 32;
const MAX_RECORD: usize = 1 + 96 + crate::rpc::MAX_CAPTURE_BYTES;
const MAX_FRAMES: usize = 4;
const MAX_LOG: usize = HEADER + MAX_FRAMES * (4 + 32 + MAX_RECORD);

pub(crate) fn private_regular(metadata: &Metadata) -> bool {
    metadata.is_file() && metadata.nlink() == 1 && metadata.mode() & 0o077 == 0
}

pub(crate) fn same_inode(a: &Metadata, b: &Metadata) -> bool {
    (a.dev(), a.ino()) == (b.dev(), b.ino())
}

pub(crate) fn open_directory(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
}

pub(crate) fn private_file_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    options
}

/// Owns one advisory lock on a separately opened file description.
pub(crate) struct LockedFile(File);

impl LockedFile {
    pub(crate) fn try_acquire(file: File, shared: bool) -> Result<Self, TryLockError> {
        if shared {
            file.try_lock_shared()?;
        } else {
            file.try_lock()?;
        }
        Ok(Self(file))
    }
}

impl Deref for LockedFile {
    type Target = File;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for LockedFile {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for LockedFile {
    fn drop(&mut self) {
        // A duplicated or inherited descriptor can otherwise outlive the lock owner.
        let _ = self.0.unlock();
    }
}

fn link(previous: &Hash, length: &[u8; 4], payload: &[u8]) -> Hash {
    let mut hash = Sha256::new();
    hash.update(b"Zenon/PTLC/NoM/recovery-log/v1\0");
    hash.update(previous);
    hash.update(length);
    hash.update(payload);
    hash.finalize().into()
}

/// A reopened log, its complete records, and the byte range after them.
pub(crate) type Prefix = (Log, Vec<Vec<u8>>, Range<usize>);

pub(crate) struct Log {
    path: PathBuf,
    directory: File,
    file: LockedFile,
    length: usize,
    contents: Sha256,
    checkpoints: Vec<Hash>,
    write_unknown: bool,
}

struct Frame<'a> {
    length: [u8; 4],
    payload: &'a [u8],
    digest: &'a [u8],
    remaining: &'a [u8],
}

fn read_frame(unread: &[u8]) -> Result<Option<Frame<'_>>, Error> {
    let Some((length, rest)) = unread.split_at_checked(4) else {
        return Ok(None);
    };
    let length = fixed(length)?;
    let size = u32::from_be_bytes(length) as usize;
    if size == 0 || size > MAX_RECORD {
        return Err(Error::InvalidJournal);
    }
    let Some((payload, rest)) = rest.split_at_checked(size) else {
        return Ok(None);
    };
    let Some((digest, remaining)) = rest.split_at_checked(32) else {
        return Ok(None);
    };
    Ok(Some(Frame {
        length,
        payload,
        digest,
        remaining,
    }))
}

impl Log {
    fn acquire(directory_path: &Path, create: bool, read_only: bool) -> Result<Self, Error> {
        let directory_path: PathBuf = directory_path.components().collect();
        let info = fs::symlink_metadata(&directory_path)?;
        if !info.is_dir() || info.mode() & 0o077 != 0 {
            return Err(Error::InvalidJournal);
        }
        let directory = open_directory(&directory_path)?;
        if !same_inode(&info, &directory.metadata()?) {
            return Err(Error::InvalidJournal);
        }
        let path = directory_path.join(NAME);
        if !create && !private_regular(&fs::symlink_metadata(&path)?) {
            return Err(Error::InvalidJournal);
        }
        let file = private_file_options()
            .append(!read_only)
            .create_new(create)
            .open(&path)?;
        let file = match LockedFile::try_acquire(file, read_only) {
            Ok(file) => file,
            Err(TryLockError::WouldBlock) => return Err(Error::Busy),
            Err(TryLockError::Error(error)) => return Err(error.into()),
        };
        let log = Self {
            path,
            directory,
            file,
            length: 0,
            contents: Sha256::new(),
            checkpoints: Vec::new(),
            write_unknown: false,
        };
        log.checked_metadata()?;
        Ok(log)
    }

    fn checked_metadata(&self) -> Result<Metadata, Error> {
        let parent = self.path.parent().ok_or(Error::InvalidJournal)?;
        let directory = fs::symlink_metadata(parent)?;
        let path = fs::symlink_metadata(&self.path)?;
        let file = self.file.metadata()?;
        if !directory.is_dir()
            || directory.mode() & 0o077 != 0
            || !same_inode(&directory, &self.directory.metadata()?)
            || !private_regular(&path)
            || !same_inode(&path, &file)
        {
            return Err(Error::InvalidJournal);
        }
        Ok(file)
    }

    pub(crate) fn check(&self) -> Result<(), Error> {
        if self.write_unknown {
            return Err(Error::WriteOutcomeUnknown);
        }
        self.checked_contents(self.length, &self.contents)
            .map(|_| ())
    }

    fn checked_contents(&self, length: usize, expected: &Sha256) -> Result<Vec<u8>, Error> {
        if length > MAX_LOG || self.checked_metadata()?.len() != length as u64 {
            return Err(Error::InvalidJournal);
        }
        let mut bytes = vec![0; length];
        self.file.read_exact_at(&mut bytes, 0)?;
        if self.checked_metadata()?.len() != length as u64
            || Sha256::digest(&bytes) != expected.clone().finalize()
        {
            return Err(Error::InvalidJournal);
        }
        Ok(bytes)
    }

    pub(crate) fn confirm_durable(&self) -> Result<(), Error> {
        self.check()?;
        self.file.sync_all()?;
        self.directory.sync_all()?;
        self.check()
    }

    pub(crate) fn checkpoint(&self) -> Result<Hash, Error> {
        self.check()?;
        self.tail()
    }

    pub(crate) fn checkpoint_with_digest(&self) -> Result<(Hash, Hash), Error> {
        let checkpoint = self.checkpoint()?;
        Ok((checkpoint, self.contents.clone().finalize().into()))
    }

    pub(crate) fn fingerprint(&self) -> Result<crate::archive::FileFingerprint, Error> {
        let (_, sha256) = self.checkpoint_with_digest()?;
        Ok(crate::archive::FileFingerprint {
            sha256,
            bytes: self.length,
        })
    }

    pub(crate) fn checkpoints(&self) -> Result<&[Hash], Error> {
        self.check()?;
        Ok(&self.checkpoints)
    }

    pub(crate) fn records_at(&self, checkpoint: &Hash) -> Result<Vec<Vec<u8>>, Error> {
        if self.write_unknown {
            return Err(Error::WriteOutcomeUnknown);
        }
        // Index zero identifies the header, before any records have been applied.
        let count = self
            .checkpoints
            .iter()
            .position(|digest| digest == checkpoint)
            .ok_or(Error::JournalCheckpointMissing)?;
        let bytes = self.checked_contents(self.length, &self.contents)?;
        let mut unread = bytes.get(HEADER..).ok_or(Error::InvalidJournal)?;
        let mut records = Vec::with_capacity(count);
        for _ in 0..count {
            let frame = read_frame(unread)?.ok_or(Error::InvalidJournal)?;
            records.push(frame.payload.to_vec());
            unread = frame.remaining;
        }
        Ok(records)
    }

    fn tail(&self) -> Result<Hash, Error> {
        self.checkpoints
            .last()
            .copied()
            .ok_or(Error::InvalidJournal)
    }

    pub(crate) fn create(directory: &Path, binding: &Hash) -> Result<Self, Error> {
        let mut log = Self::acquire(directory, true, false)?;
        let mut header = Vec::from(MAGIC);
        header.extend(binding);
        log.file.write_all(&header)?;
        log.length = HEADER;
        log.contents.update(&header);
        log.checkpoints.push(Sha256::digest(header).into());
        log.confirm_durable()?;
        Ok(log)
    }

    pub(crate) fn open(
        directory: &Path,
        binding: &Hash,
        required: Option<Hash>,
        read_only: bool,
    ) -> Result<(Self, Vec<Vec<u8>>), Error> {
        let (log, records, tail) = Self::read_prefix(directory, binding, read_only)?;
        if !tail.is_empty() {
            return Err(Error::InvalidJournal);
        }
        log.require_checkpoint(required)?;
        Ok((log, records))
    }

    pub(crate) fn read_prefix(
        directory: &Path,
        binding: &Hash,
        read_only: bool,
    ) -> Result<Prefix, Error> {
        let mut log = Self::acquire(directory, false, read_only)?;
        if log.checked_metadata()?.len() > MAX_LOG as u64 {
            return Err(Error::InvalidJournal);
        }
        let mut bytes = Vec::new();
        (&*log.file)
            .take((MAX_LOG + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_LOG || log.checked_metadata()?.len() != bytes.len() as u64 {
            return Err(Error::InvalidJournal);
        }
        log.length = bytes.len();
        log.contents.update(&bytes);
        let (header, mut unread) = bytes
            .split_at_checked(HEADER)
            .ok_or(Error::InvalidJournal)?;
        if !header.starts_with(MAGIC) {
            return Err(Error::InvalidJournal);
        }
        if &header[MAGIC.len()..] != binding {
            return Err(Error::AgreementMismatch);
        }
        log.checkpoints.push(Sha256::digest(header).into());
        let mut records = Vec::new();
        while !unread.is_empty() {
            if records.len() == MAX_FRAMES {
                return Err(Error::InvalidJournal);
            }
            let Some(frame) = read_frame(unread)? else {
                break;
            };
            let expected = link(&log.tail()?, &frame.length, frame.payload);
            if frame.digest != expected {
                return Err(Error::InvalidJournal);
            }
            log.checkpoints.push(expected);
            records.push(frame.payload.to_vec());
            unread = frame.remaining;
        }
        let tail = bytes.len() - unread.len()..bytes.len();
        Ok((log, records, tail))
    }

    pub(crate) fn require_checkpoint(&self, required: Option<Hash>) -> Result<(), Error> {
        if required.is_some_and(|checkpoint| !self.checkpoints.contains(&checkpoint)) {
            return Err(Error::JournalCheckpointMissing);
        }
        Ok(())
    }

    /// Limit checkpoint lookup while continuing to verify the entire backing file.
    pub(crate) fn select_review_prefix(&mut self, checkpoint: &Hash) -> Result<(), Error> {
        let position = self
            .checkpoints()?
            .iter()
            .position(|digest| digest == checkpoint)
            .ok_or(Error::JournalCheckpointMissing)?;
        self.checkpoints.truncate(position + 1);
        Ok(())
    }

    pub(crate) fn append(&mut self, payload: &[u8]) -> Result<(), Error> {
        self.write_unknown = true;
        if payload.is_empty() || payload.len() > MAX_RECORD || self.checkpoints.len() > MAX_FRAMES {
            return Err(Error::InvalidJournal);
        }
        let length = (payload.len() as u32).to_be_bytes();
        let tail = link(&self.tail()?, &length, payload);
        let mut frame = Vec::from(length);
        frame.extend(payload);
        frame.extend(tail);
        if self.checked_metadata()?.len() != self.length as u64
            || self.length + frame.len() > MAX_LOG
        {
            return Err(Error::InvalidJournal);
        }
        self.file.write_all(&frame)?;
        self.file.sync_all()?;
        let total = self.length + frame.len();
        let mut contents = self.contents.clone();
        contents.update(&frame);
        self.checked_contents(total, &contents)?;
        self.length = total;
        self.contents = contents;
        self.checkpoints.push(tail);
        self.write_unknown = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::directory;

    #[test]
    fn journal_owner_releases_exclusive_lock_while_a_duplicate_is_open() {
        let path = directory();
        let binding = [1; 32];
        let mut initial = Log::create(&path, &binding).unwrap();
        initial.append(b"synthetic record").unwrap();
        let duplicate = initial.file.try_clone().unwrap();
        assert!(matches!(
            Log::open(&path, &binding, None, false),
            Err(Error::Busy)
        ));

        drop(initial);
        let (reopened, records) = Log::open(&path, &binding, None, false).unwrap();
        assert_eq!(records, [b"synthetic record".to_vec()]);
        drop(duplicate);
        assert!(matches!(
            Log::open(&path, &binding, None, true),
            Err(Error::Busy)
        ));
        drop(reopened);
        assert!(Log::open(&path, &binding, None, true).is_ok());
    }

    #[test]
    fn independent_shared_journal_owners_release_only_their_own_locks() {
        let path = directory();
        let binding = [2; 32];
        drop(Log::create(&path, &binding).unwrap());
        let (left, _) = Log::open(&path, &binding, None, true).unwrap();
        let (right, _) = Log::open(&path, &binding, None, true).unwrap();
        let left_duplicate = left.file.try_clone().unwrap();
        let right_duplicate = right.file.try_clone().unwrap();
        drop(left);
        assert!(matches!(
            Log::open(&path, &binding, None, false),
            Err(Error::Busy)
        ));
        drop(right);
        let writer = Log::open(&path, &binding, None, false).unwrap();
        drop((left_duplicate, right_duplicate));
        assert!(matches!(
            Log::open(&path, &binding, None, true),
            Err(Error::Busy)
        ));
        drop(writer);
    }
}
