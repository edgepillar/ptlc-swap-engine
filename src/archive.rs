//! Private content-addressed retention of a matched NoM RPC exchange.

use std::{
    fs::{self, File, TryLockError},
    io::{self, Read, Seek, SeekFrom, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use sha2::{Digest, Sha256};

use crate::{
    Hash,
    log::{LockedFile, open_directory, private_file_options, private_regular, same_inode},
    scan::{MAX_REPLY_BYTES, MAX_REQUEST_BYTES, Receipt, contains_capture},
};

const MAGIC: &[u8] = b"PTLC-NOM-RPC-EXCHANGE-v1\0";
const HEADER: usize = MAGIC.len() + 5 * 32 + 2 * 4;
const MAX_EXCHANGE: usize = HEADER + MAX_REQUEST_BYTES + MAX_REPLY_BYTES;

pub struct StoredExchange {
    pub receipt: Receipt,
    pub request: Vec<u8>,
    pub reply: Vec<u8>,
}

/// SHA-256 and size of an exact retained file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileFingerprint {
    pub sha256: Hash,
    pub bytes: usize,
}

impl FileFingerprint {
    pub(crate) fn of(bytes: &[u8]) -> Self {
        Self {
            sha256: Sha256::digest(bytes).into(),
            bytes: bytes.len(),
        }
    }
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid retained RPC exchange")
}

fn check_exchange(receipt: &Receipt, request: &[u8], reply: &[u8]) -> io::Result<()> {
    if request.len() > MAX_REQUEST_BYTES
        || reply.len() > MAX_REPLY_BYTES
        || receipt.source_id == [0; 32]
        || <Hash>::from(Sha256::digest(request)) != receipt.request_digest
        || <Hash>::from(Sha256::digest(reply)) != receipt.reply_digest
    {
        return Err(invalid());
    }
    contains_capture(receipt, request, reply)
}

fn encode(receipt: &Receipt, request: &[u8], reply: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(HEADER + request.len() + reply.len());
    bytes.extend(MAGIC);
    bytes.extend(receipt.source_id);
    bytes.extend(receipt.request_digest);
    bytes.extend(receipt.reply_digest);
    bytes.extend(receipt.capture_digest);
    bytes.extend(receipt.block_hash);
    bytes.extend((request.len() as u32).to_be_bytes());
    bytes.extend((reply.len() as u32).to_be_bytes());
    bytes.extend(request);
    bytes.extend(reply);
    bytes
}

fn field<const N: usize>(bytes: &[u8]) -> io::Result<[u8; N]> {
    bytes.try_into().map_err(|_| invalid())
}

fn decode(bytes: &[u8], selected: &Hash) -> io::Result<StoredExchange> {
    let bytes = bytes.strip_prefix(MAGIC).ok_or_else(invalid)?;
    let (header, payload) = bytes
        .split_at_checked(HEADER - MAGIC.len())
        .ok_or_else(invalid)?;
    let receipt = Receipt {
        source_id: field(&header[..32])?,
        request_digest: field(&header[32..64])?,
        reply_digest: field(&header[64..96])?,
        capture_digest: field(&header[96..128])?,
        block_hash: field(&header[128..160])?,
    };
    let request_size = u32::from_be_bytes(field(&header[160..164])?) as usize;
    let reply_size = u32::from_be_bytes(field(&header[164..168])?) as usize;
    let (request, reply) = payload.split_at_checked(request_size).ok_or_else(invalid)?;
    if reply.len() != reply_size || &receipt.digest() != selected {
        return Err(invalid());
    }
    check_exchange(&receipt, request, reply)?;
    Ok(StoredExchange {
        receipt,
        request: request.to_vec(),
        reply: reply.to_vec(),
    })
}

/// Retains one immutable file per matched exchange digest.
pub struct ExchangeArchive {
    directory: PrivateDirectory,
}

pub(crate) struct PrivateDirectory {
    path: PathBuf,
    directory: File,
}

impl PrivateDirectory {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let path: PathBuf = path.components().collect();
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.is_dir() || metadata.mode() & 0o077 != 0 {
            return Err(invalid());
        }
        let directory = open_directory(&path)?;
        if !same_inode(&metadata, &directory.metadata()?) {
            return Err(invalid());
        }
        Ok(Self { path, directory })
    }

    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    pub(crate) fn digest_path(&self, digest: &Hash, extension: &str) -> PathBuf {
        let name: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        self.path(&format!("{name}.{extension}"))
    }

    fn check_directory(&self) -> io::Result<()> {
        let directory = fs::symlink_metadata(&self.path)?;
        if !directory.is_dir()
            || directory.mode() & 0o077 != 0
            || !same_inode(&directory, &self.directory.metadata()?)
        {
            return Err(invalid());
        }
        Ok(())
    }

    pub(crate) fn check_file(&self, path: &Path, file: &LockedFile) -> io::Result<()> {
        self.check_directory()?;
        let metadata = fs::symlink_metadata(path)?;
        if !private_regular(&metadata) || !same_inode(&metadata, &file.metadata()?) {
            return Err(invalid());
        }
        Ok(())
    }

    pub(crate) fn open_file(&self, path: &Path, create: bool) -> io::Result<LockedFile> {
        self.check_directory()?;
        if !create && !private_regular(&fs::symlink_metadata(path)?) {
            return Err(invalid());
        }
        let file = private_file_options()
            .write(true)
            .create_new(create)
            .open(path)?;
        self.lock_opened(path, file, false)
    }

    pub(crate) fn open_read(&self, path: &Path) -> io::Result<LockedFile> {
        self.check_directory()?;
        if !private_regular(&fs::symlink_metadata(path)?) {
            return Err(invalid());
        }
        self.lock_opened(path, private_file_options().open(path)?, true)
    }

    fn lock_opened(&self, path: &Path, file: File, shared: bool) -> io::Result<LockedFile> {
        let file = match LockedFile::try_acquire(file, shared) {
            Ok(file) => file,
            Err(TryLockError::WouldBlock) => {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "RPC exchange is being retained",
                ));
            }
            Err(TryLockError::Error(error)) => return Err(error),
        };
        self.check_file(path, &file)?;
        Ok(file)
    }

    pub(crate) fn read_file(
        &self,
        path: &Path,
        file: &LockedFile,
        maximum: usize,
    ) -> io::Result<Vec<u8>> {
        let mut reader = &**file;
        let mut bytes = Vec::new();
        reader.seek(SeekFrom::Start(0))?;
        reader.take((maximum + 1) as u64).read_to_end(&mut bytes)?;
        if bytes.len() > maximum || file.metadata()?.len() != bytes.len() as u64 {
            return Err(invalid());
        }
        self.check_file(path, file)?;
        Ok(bytes)
    }

    pub(crate) fn sync(&self) -> io::Result<()> {
        self.directory.sync_all()
    }

    pub(crate) fn retain(&self, path: &Path, bytes: &[u8], maximum: usize) -> io::Result<()> {
        if bytes.len() > maximum {
            return Err(invalid());
        }
        let file = match self.open_file(path, true) {
            Ok(mut file) => {
                file.write_all(bytes)?;
                file
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let file = self.open_file(path, false)?;
                if self.read_file(path, &file, maximum)? != bytes {
                    return Err(invalid());
                }
                file
            }
            Err(error) => return Err(error),
        };
        file.sync_all()?;
        self.sync()?;
        if self.read_file(path, &file, maximum)? != bytes {
            return Err(invalid());
        }
        Ok(())
    }
}

impl ExchangeArchive {
    /// Open an existing private local directory provisioned by the caller.
    pub fn open(path: &Path) -> io::Result<Self> {
        Ok(Self {
            directory: PrivateDirectory::open(path)?,
        })
    }

    /// Recover and verify both exact messages referenced by a journal receipt.
    pub fn load(&self, digest: &Hash) -> io::Result<StoredExchange> {
        decode(&self.read(digest)?, digest)
    }

    /// Identify the exact archive container after validating the selected exchange.
    pub fn fingerprint(&self, digest: &Hash) -> io::Result<FileFingerprint> {
        let bytes = self.read(digest)?;
        decode(&bytes, digest)?;
        Ok(FileFingerprint::of(&bytes))
    }

    fn read(&self, digest: &Hash) -> io::Result<Vec<u8>> {
        let path = self.directory.digest_path(digest, "nrpc");
        let file = self.directory.open_read(&path)?;
        self.directory.read_file(&path, &file, MAX_EXCHANGE)
    }

    /// Sync a new exchange or confirm an existing exact match without replacement.
    pub fn retain(&self, receipt: &Receipt, request: &[u8], reply: &[u8]) -> io::Result<()> {
        check_exchange(receipt, request, reply)?;
        let bytes = encode(receipt, request, reply);
        let path = self.directory.digest_path(&receipt.digest(), "nrpc");
        self.directory.retain(&path, &bytes, MAX_EXCHANGE)
    }
}
