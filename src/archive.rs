//! Private content-addressed retention of a matched NoM RPC exchange.

use std::{
    fs::{self, File, OpenOptions, TryLockError},
    io::{self, Read, Seek, SeekFrom, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use sha2::{Digest, Sha256};

use crate::{Hash, log::{private_regular, same_inode}, scan::{MAX_REPLY_BYTES, MAX_REQUEST_BYTES, Receipt, contains_capture}};

const MAGIC: &[u8] = b"PTLC-NOM-RPC-EXCHANGE-v1\0";
const HEADER: usize = MAGIC.len() + 5 * 32 + 2 * 4;
const MAX_EXCHANGE: usize = HEADER + MAX_REQUEST_BYTES + MAX_REPLY_BYTES;

pub struct StoredExchange {
    pub receipt: Receipt,
    pub request: Vec<u8>,
    pub reply: Vec<u8>,
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid retained RPC exchange")
}

fn check_exchange(receipt: &Receipt, request: &[u8], reply: &[u8]) -> io::Result<()> {
    if request.len() > MAX_REQUEST_BYTES || reply.len() > MAX_REPLY_BYTES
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
    let (header, payload) = bytes.split_at_checked(HEADER - MAGIC.len()).ok_or_else(invalid)?;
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
    Ok(StoredExchange { receipt, request: request.to_vec(), reply: reply.to_vec() })
}

/// Retains one immutable file per matched exchange digest.
pub struct ExchangeArchive {
    path: PathBuf,
    directory: File,
}

impl ExchangeArchive {
    /// Open an existing private local directory provisioned by the caller.
    pub fn open(path: &Path) -> io::Result<Self> {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_dir() || metadata.mode() & 0o077 != 0 {
            return Err(invalid());
        }
        let directory = File::open(path)?;
        if !same_inode(&metadata, &directory.metadata()?) {
            return Err(invalid());
        }
        Ok(Self { path: path.to_owned(), directory })
    }

    fn file_path(&self, digest: &Hash) -> PathBuf {
        let name: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        self.path.join(name + ".nrpc")
    }

    fn check_directory(&self) -> io::Result<()> {
        let directory = fs::symlink_metadata(&self.path)?;
        if !directory.is_dir() || directory.mode() & 0o077 != 0
            || !same_inode(&directory, &self.directory.metadata()?)
        {
            return Err(invalid());
        }
        Ok(())
    }

    fn check_file(&self, path: &Path, file: &File) -> io::Result<()> {
        self.check_directory()?;
        let metadata = fs::symlink_metadata(path)?;
        if !private_regular(&metadata) || !same_inode(&metadata, &file.metadata()?) {
            return Err(invalid());
        }
        Ok(())
    }

    fn open_file(&self, path: &Path, create: bool) -> io::Result<File> {
        self.check_directory()?;
        if !create && !private_regular(&fs::symlink_metadata(path)?) {
            return Err(invalid());
        }
        let file = OpenOptions::new().read(true).write(true).create_new(create).mode(0o600).open(path)?;
        match file.try_lock() {
            Ok(()) => (),
            Err(TryLockError::WouldBlock) => return Err(io::Error::new(io::ErrorKind::WouldBlock, "RPC exchange is being retained")),
            Err(TryLockError::Error(error)) => return Err(error),
        }
        self.check_file(path, &file)?;
        Ok(file)
    }

    fn read_file(&self, path: &Path, mut file: &File) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        file.seek(SeekFrom::Start(0))?;
        file.take((MAX_EXCHANGE + 1) as u64).read_to_end(&mut bytes)?;
        if bytes.len() > MAX_EXCHANGE || file.metadata()?.len() != bytes.len() as u64 {
            return Err(invalid());
        }
        self.check_file(path, file)?;
        Ok(bytes)
    }

    /// Recover and verify both exact messages referenced by a journal receipt.
    pub fn load(&self, digest: &Hash) -> io::Result<StoredExchange> {
        let path = self.file_path(digest);
        let file = self.open_file(&path, false)?;
        decode(&self.read_file(&path, &file)?, digest)
    }

    /// Sync a new exchange or confirm an existing exact match without replacement.
    pub fn retain(&self, receipt: &Receipt, request: &[u8], reply: &[u8]) -> io::Result<()> {
        check_exchange(receipt, request, reply)?;
        let bytes = encode(receipt, request, reply);
        let path = self.file_path(&receipt.digest());
        let file = match self.open_file(&path, true) {
            Ok(mut file) => {
                file.write_all(&bytes)?;
                file
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let file = self.open_file(&path, false)?;
                if self.read_file(&path, &file)? != bytes {
                    return Err(invalid());
                }
                file
            }
            Err(error) => return Err(error),
        };
        file.sync_all()?;
        self.directory.sync_all()?;
        if self.read_file(&path, &file)? != bytes {
            return Err(invalid());
        }
        Ok(())
    }
}
