//! MVP key custody: one file of secrets per session directory.
//!
//! `keys-v1.json` holds the NoM account seed, the Ed25519 identity seed that
//! signs peer messages, the BIP340 lock key for the leg this role funds, the
//! Bitcoin key for the v1b output's leaves and, for Alice, the adaptor secret
//! `t`. It may also name the P2TR output key that receives this role's
//! bitcoin in v1b. The file is created with mode 0600 in a
//! private directory and read back into zeroizing buffers.
//!
//! A sealed keystore, `keys-sealed-v1.json`, holds the same document
//! encrypted at rest. A key derived from a passphrase with Argon2id, at the
//! second recommended costs of RFC 9106 (64 MiB, three passes, four lanes),
//! encrypts it with XChaCha20-Poly1305 under a random nonce. The role, the
//! costs and the salt are authenticated with it. A directory holds one
//! keystore or the other. Neither is hardware or wallet custody.

use std::{
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

use argon2::{Algorithm, Argon2, Block, Params, Version};
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use ptlc_crypto_core::{CompletionSecret, signing::SigningKey};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    files::open_directory,
    nom::{Address, block::Account},
    peer::call::Line,
    session::{
        Role,
        agreement::BitcoinNetwork,
        wire::{hex, hex_option},
    },
};

const NAME: &str = "keys-v1.json";
const SEALED: &str = "keys-sealed-v1.json";
const MAX_FILE: u64 = 4096;
/// The shortest passphrase a new sealed keystore accepts.
pub const MIN_PASSPHRASE: usize = 12;
/// The largest passphrase file read.
const MAX_PASSPHRASE_FILE: usize = 1024;
/// The largest account seed file: 64 digits and some whitespace.
const MAX_SEED_FILE: usize = 256;

#[derive(Debug)]
pub enum KeystoreError {
    /// The directory or file is not private to its owner, or the file is
    /// malformed.
    Invalid,
    /// A secret is not a valid key.
    Key,
    /// The keystore is sealed: open it with its passphrase.
    Sealed,
    /// A passphrase was given, but the keystore is not sealed.
    NotSealed,
    /// The passphrase is wrong, or the sealed keystore was changed. Also a
    /// new passphrase shorter than [`MIN_PASSPHRASE`].
    Passphrase,
    Storage(io::Error),
}

impl fmt::Display for KeystoreError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid => out.write_str(
                "it is malformed, or it or its directory is not private to the user who runs this",
            ),
            Self::Key => out.write_str("a secret in it is not a valid key"),
            Self::Sealed => out.write_str("it is sealed with a passphrase"),
            Self::NotSealed => out.write_str("it is not sealed, and takes no passphrase"),
            Self::Passphrase => write!(
                out,
                "the passphrase does not open it, or has fewer than {MIN_PASSPHRASE} bytes"
            ),
            Self::Storage(error) => write!(out, "{error}"),
        }
    }
}

impl From<io::Error> for KeystoreError {
    fn from(error: io::Error) -> Self {
        Self::Storage(error)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFile {
    version: u8,
    role: Role,
    #[serde(with = "secret_hex")]
    account_seed: [u8; 32],
    #[serde(with = "secret_hex")]
    identity_seed: [u8; 32],
    #[serde(with = "secret_hex")]
    lock_secret: [u8; 32],
    #[serde(with = "secret_hex::option")]
    adaptor_secret: Option<[u8; 32]>,
    #[serde(with = "secret_hex")]
    bitcoin_secret: [u8; 32],
    /// Public: the P2TR output key for this role's bitcoin.
    #[serde(with = "hex_option")]
    bitcoin_output_key: Option<[u8; 32]>,
    /// Public: the network of the address that named the output key.
    #[serde(default, skip_serializing_if = "BitcoinNetwork::is_regtest")]
    bitcoin_network: BitcoinNetwork,
}

/// Hexadecimal for the secrets of a key document, without a copy on the
/// heap. A secret is encoded into a stack buffer that is wiped, and decoded
/// from the text that serde_json borrows from the document's own buffer, so
/// a document that needs unescaping is refused. The document buffers
/// themselves are `Zeroizing`.
mod secret_hex {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};
    use zeroize::Zeroizing;

    const DIGITS: &[u8; 16] = b"0123456789abcdef";

    fn nibble(digit: u8) -> Option<u8> {
        match digit {
            b'0'..=b'9' => Some(digit - b'0'),
            b'a'..=b'f' => Some(digit - b'a' + 10),
            _ => None,
        }
    }

    pub(super) fn serialize<S: Serializer>(
        secret: &[u8; 32],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let mut text = Zeroizing::new([0u8; 64]);
        for (index, byte) in secret.iter().enumerate() {
            text[2 * index] = DIGITS[usize::from(byte >> 4)];
            text[2 * index + 1] = DIGITS[usize::from(byte & 15)];
        }
        let text = std::str::from_utf8(text.as_slice()).map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(text)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<[u8; 32], D::Error> {
        let text = <&'de str>::deserialize(deserializer)?;
        decode(text).ok_or_else(|| D::Error::custom("invalid secret"))
    }

    fn decode(text: &str) -> Option<[u8; 32]> {
        let digits = text.as_bytes();
        if digits.len() != 64 {
            return None;
        }
        let mut secret = [0; 32];
        for (index, byte) in secret.iter_mut().enumerate() {
            *byte = nibble(digits[2 * index])? << 4 | nibble(digits[2 * index + 1])?;
        }
        Some(secret)
    }

    pub(super) mod option {
        use serde::{Deserialize, Deserializer, Serializer};

        pub(in super::super) fn serialize<S: Serializer>(
            secret: &Option<[u8; 32]>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            match secret {
                Some(secret) => super::serialize(secret, serializer),
                None => serializer.serialize_none(),
            }
        }

        pub(in super::super) fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<[u8; 32]>, D::Error> {
            match Option::<&'de str>::deserialize(deserializer)? {
                Some(text) => super::decode(text)
                    .map(Some)
                    .ok_or_else(|| serde::de::Error::custom("invalid secret")),
                None => Ok(None),
            }
        }
    }
}

impl Drop for KeyFile {
    fn drop(&mut self) {
        self.account_seed.zeroize();
        self.identity_seed.zeroize();
        self.lock_secret.zeroize();
        self.bitcoin_secret.zeroize();
        if let Some(secret) = &mut self.adaptor_secret {
            secret.zeroize();
        }
    }
}

/// The Argon2id costs and salt of a sealed keystore.
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kdf {
    memory_kib: u32,
    passes: u32,
    lanes: u32,
    #[serde(with = "hex")]
    salt: [u8; 16],
}

impl Kdf {
    /// RFC 9106, section 4, the second recommended option.
    const RECOMMENDED: (u32, u32, u32) = (65_536, 3, 4);

    /// A version 1 sealed keystore names exactly the costs `keygen` writes,
    /// so a changed file cannot make opening it cost more.
    fn pinned(&self) -> bool {
        (self.memory_kib, self.passes, self.lanes) == Self::RECOMMENDED
    }

    /// The bytes the ciphertext authenticates besides the document.
    fn header(&self, role: Role) -> Vec<u8> {
        let mut bytes = b"Zenon/PTLC/swap/keystore/v1\0".to_vec();
        bytes.push(match role {
            Role::Alice => 0,
            Role::Bob => 1,
        });
        for cost in [self.memory_kib, self.passes, self.lanes] {
            bytes.extend(cost.to_be_bytes());
        }
        bytes.extend(self.salt);
        bytes
    }

    fn key(&self, passphrase: &[u8]) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
        if !self.pinned() {
            return Err(KeystoreError::Invalid);
        }
        let params = Params::new(self.memory_kib, self.passes, self.lanes, Some(32))
            .map_err(|_| KeystoreError::Invalid)?;
        // The working memory is wiped when it is dropped: the key could be
        // recomputed from its last blocks.
        let mut memory = Zeroizing::new(vec![Block::default(); params.block_count()]);
        let mut key = Zeroizing::new([0; 32]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into_with_memory(
                passphrase,
                &self.salt,
                key.as_mut(),
                memory.as_mut_slice(),
            )
            .map_err(|_| KeystoreError::Invalid)?;
        Ok(key)
    }
}

/// A sealed keystore as stored.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedFile {
    version: u8,
    role: Role,
    kdf: Kdf,
    #[serde(with = "hex")]
    nonce: [u8; 24],
    #[serde(with = "hex")]
    ciphertext: Vec<u8>,
}

fn seal(file: &KeyFile, passphrase: &[u8]) -> Result<Vec<u8>, KeystoreError> {
    let (memory_kib, passes, lanes) = Kdf::RECOMMENDED;
    let mut salt = [0; 16];
    salt.copy_from_slice(&random()?[..16]);
    let kdf = Kdf {
        memory_kib,
        passes,
        lanes,
        salt,
    };
    let mut nonce = [0; 24];
    nonce.copy_from_slice(&random()?[..24]);
    let key = kdf.key(passphrase)?;
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| KeystoreError::Key)?;
    let document = document(file)?;
    let header = kdf.header(file.role);
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &document,
                aad: &header,
            },
        )
        .map_err(|_| KeystoreError::Key)?;
    serde_json::to_vec(&SealedFile {
        version: 1,
        role: file.role,
        kdf,
        nonce,
        ciphertext,
    })
    .map_err(|_| KeystoreError::Invalid)
}

/// The key document, written into a buffer large enough that it never
/// moves, so no partial copy is left behind unwiped.
fn document(file: &KeyFile) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_FILE as usize));
    serde_json::to_writer(&mut *bytes, file).map_err(|_| KeystoreError::Invalid)?;
    Ok(bytes)
}

/// The first line of the passphrase file at `path`, without its line
/// ending. The file is checked as by [`read_secret`], and read up to 1,024
/// bytes into a buffer that is wiped.
pub fn read_passphrase(path: &Path) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
    let bytes = read_secret(path, MAX_PASSPHRASE_FILE, false)?;
    let mut end = bytes
        .iter()
        .position(|byte| *byte == b'\n')
        .unwrap_or(bytes.len());
    if end > 0 && bytes[end - 1] == b'\r' {
        end -= 1;
    }
    Ok(Zeroizing::new(bytes[..end].to_vec()))
}

/// The account seed in the file at `path`: 64 hexadecimal digits, with
/// whitespace around them. The file is checked as by [`read_secret`], and
/// the seed is held only in buffers that are wiped.
pub fn read_seed(path: &Path) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
    let bytes = read_secret(path, MAX_SEED_FILE, false)?;
    let text = bytes.trim_ascii();
    if text.len() != 64 {
        return Err(KeystoreError::Invalid);
    }
    let digit = |byte: u8| -> Result<u8, KeystoreError> {
        match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            b'A'..=b'F' => Ok(byte - b'A' + 10),
            _ => Err(KeystoreError::Invalid),
        }
    };
    let mut seed = Zeroizing::new([0; 32]);
    let (pairs, _) = text.as_chunks::<2>();
    for (byte, [high, low]) in seed.iter_mut().zip(pairs) {
        *byte = (digit(*high)? << 4) | digit(*low)?;
    }
    Ok(seed)
}

fn unseal(bytes: &[u8], passphrase: &[u8]) -> Result<KeyFile, KeystoreError> {
    let sealed: SealedFile = serde_json::from_slice(bytes).map_err(|_| KeystoreError::Invalid)?;
    if sealed.version != 1 {
        return Err(KeystoreError::Invalid);
    }
    let key = sealed.kdf.key(passphrase)?;
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| KeystoreError::Key)?;
    let header = sealed.kdf.header(sealed.role);
    let document = Zeroizing::new(
        cipher
            .decrypt(
                &XNonce::from(sealed.nonce),
                Payload {
                    msg: &sealed.ciphertext,
                    aad: &header,
                },
            )
            .map_err(|_| KeystoreError::Passphrase)?,
    );
    let file = key_file(&document)?;
    if file.role != sealed.role {
        return Err(KeystoreError::Invalid);
    }
    Ok(file)
}

/// The public half of a keystore, which a party gives its peer before an
/// offer.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Card {
    pub role: Role,
    #[serde(with = "hex")]
    pub identity: [u8; 32],
    #[serde(with = "hex")]
    pub account: Address,
    /// The BIP340 lock key of the leg this role funds.
    #[serde(with = "hex")]
    pub lock_key: [u8; 32],
    /// Alice's adaptor point `T`.
    #[serde(with = "hex_option")]
    pub adaptor: Option<[u8; 33]>,
    /// The x-only key of this role in the v1b Bitcoin output.
    #[serde(with = "hex")]
    pub bitcoin_key: [u8; 32],
    /// The P2TR output key that receives this role's bitcoin in v1b.
    #[serde(with = "hex_option")]
    pub bitcoin_output_key: Option<[u8; 32]>,
    /// The network of the address that named the output key; regtest when
    /// absent.
    #[serde(default, skip_serializing_if = "BitcoinNetwork::is_regtest")]
    pub bitcoin_network: BitcoinNetwork,
}

/// Where a party's v1b claim or refund pays: the P2TR output key of an
/// address, and the network the address is for. The same key is an address
/// on every network, so the network is kept to refuse a swap on another.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BitcoinOutput {
    pub network: BitcoinNetwork,
    pub key: [u8; 32],
}

impl Card {
    /// Where this role's v1b claim or refund pays, if the card says.
    pub fn bitcoin_output(&self) -> Option<BitcoinOutput> {
        self.bitcoin_output_key.map(|key| BitcoinOutput {
            network: self.bitcoin_network,
            key,
        })
    }
}

pub struct Keystore {
    role: Role,
    account: Account,
    identity: ed25519_dalek::SigningKey,
    lock: SigningKey,
    lock_secret: Zeroizing<[u8; 32]>,
    adaptor_secret: Option<Zeroizing<[u8; 32]>>,
    bitcoin: SigningKey,
    bitcoin_secret: Zeroizing<[u8; 32]>,
    bitcoin_output: Option<BitcoinOutput>,
}

/// Fill a buffer from the operating system's random source.
pub fn random() -> io::Result<[u8; 32]> {
    #[cfg(test)]
    if let Some(bytes) = crate::simulated::random() {
        return Ok(bytes);
    }
    let mut bytes = [0; 32];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn private_directory(directory: &Path) -> Result<(), KeystoreError> {
    let info = fs::symlink_metadata(directory)?;
    if !info.is_dir() || info.mode() & 0o077 != 0 {
        return Err(KeystoreError::Invalid);
    }
    Ok(())
}

/// A private regular file with one name, of at most `MAX_FILE` bytes,
/// read into a buffer that is wiped.
fn read_private(path: &Path) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
    read_secret(path, MAX_FILE as usize, true)
}

/// The file at `path`, of at most `max` bytes, read into a buffer that is
/// wiped. It is opened without following a symbolic link and without
/// blocking on a FIFO. The checks apply to the file opened, not to the
/// path: a regular file only its owner can read and, with `one_name`, with
/// no other hard link to it.
fn read_secret(
    path: &Path,
    max: usize,
    one_name: bool,
) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let info = file.metadata()?;
    if !info.is_file()
        || info.mode() & 0o077 != 0
        || (one_name && info.nlink() != 1)
        || info.len() > max as u64
    {
        return Err(KeystoreError::Invalid);
    }
    // One allocation that never grows, wiped when dropped: a growing buffer
    // would leave copies behind.
    let mut buffer = Zeroizing::new(vec![0; max + 1]);
    let mut filled = 0;
    loop {
        let read = file.read(&mut buffer[filled..])?;
        if read == 0 {
            break;
        }
        filled += read;
        if filled > max {
            return Err(KeystoreError::Invalid);
        }
    }
    Ok(Zeroizing::new(buffer[..filled].to_vec()))
}

/// Parse a key document. The engine writes no escapes, and serde_json
/// would copy an escaped secret into buffers that are not wiped, so a
/// document with a backslash is refused unread.
fn key_file(document: &[u8]) -> Result<KeyFile, KeystoreError> {
    if document.contains(&b'\\') {
        return Err(KeystoreError::Invalid);
    }
    serde_json::from_slice(document).map_err(|_| KeystoreError::Invalid)
}

fn scalar() -> io::Result<[u8; 32]> {
    loop {
        let candidate = random()?;
        if SecretKey::from_slice(&candidate).is_ok() {
            return Ok(candidate);
        }
    }
}

impl Keystore {
    /// Create the keystore of a new session with fresh identity, lock and
    /// adaptor secrets and the given NoM account seed.
    pub fn generate(
        directory: &Path,
        role: Role,
        account_seed: &[u8; 32],
        bitcoin_output: Option<BitcoinOutput>,
    ) -> Result<Self, KeystoreError> {
        Self::create(directory, role, account_seed, bitcoin_output, None)
    }

    /// As [`Keystore::generate`], sealed with `passphrase`, which must have
    /// at least [`MIN_PASSPHRASE`] bytes.
    pub fn generate_sealed(
        directory: &Path,
        role: Role,
        account_seed: &[u8; 32],
        bitcoin_output: Option<BitcoinOutput>,
        passphrase: &[u8],
    ) -> Result<Self, KeystoreError> {
        if passphrase.len() < MIN_PASSPHRASE {
            return Err(KeystoreError::Passphrase);
        }
        Self::create(
            directory,
            role,
            account_seed,
            bitcoin_output,
            Some(passphrase),
        )
    }

    fn create(
        directory: &Path,
        role: Role,
        account_seed: &[u8; 32],
        bitcoin_output: Option<BitcoinOutput>,
        passphrase: Option<&[u8]>,
    ) -> Result<Self, KeystoreError> {
        private_directory(directory)?;
        // A directory holds one keystore.
        for name in [NAME, SEALED] {
            match fs::symlink_metadata(directory.join(name)) {
                Ok(_) => return Err(KeystoreError::Storage(io::ErrorKind::AlreadyExists.into())),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(KeystoreError::Storage(error)),
            }
        }
        let file = KeyFile {
            version: 1,
            role,
            account_seed: *account_seed,
            identity_seed: random()?,
            lock_secret: scalar()?,
            adaptor_secret: match role {
                Role::Alice => Some(scalar()?),
                Role::Bob => None,
            },
            bitcoin_secret: scalar()?,
            bitcoin_output_key: bitcoin_output.map(|output| output.key),
            bitcoin_network: bitcoin_output
                .map(|output| output.network)
                .unwrap_or_default(),
        };
        let (name, bytes) = match passphrase {
            Some(passphrase) => (SEALED, Zeroizing::new(seal(&file, passphrase)?)),
            None => (NAME, document(&file)?),
        };
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(directory.join(name))?;
        output.write_all(&bytes)?;
        output.sync_all()?;
        open_directory(directory)?.sync_all()?;
        Self::from_file(&file)
    }

    /// Open the keystore of a session. A sealed one needs
    /// [`Keystore::open_sealed`].
    pub fn open(directory: &Path) -> Result<Self, KeystoreError> {
        private_directory(directory)?;
        if Self::is_sealed(directory) {
            return Err(KeystoreError::Sealed);
        }
        let bytes = read_private(&directory.join(NAME))?;
        Self::checked(&key_file(&bytes)?)
    }

    /// Whether the keys in the directory need a passphrase.
    pub fn is_sealed(directory: &Path) -> bool {
        fs::symlink_metadata(directory.join(SEALED)).is_ok()
    }

    /// Open a sealed keystore with its passphrase.
    pub fn open_sealed(directory: &Path, passphrase: &[u8]) -> Result<Self, KeystoreError> {
        private_directory(directory)?;
        if !Self::is_sealed(directory) && fs::symlink_metadata(directory.join(NAME)).is_ok() {
            return Err(KeystoreError::NotSealed);
        }
        let bytes = read_private(&directory.join(SEALED))?;
        Self::checked(&unseal(&bytes, passphrase)?)
    }

    fn checked(file: &KeyFile) -> Result<Self, KeystoreError> {
        if file.version != 1 || file.adaptor_secret.is_some() != (file.role == Role::Alice) {
            return Err(KeystoreError::Invalid);
        }
        Self::from_file(file)
    }

    fn from_file(file: &KeyFile) -> Result<Self, KeystoreError> {
        // Each conversion wipes the copy it is given.
        let lock = SigningKey::from_mut_bytes(&mut file.lock_secret.clone())
            .map_err(|_| KeystoreError::Key)?;
        if let Some(secret) = &file.adaptor_secret {
            SecretKey::from_slice(secret).map_err(|_| KeystoreError::Key)?;
        }
        let bitcoin = SigningKey::from_mut_bytes(&mut file.bitcoin_secret.clone())
            .map_err(|_| KeystoreError::Key)?;
        if let Some(key) = file.bitcoin_output_key {
            ptlc_crypto_core::VerificationKey::from_bytes(key).map_err(|_| KeystoreError::Key)?;
        }
        Ok(Self {
            role: file.role,
            account: Account::from_seed(&mut file.account_seed.clone()),
            identity: ed25519_dalek::SigningKey::from_bytes(&file.identity_seed),
            lock,
            lock_secret: Zeroizing::new(file.lock_secret),
            adaptor_secret: file.adaptor_secret.map(Zeroizing::new),
            bitcoin,
            bitcoin_secret: Zeroizing::new(file.bitcoin_secret),
            bitcoin_output: file.bitcoin_output_key.map(|key| BitcoinOutput {
                network: file.bitcoin_network,
                key,
            }),
        })
    }

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn account(&self) -> &Account {
        &self.account
    }

    pub fn identity(&self) -> &ed25519_dalek::SigningKey {
        &self.identity
    }

    /// The line with the peer that has this identity.
    pub fn line(&self, peer: [u8; 32]) -> Line {
        Line {
            own: self.identity.clone(),
            peer,
        }
    }

    /// The key on the card from which the lock of this role's v1a entry is made.
    pub fn lock(&self) -> &SigningKey {
        &self.lock
    }

    /// The secret of [`Keystore::lock`], for the key of the entry's lock.
    pub fn lock_secret(&self) -> &[u8; 32] {
        &self.lock_secret
    }

    /// The adaptor secret `t` as a completion witness: Alice only.
    pub fn adaptor_secret(&self) -> Option<CompletionSecret> {
        let secret = self.adaptor_secret.as_ref()?;
        CompletionSecret::from_mut_bytes(&mut Zeroizing::new(**secret)).ok()
    }

    /// Alice's adaptor point `T = tG`.
    pub fn adaptor(&self) -> Option<[u8; 33]> {
        let secret = SecretKey::from_slice(self.adaptor_secret.as_deref()?).ok()?;
        Some(PublicKey::from_secret_key(&Secp256k1::signing_only(), &secret).serialize())
    }

    pub fn card(&self) -> Card {
        Card {
            role: self.role,
            identity: self.identity.verifying_key().to_bytes(),
            account: self.account.address(),
            lock_key: self.lock.verification_key().to_bytes(),
            adaptor: self.adaptor(),
            bitcoin_key: self.bitcoin.verification_key().to_bytes(),
            bitcoin_output_key: self.bitcoin_output.map(|output| output.key),
            bitcoin_network: self
                .bitcoin_output
                .map(|output| output.network)
                .unwrap_or_default(),
        }
    }

    /// The v1b Bitcoin key, for adaptor pre-signatures.
    pub fn bitcoin(&self) -> &SigningKey {
        &self.bitcoin
    }

    /// The v1b Bitcoin secret, for plain BIP340 signatures.
    pub fn bitcoin_secret(&self) -> &[u8; 32] {
        &self.bitcoin_secret
    }

    /// The P2TR output that receives this party's v1b claim or refund, from
    /// `keygen --bitcoin-address`.
    pub fn bitcoin_output(&self) -> Option<BitcoinOutput> {
        self.bitcoin_output
    }

    /// The adaptor secret `t` itself, which a `PointTypeSecp256k1Point`
    /// Unlock publishes: Alice only.
    pub fn adaptor_scalar(&self) -> Option<Zeroizing<[u8; 32]>> {
        self.adaptor_secret.clone()
    }
}
