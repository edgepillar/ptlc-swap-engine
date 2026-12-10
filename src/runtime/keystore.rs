//! MVP key custody: one file of synthetic secrets per session directory.
//!
//! `keys-v1.json` holds the NoM account seed, the Ed25519 identity seed that
//! signs peer messages, the BIP340 lock key for the leg this role funds, the
//! Bitcoin key for the v1b output's leaves and, for Alice, the adaptor secret
//! `t`. It may also name the P2TR output key that receives this role's
//! bitcoin in v1b. The file is created with mode 0600 in a
//! private directory and read back into zeroizing buffers. This is not
//! production custody.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use ptlc_crypto_core::{CompletionSecret, signing::SigningKey};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    nom::{Address, block::Account},
    session::{
        Role,
        wire::{hex, hex_option},
    },
};

const NAME: &str = "keys-v1.json";
const MAX_FILE: u64 = 4096;

#[derive(Debug)]
pub enum KeystoreError {
    /// The directory or file is not private to its owner, or the file is
    /// malformed.
    Invalid,
    /// A secret is not a valid key.
    Key,
    Storage(io::Error),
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
    #[serde(with = "hex")]
    account_seed: [u8; 32],
    #[serde(with = "hex")]
    identity_seed: [u8; 32],
    #[serde(with = "hex")]
    lock_secret: [u8; 32],
    #[serde(with = "hex_option")]
    adaptor_secret: Option<[u8; 32]>,
    #[serde(with = "hex")]
    bitcoin_secret: [u8; 32],
    /// Public: the P2TR output key for this role's bitcoin.
    #[serde(with = "hex_option")]
    bitcoin_output_key: Option<[u8; 32]>,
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
}

pub struct Keystore {
    role: Role,
    account: Account,
    identity: ed25519_dalek::SigningKey,
    lock: SigningKey,
    adaptor_secret: Option<Zeroizing<[u8; 32]>>,
    bitcoin: SigningKey,
    bitcoin_secret: Zeroizing<[u8; 32]>,
    bitcoin_output_key: Option<[u8; 32]>,
}

/// Fill a buffer from the operating system's random source.
pub fn random() -> io::Result<[u8; 32]> {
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
        bitcoin_output_key: Option<[u8; 32]>,
    ) -> Result<Self, KeystoreError> {
        private_directory(directory)?;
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
            bitcoin_output_key,
        };
        let bytes = Zeroizing::new(serde_json::to_vec(&file).map_err(|_| KeystoreError::Invalid)?);
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(directory.join(NAME))?;
        output.write_all(&bytes)?;
        output.sync_all()?;
        File::open(directory)?.sync_all()?;
        Self::from_file(&file)
    }

    pub fn open(directory: &Path) -> Result<Self, KeystoreError> {
        private_directory(directory)?;
        let path = directory.join(NAME);
        let info = fs::symlink_metadata(&path)?;
        if !info.is_file() || info.mode() & 0o077 != 0 || info.nlink() != 1 {
            return Err(KeystoreError::Invalid);
        }
        let mut bytes = Zeroizing::new(Vec::new());
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)?
            .take(MAX_FILE + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_FILE {
            return Err(KeystoreError::Invalid);
        }
        let file: KeyFile = serde_json::from_slice(&bytes).map_err(|_| KeystoreError::Invalid)?;
        if file.version != 1 || file.adaptor_secret.is_some() != (file.role == Role::Alice) {
            return Err(KeystoreError::Invalid);
        }
        Self::from_file(&file)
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
            adaptor_secret: file.adaptor_secret.map(Zeroizing::new),
            bitcoin,
            bitcoin_secret: Zeroizing::new(file.bitcoin_secret),
            bitcoin_output_key: file.bitcoin_output_key,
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

    pub fn lock(&self) -> &SigningKey {
        &self.lock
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
            bitcoin_output_key: self.bitcoin_output_key,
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

    /// The adaptor secret `t` itself, which a `PointTypeSecp256k1Point`
    /// Unlock publishes: Alice only.
    pub fn adaptor_scalar(&self) -> Option<Zeroizing<[u8; 32]>> {
        self.adaptor_secret.clone()
    }
}
