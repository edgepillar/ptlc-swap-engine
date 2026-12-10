//! Call data for the embedded PTLC and plasma methods the engine sends.
//!
//! go-zenon packs embedded calls like the Ethereum contract ABI: a 4-byte
//! selector, one 32-byte head word per argument, then each dynamic `bytes`
//! value as a length word and right-padded data. The selector is the first
//! four bytes of the SHA3-256 digest of the method signature.

use super::{Address, Hash};

const WORD: usize = 32;

/// `Create(int64,uint8,bytes,address)`
pub const CREATE: [u8; 4] = [0x22, 0xce, 0xc8, 0xee];
/// `Unlock(hash,bytes)`
pub const UNLOCK: [u8; 4] = [0xd3, 0x37, 0x91, 0xd3];
/// `Reclaim(hash)`
pub const RECLAIM: [u8; 4] = [0x7e, 0x00, 0x3c, 0x8d];
/// `Fuse(address)` on the plasma contract.
pub const FUSE: [u8; 4] = [0x5a, 0xc9, 0x42, 0xe8];

/// PTLC point lock types. The values are the contract's `pointType` field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PointType {
    Ed25519 = 0,
    Bip340 = 1,
    Secp256k1Point = 2,
}

impl PointType {
    pub fn from_byte(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Ed25519),
            1 => Some(Self::Bip340),
            2 => Some(Self::Secp256k1Point),
            _ => None,
        }
    }

    /// Byte length of the point lock stored by Create.
    pub fn lock_len(self) -> usize {
        match self {
            Self::Ed25519 | Self::Bip340 => 32,
            Self::Secp256k1Point => 33,
        }
    }

    /// Byte length of the Unlock witness: a signature or a scalar.
    pub fn witness_len(self) -> usize {
        match self {
            Self::Ed25519 | Self::Bip340 => 64,
            Self::Secp256k1Point => 32,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AbiError {
    LockLength,
    WitnessLength,
}

fn uint_word(value: u64) -> [u8; WORD] {
    let mut word = [0; WORD];
    word[WORD - 8..].copy_from_slice(&value.to_be_bytes());
    word
}

/// Two's-complement 256-bit word, as go-zenon's `U256` packs an `int64`.
fn int_word(value: i64) -> [u8; WORD] {
    let mut word = [if value < 0 { 0xff } else { 0 }; WORD];
    word[WORD - 8..].copy_from_slice(&value.to_be_bytes());
    word
}

fn address_word(address: &Address) -> [u8; WORD] {
    let mut word = [0; WORD];
    word[WORD - address.len()..].copy_from_slice(address);
    word
}

fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&uint_word(bytes.len() as u64));
    out.extend_from_slice(bytes);
    out.resize(out.len() + (WORD - bytes.len() % WORD) % WORD, 0);
}

/// `Create(expirationTime, pointType, pointLock, destination)`.
pub fn create(
    expiration_time: i64,
    point_type: PointType,
    point_lock: &[u8],
    destination: &Address,
) -> Result<Vec<u8>, AbiError> {
    if point_lock.len() != point_type.lock_len() {
        return Err(AbiError::LockLength);
    }
    let mut out = CREATE.to_vec();
    out.extend_from_slice(&int_word(expiration_time));
    out.extend_from_slice(&uint_word(point_type as u64));
    out.extend_from_slice(&uint_word(4 * WORD as u64));
    out.extend_from_slice(&address_word(destination));
    push_bytes(&mut out, point_lock);
    Ok(out)
}

/// `Unlock(id, signature)`. The witness length follows the entry's type.
pub fn unlock(id: &Hash, point_type: PointType, witness: &[u8]) -> Result<Vec<u8>, AbiError> {
    if witness.len() != point_type.witness_len() {
        return Err(AbiError::WitnessLength);
    }
    let mut out = UNLOCK.to_vec();
    out.extend_from_slice(id);
    out.extend_from_slice(&uint_word(2 * WORD as u64));
    push_bytes(&mut out, witness);
    Ok(out)
}

/// `Reclaim(id)`, sent by the entry's creator after its expiry.
pub fn reclaim(id: &Hash) -> Vec<u8> {
    let mut out = RECLAIM.to_vec();
    out.extend_from_slice(id);
    out
}

/// `Fuse(address)`: fuse the attached QSR for the beneficiary's plasma.
pub fn fuse(beneficiary: &Address) -> Vec<u8> {
    let mut out = FUSE.to_vec();
    out.extend_from_slice(&address_word(beneficiary));
    out
}
