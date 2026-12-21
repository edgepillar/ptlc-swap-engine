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
/// `ProxyUnlock(hash,address,bytes)`: anyone may send it, and the contract
/// pays the destination it names.
pub const PROXY_UNLOCK: [u8; 4] = [0x8b, 0xff, 0xc2, 0x16];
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

/// `ProxyUnlock(id, destination, signature)`. Any account may send it; the
/// witness must be the one for `destination`, which the contract pays.
pub fn proxy_unlock(
    id: &Hash,
    destination: &Address,
    point_type: PointType,
    witness: &[u8],
) -> Result<Vec<u8>, AbiError> {
    if witness.len() != point_type.witness_len() {
        return Err(AbiError::WitnessLength);
    }
    let mut out = PROXY_UNLOCK.to_vec();
    out.extend_from_slice(id);
    out.extend_from_slice(&address_word(destination));
    out.extend_from_slice(&uint_word(3 * WORD as u64));
    push_bytes(&mut out, witness);
    Ok(out)
}

/// An `Unlock` or `ProxyUnlock` call, as the contract reads it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedUnlock {
    pub id: Hash,
    /// The destination a `ProxyUnlock` names. `None` for `Unlock`, which
    /// pays its sender.
    pub destination: Option<Address>,
    pub witness: Vec<u8>,
}

impl DecodedUnlock {
    /// The account the contract pays if the call succeeds.
    pub fn paid(&self, sender: &Address) -> Address {
        self.destination.unwrap_or(*sender)
    }
}

/// Decode an `Unlock` or `ProxyUnlock` call by go-zenon's own rules
/// (`vm/abi/unpack.go` at e4d3b59), which accept more than the canonical
/// packing:
/// - an address is the last 20 bytes of its word, and the first 12 bytes
///   are not checked;
/// - a `bytes` value may start at any in-bounds offset, and its length word
///   may overlap other words.
///
/// The node confirms only the canonical packing: while it validates a send,
/// the contract's method packs the call again, and a block whose hash that
/// changes is refused (`vm/supervisor.go` at e4d3b59). This reader does not
/// need that rule. A secret counts only when it matches the agreement's
/// adaptor point, so reading more forms than can be confirmed does no harm.
pub fn decode_unlock(data: &[u8]) -> Option<DecodedUnlock> {
    let (selector, args) = data.split_at_checked(4)?;
    let proxy = if selector == UNLOCK {
        false
    } else if selector == PROXY_UNLOCK {
        true
    } else {
        return None;
    };
    let word = |index: usize| args.get(index * WORD..(index + 1) * WORD);
    let id: Hash = word(0)?.try_into().ok()?;
    let (destination, bytes_at) = if proxy {
        let address: Address = word(1)?[WORD - 20..].try_into().ok()?;
        (Some(address), 2)
    } else {
        (None, 1)
    };
    Some(DecodedUnlock {
        id,
        destination,
        witness: read_bytes(args, bytes_at)?.to_vec(),
    })
}

/// The `bytes` argument whose head word is at `index`, as go-zenon's
/// `lengthPrefixPointsTo` finds it.
fn read_bytes(args: &[u8], index: usize) -> Option<&[u8]> {
    let offset = word_value(args.get(index * WORD..(index + 1) * WORD)?)?;
    let start = offset.checked_add(WORD)?;
    let length = word_value(args.get(offset..start)?)?;
    args.get(start..start.checked_add(length)?)
}

/// A word as an offset or length: go-zenon refuses values of 2^63 and up.
fn word_value(word: &[u8]) -> Option<usize> {
    let (high, low) = word.split_at_checked(WORD - 8)?;
    if high.iter().any(|byte| *byte != 0) {
        return None;
    }
    let value = u64::from_be_bytes(low.try_into().ok()?);
    if value >> 63 != 0 {
        return None;
    }
    usize::try_from(value).ok()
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
