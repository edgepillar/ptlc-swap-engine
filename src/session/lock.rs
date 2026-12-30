//! The lock of a v1a entry says which swap it is for.
//!
//! On the chain, an entry has its terms, its recipient and a lock, and what the
//! recipient signs names the entry. Nothing there names the agreement. In
//! version 1 of the agreement, the lock was the key on the funder's card. So a
//! peer in two swaps with one account could show one entry to both, take what
//! the party had locked in each, and pay once.
//!
//! From version 2 on, the lock is that key plus a hash of the agreement times
//! `G`, as Taproot ties an output key to its scripts. Two agreements whose
//! entries have the same lock would take a hash that nobody can find. The
//! digest covers `T`, the session and both identities, and each party makes a
//! new identity for every swap. So whatever the peer writes, an entry fits one
//! swap of the party.
//!
//! In v1b, the entry is locked to `T`, which Alice makes for the swap, and the
//! bitcoin to a script with a key that Bob makes for it.

use bitcoin::secp256k1::{Keypair, Scalar, Secp256k1, SecretKey, XOnlyPublicKey};
use ptlc_crypto_core::signing::SigningKey;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{LegId, agreement::Agreement};

/// What is added to the funder's key, and nothing in version 1. `None` for a hash
/// that is no scalar, which nobody has ever seen.
fn tweak(agreement: &Agreement, leg: LegId) -> Option<Option<Scalar>> {
    if agreement.version == 1 {
        return Some(None);
    }
    let mut hash = Sha256::new();
    hash.update(b"Zenon/PTLC/swap/lock/v2\0");
    hash.update(agreement.digest());
    hash.update([match leg {
        LegId::Long => 1,
        LegId::Short => 2,
    }]);
    hash.update(agreement.leg(leg).lock_key);
    Scalar::from_be_bytes(hash.finalize().into()).ok().map(Some)
}

/// The BIP340 key that locks the entry of `leg`.
pub fn lock(agreement: &Agreement, leg: LegId) -> Option<[u8; 32]> {
    let key = agreement.leg(leg).lock_key;
    let Some(tweak) = tweak(agreement, leg)? else {
        return Some(key);
    };
    let key = XOnlyPublicKey::from_slice(&key).ok()?;
    let (lock, _) = key
        .add_tweak(&Secp256k1::verification_only(), &tweak)
        .ok()?;
    Some(lock.serialize())
}

/// The funder's signing key for that lock, from the secret of the key on its
/// card. `None` for the secret of another key.
pub(super) fn signer(agreement: &Agreement, leg: LegId, secret: &[u8; 32]) -> Option<SigningKey> {
    let secp = Secp256k1::new();
    let mut pair = Keypair::from_secret_key(&secp, &SecretKey::from_slice(secret).ok()?);
    let is_named = pair.x_only_public_key().0.serialize() == agreement.leg(leg).lock_key;
    if let Some(tweak) = tweak(agreement, leg)? {
        pair = pair.add_xonly_tweak(&secp, &tweak).ok()?;
    }
    let mut secret = Zeroizing::new(pair.secret_bytes());
    pair.non_secure_erase();
    let signer = SigningKey::from_mut_bytes(&mut secret).ok()?;
    is_named.then_some(signer)
}
