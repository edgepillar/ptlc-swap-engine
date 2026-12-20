//! Devnet test accounts from a mnemonic, for demos and live tests only.
//!
//! go-zenon derives account keys from a BIP39 seed with SLIP-0010 ed25519 on
//! the hardened path `m/44'/73404'/index'`. The upstream devnet commits its
//! test mnemonic in its own sources; this module only implements the public
//! derivation standards, so a demo can derive the funded devnet accounts
//! from that mnemonic. Never use it for real funds.

use sha2::{Digest, Sha512};

/// The first momentum height at which a devnet enforces its sporks. The
/// fast genesis activates every spork at height 0, and go-zenon enforces
/// them from the momentum after genesis on. Once that momentum is the
/// parent, the nodes drop a block that acknowledges the genesis momentum,
/// so a devnet helper builds its first block on this height or later.
pub const SPORKS_FROM: u64 = 2;

const BLOCK: usize = 128;
const HARDENED: u32 = 0x8000_0000;

fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    let mut padded = [0u8; BLOCK];
    if key.len() > BLOCK {
        padded[..64].copy_from_slice(&Sha512::digest(key));
    } else {
        padded[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha512::new();
    inner.update(padded.map(|byte| byte ^ 0x36));
    for part in parts {
        inner.update(part);
    }
    let mut outer = Sha512::new();
    outer.update(padded.map(|byte| byte ^ 0x5c));
    outer.update(inner.finalize());
    outer.finalize().into()
}

/// The BIP39 seed of an ASCII mnemonic: PBKDF2-HMAC-SHA512 with 2048
/// rounds and the salt `"mnemonic" || passphrase`. Words are separated by
/// single spaces, as the standard's normalized form has them. The word list
/// checksum is not checked.
pub fn bip39_seed(mnemonic: &str, passphrase: &str) -> Option<[u8; 64]> {
    if !mnemonic.is_ascii() || !passphrase.is_ascii() {
        return None;
    }
    let words: Vec<&str> = mnemonic.split_whitespace().collect();
    if words.is_empty() {
        return None;
    }
    let password = words.join(" ");
    let salt = format!("mnemonic{passphrase}");
    let mut block = hmac_sha512(password.as_bytes(), &[salt.as_bytes(), &1u32.to_be_bytes()]);
    let mut seed = block;
    for _ in 1..2048 {
        block = hmac_sha512(password.as_bytes(), &[&block]);
        for (byte, next) in seed.iter_mut().zip(block) {
            *byte ^= next;
        }
    }
    Some(seed)
}

/// The SLIP-0010 ed25519 private key at a path of hardened indexes.
pub fn derive_hardened(seed: &[u8], path: &[u32]) -> [u8; 32] {
    let mut node = hmac_sha512(b"ed25519 seed", &[seed]);
    for index in path {
        let (key, chain) = node.split_at(32);
        node = hmac_sha512(chain, &[&[0], key, &(index | HARDENED).to_be_bytes()]);
    }
    node[..32].try_into().expect("32 bytes")
}

/// The Ed25519 seed of the devnet account at `index`.
pub fn account_seed(seed: &[u8; 64], index: u32) -> [u8; 32] {
    derive_hardened(seed, &[44, 73404, index])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::wire::hex;

    fn bytes(text: &str) -> Vec<u8> {
        hex::decode(text).unwrap()
    }

    #[test]
    fn bip39_matches_the_published_vector() {
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon \
                        abandon abandon abandon about";
        assert_eq!(
            bip39_seed(mnemonic, "TREZOR").unwrap().to_vec(),
            bytes(
                "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e5349553\
                 1f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
            )
        );
        assert!(bip39_seed("abandon ü", "").is_none());
        assert!(bip39_seed("  ", "").is_none());
    }

    #[test]
    fn slip10_matches_the_published_ed25519_vector() {
        let seed = bytes("000102030405060708090a0b0c0d0e0f");
        assert_eq!(
            derive_hardened(&seed, &[]).to_vec(),
            bytes("2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7")
        );
        assert_eq!(
            derive_hardened(&seed, &[0]).to_vec(),
            bytes("68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3")
        );
        assert_eq!(
            derive_hardened(&seed, &[0, 1]).to_vec(),
            bytes("b1d0bad404bf35da785a64ca1ac54b2617211d2777696fbffaf208f746ae84f2")
        );
    }
}
