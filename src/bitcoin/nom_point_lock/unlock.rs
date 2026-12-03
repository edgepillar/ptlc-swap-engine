//! Review the public witness in an exact account-signed type-2 NoM call.

use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use ptlc_crypto_core::{nom_send::SendError, nom_unlock::PTLC_CONTRACT};

use crate::{Hash, rpc::{RpcBlock, RpcError}, view::{AccountHeader, MomentumId}};

use super::{Capture, MatchedCreate, checked_digest};

const UNLOCK: [u8; 4] = [0xd3, 0x37, 0x91, 0xd3];
const PROXY_UNLOCK: [u8; 4] = [0x8b, 0xff, 0xc2, 0x16];
const WORD: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    CaptureSize,
    CaptureDigest,
    Rpc(RpcError),
    AccountProfile,
    Authorization,
    AccountSignature(SendError),
    CallEncoding,
    Entry,
    Recipient,
    PointWitness,
}

impl From<RpcError> for Error {
    fn from(error: RpcError) -> Self { Self::Rpc(error) }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Method {
    Unlock,
    ProxyUnlock,
}

#[derive(Clone, Copy)]
pub struct Report {
    pub method: Method,
    pub account: AccountHeader,
    pub acknowledged: MomentumId,
    pub capture_sha256: Hash,
}

impl MatchedCreate {
    /// Check a captured call against this account-verified Create and its full point.
    /// The result describes the send and its public witness only.
    pub fn review_unlock(&self, selected_hash: Hash, capture: Capture<'_>) -> Result<Report, Error> {
        let capture_sha256 = checked_digest(&capture).map_err(|error| match error {
            super::Error::CaptureSize => Error::CaptureSize,
            _ => Error::CaptureDigest,
        })?;
        let wire = RpcBlock::parse(capture.bytes)?;
        let data = wire.data()?;
        let fields = wire.fields(&data, &[])?;
        if fields.chain_id != self.terms.chain_id || fields.destination != PTLC_CONTRACT
            || fields.amount != [0; 32] || fields.height == 0
            || (fields.height == 1) != (fields.previous_hash == [0; 32]) || !wire.descendant_blocks.is_empty()
        {
            return Err(Error::AccountProfile);
        }
        let (key, signature) = wire.authorization()?;
        let key = key.try_into().map_err(|_| Error::Authorization)?;
        let signature = signature.try_into().map_err(|_| Error::Authorization)?;
        fields.verify(&selected_hash, &wire.advertised_hash()?, &key, &signature).map_err(Error::AccountSignature)?;
        let method = verify_call(&data, fields.sender, &self.terms.entry_id, &self.terms.recipient,
            &self.report.bitcoin.adaptor_point)?;
        let account = AccountHeader { address: fields.sender, height: fields.height, hash: selected_hash };
        let acknowledged = MomentumId { height: fields.momentum_height, hash: fields.momentum_hash };
        Ok(Report { method, account, acknowledged, capture_sha256 })
    }
}

fn word_is(bytes: &[u8], value: u8) -> bool {
    bytes[..WORD - 1].iter().all(|byte| *byte == 0) && bytes[WORD - 1] == value
}

fn verify_call(data: &[u8], sender: [u8; 20], entry: &Hash, recipient: &[u8; 20], point: &[u8; 33])
    -> Result<Method, Error>
{
    let (selector, args) = data.split_at_checked(4).ok_or(Error::CallEncoding)?;
    let (method, destination, offset) = match selector {
        s if s == UNLOCK && args.len() == 4 * WORD => (Method::Unlock, &sender[..], WORD),
        s if s == PROXY_UNLOCK && args.len() == 5 * WORD => {
            if args[WORD..2 * WORD - 20].iter().any(|byte| *byte != 0) {
                return Err(Error::CallEncoding);
            }
            (Method::ProxyUnlock, &args[2 * WORD - 20..2 * WORD], 2 * WORD)
        }
        _ => return Err(Error::CallEncoding),
    };
    if args[..WORD] != *entry {
        return Err(Error::Entry);
    }
    if destination != recipient {
        return Err(Error::Recipient);
    }
    let tail = offset + WORD;
    if !word_is(&args[offset..tail], tail as u8) || !word_is(&args[tail..tail + WORD], WORD as u8) {
        return Err(Error::CallEncoding);
    }
    let mut witness = SecretKey::from_slice(&args[tail + WORD..]).map_err(|_| Error::PointWitness)?;
    let actual = PublicKey::from_secret_key(&Secp256k1::signing_only(), &witness).serialize();
    witness.non_secure_erase();
    if actual != *point {
        return Err(Error::PointWitness);
    }
    Ok(method)
}

#[cfg(test)]
mod tests {
    use bitcoin::hex::FromHex;

    use super::*;

    #[test]
    fn nom_type_two_unlock_matches_canonical_calls_and_the_full_point() {
        // Public synthetic type-2 case from the PR 138 compatibility corpus.
        let point = <[u8; 33]>::from_hex("02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9").unwrap();
        let entry = [0x41; 32];
        let mut recipient = [0; 20];
        recipient[19] = 2;
        let mut proxy_sender = recipient;
        proxy_sender[19] = 3;
        let mut direct = [0; 132];
        direct[..4].copy_from_slice(&UNLOCK);
        direct[4..36].copy_from_slice(&entry);
        direct[67] = 64;
        direct[99] = 32;
        direct[131] = 3;
        assert_eq!(verify_call(&direct, recipient, &entry, &recipient, &point), Ok(Method::Unlock));
        assert_eq!(verify_call(&direct, proxy_sender, &entry, &recipient, &point), Err(Error::Recipient));
        assert_eq!(verify_call(&direct, recipient, &[0; 32], &recipient, &point), Err(Error::Entry));

        let mut proxy = [0; 164];
        proxy[..4].copy_from_slice(&PROXY_UNLOCK);
        proxy[4..36].copy_from_slice(&entry);
        proxy[48..68].copy_from_slice(&recipient);
        proxy[99] = 96;
        proxy[131] = 32;
        proxy[163] = 3;
        assert_eq!(verify_call(&proxy, proxy_sender, &entry, &recipient, &point), Ok(Method::ProxyUnlock));
        proxy[36] = 1;
        assert_eq!(verify_call(&proxy, proxy_sender, &entry, &recipient, &point), Err(Error::CallEncoding));
        proxy[36] = 0;
        proxy[67] ^= 1;
        assert_eq!(verify_call(&proxy, proxy_sender, &entry, &recipient, &point), Err(Error::Recipient));

        let mut opposite = point;
        opposite[0] ^= 1;
        assert_eq!(verify_call(&direct, recipient, &entry, &recipient, &opposite), Err(Error::PointWitness));
        direct[131] = 0;
        assert_eq!(verify_call(&direct, recipient, &entry, &recipient, &point), Err(Error::PointWitness));
        direct[100..].fill(0xff);
        assert_eq!(verify_call(&direct, recipient, &entry, &recipient, &point), Err(Error::PointWitness));
        direct[99] = 64;
        assert_eq!(verify_call(&direct, recipient, &entry, &recipient, &point), Err(Error::CallEncoding));
        assert_eq!(verify_call(&direct[..131], recipient, &entry, &recipient, &point), Err(Error::CallEncoding));
    }
}
