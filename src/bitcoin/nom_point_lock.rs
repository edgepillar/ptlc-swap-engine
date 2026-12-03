//! Match a signed NoM point-lock Create to the Bitcoin claim's adaptor point.

use sha2::{Digest, Sha256};

use super::claim_template::{self, MatchedClaim, PreSignatureReview};
use crate::{
    Hash,
    funding::{self, CreatePoint, CreateSelection, Deposit},
    payout::Asset,
    rpc,
    view::{AccountHeader, MomentumId},
};

pub const MAX_CAPTURE_BYTES: usize = rpc::MAX_CAPTURE_BYTES;

/// Independently selected NoM funding terms for this Bitcoin claim.
#[derive(Clone, Copy)]
pub struct Terms {
    pub chain_id: u64,
    pub entry_id: Hash,
    pub recipient: [u8; 20],
    pub deposit: Deposit,
    pub asset: Asset,
}

pub struct Capture<'a> {
    pub bytes: &'a [u8],
    pub expected_sha256: Hash,
}

#[derive(Debug)]
pub enum Error {
    Bitcoin(claim_template::Error),
    Terms,
    CaptureSize,
    CaptureDigest,
    Create(funding::Error),
}

pub struct Review {
    pub bitcoin: PreSignatureReview,
    pub create: AccountHeader,
    pub acknowledged: MomentumId,
    pub capture_sha256: Hash,
}

/// Check exact capture bytes, account authorization and a fixed recipient.
/// The account signature authenticates the Create fields within this scope.
pub fn review(
    claim: &MatchedClaim,
    expected_adaptor_point: [u8; 33],
    alice_wire: &[u8],
    nom: &Terms,
    capture: Capture<'_>,
) -> Result<Review, Error> {
    if nom.chain_id == 0 || nom.entry_id == [0; 32] || nom.recipient[0] != 0
        || nom.recipient == [0; 20] || nom.deposit.funder[0] != 0 || nom.deposit.funder == [0; 20]
        || !(1..=i64::MAX as u64).contains(&nom.deposit.expires_at)
        || nom.asset.amount == [0; 32] || nom.asset.amount[0] & 0x80 != 0 || nom.asset.token == [0; 10]
    {
        return Err(Error::Terms);
    }
    if capture.bytes.is_empty() || capture.bytes.len() > MAX_CAPTURE_BYTES {
        return Err(Error::CaptureSize);
    }
    let capture_sha256 = Hash::from(Sha256::digest(capture.bytes));
    if capture_sha256 != capture.expected_sha256 {
        return Err(Error::CaptureDigest);
    }
    let bitcoin = claim.verify_alice_pre_signature(expected_adaptor_point, alice_wire).map_err(Error::Bitcoin)?;
    let (create, acknowledged) = funding::verify_create_send(capture.bytes, CreateSelection {
        chain_id: nom.chain_id, entry_id: nom.entry_id, recipient: nom.recipient,
        deposit: nom.deposit, asset: nom.asset,
        point: CreatePoint::Secp256k1(&bitcoin.adaptor_point),
    }).map_err(Error::Create)?;
    Ok(Review { bitcoin, create, acknowledged, capture_sha256 })
}
