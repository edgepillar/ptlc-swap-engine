//! Offline review of the fixed unsigned two-leaf Bitcoin claim.

use bitcoin::{
    Sequence, TapLeafHash, Transaction, Txid,
    absolute::LockTime,
    consensus::{deserialize, serialize},
    hashes::Hash,
    sighash::{Prevouts, SighashCache, TapSighashType},
    transaction::Version,
};
use ptlc_crypto_core::VerificationKey;
use sha2::{Digest, Sha256};

use super::funding_proof::MatchedOutput;

pub const MAX_TEMPLATE_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Size,
    Encoding,
    TransactionShape,
    Outpoint,
    InputShape,
    RecipientKey,
    Recipient,
    Fee,
    Sighash,
}

/// Independently selected payout terms. The recipient key is the P2TR output key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Terms {
    pub recipient_output_key: [u8; 32],
    pub fee_sat: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Review {
    pub txid: Txid,
    pub raw_template_sha256: [u8; 32],
    pub claim_leaf: [u8; 32],
    pub sighash: [u8; 32],
    pub recipient_amount_sat: u64,
}

/// Check the pinned unsigned claim shape and compute its BIP342 signature digest.
pub fn review(
    funding: &MatchedOutput,
    terms: Terms,
    bytes: &[u8],
) -> Result<Review, Error> {
    if bytes.len() > MAX_TEMPLATE_BYTES {
        return Err(Error::Size);
    }
    let transaction: Transaction = deserialize(bytes).map_err(|_| Error::Encoding)?;
    if serialize(&transaction) != bytes {
        return Err(Error::Encoding);
    }
    let ([input], [output]) = (transaction.input.as_slice(), transaction.output.as_slice()) else {
        return Err(Error::TransactionShape);
    };
    if transaction.version != Version::TWO || transaction.lock_time != LockTime::ZERO {
        return Err(Error::TransactionShape);
    }
    if input.previous_output != funding.report().outpoint {
        return Err(Error::Outpoint);
    }
    if input.sequence != Sequence::MAX || !input.script_sig.is_empty() || !input.witness.is_empty() {
        return Err(Error::InputShape);
    }
    VerificationKey::from_bytes(terms.recipient_output_key).map_err(|_| Error::RecipientKey)?;
    let mut recipient_script = [0; 34];
    recipient_script[..2].copy_from_slice(&[0x51, 32]);
    recipient_script[2..].copy_from_slice(&terms.recipient_output_key);
    if output.script_pubkey.as_bytes() != recipient_script
        || output.script_pubkey == funding.previous_output.script_pubkey
    {
        return Err(Error::Recipient);
    }
    let recipient_amount_sat = funding.previous_output.value.to_sat().checked_sub(terms.fee_sat)
        .filter(|amount| *amount > 0).ok_or(Error::Fee)?;
    if output.value.to_sat() != recipient_amount_sat {
        return Err(Error::Fee);
    }
    let leaf = TapLeafHash::from_byte_array(funding.claim_leaf);
    let sighash = SighashCache::new(&transaction).taproot_script_spend_signature_hash(
        0, &Prevouts::All(std::slice::from_ref(&funding.previous_output)), leaf, TapSighashType::Default,
    ).map_err(|_| Error::Sighash)?;
    Ok(Review {
        txid: transaction.compute_txid(),
        raw_template_sha256: Sha256::digest(bytes).into(),
        claim_leaf: funding.claim_leaf,
        sighash: sighash.to_byte_array(),
        recipient_amount_sat,
    })
}
