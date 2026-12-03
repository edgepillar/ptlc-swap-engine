//! Offline review of the fixed unsigned two-leaf Bitcoin claim.

use bitcoin::{
    Sequence, TapLeafHash, Transaction, Txid,
    absolute::LockTime,
    consensus::{deserialize, serialize},
    hashes::Hash,
    sighash::{Prevouts, SighashCache, TapSighashType},
    transaction::Version,
};
use ptlc_crypto_core::{AdaptorPoint, PreSignature, VerificationKey};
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
    AdaptorPoint,
    PreSignatureEncoding,
    PreSignature,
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

/// A template checked against the funding output and the selected recipient and fee.
pub struct MatchedClaim<'a> {
    report: Review,
    pub(super) funding: &'a MatchedOutput,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PreSignatureReview {
    pub alice_xonly: [u8; 32],
    pub adaptor_point: [u8; 33],
    pub wire_sha256: [u8; 32],
}

impl MatchedClaim<'_> {
    pub fn report(&self) -> Review {
        self.report
    }

    /// Check Alice's public v1 pre-signature over this template's exact digest.
    /// Select the adaptor point from authenticated terms independently of the wire.
    pub fn verify_alice_pre_signature(
        &self,
        expected_adaptor_point: [u8; 33],
        wire: &[u8],
    ) -> Result<PreSignatureReview, Error> {
        let point = AdaptorPoint::from_bytes(expected_adaptor_point).map_err(|_| Error::AdaptorPoint)?;
        let pre = PreSignature::from_bytes(wire).map_err(|_| Error::PreSignatureEncoding)?;
        let key = VerificationKey::from_bytes(self.funding.alice_xonly).map_err(|_| Error::PreSignature)?;
        pre.verify(&key, &point, &self.report.sighash).map_err(|_| Error::PreSignature)?;
        Ok(PreSignatureReview {
            alice_xonly: self.funding.alice_xonly,
            adaptor_point: expected_adaptor_point,
            wire_sha256: Sha256::digest(wire).into(),
        })
    }
}

/// Check the pinned unsigned claim shape and compute its BIP342 signature digest.
pub fn review(
    funding: &MatchedOutput,
    terms: Terms,
    bytes: &[u8],
) -> Result<Review, Error> {
    Ok(match_template(funding, terms, bytes)?.report())
}

/// Match a template and retain its verified digest and Alice key for pre-signature review.
pub fn match_template<'a>(
    funding: &'a MatchedOutput,
    terms: Terms,
    bytes: &[u8],
) -> Result<MatchedClaim<'a>, Error> {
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
    Ok(MatchedClaim {
        report: Review {
            txid: transaction.compute_txid(),
            raw_template_sha256: Sha256::digest(bytes).into(),
            claim_leaf: funding.claim_leaf,
            sighash: sighash.to_byte_array(),
            recipient_amount_sat,
        },
        funding,
    })
}
