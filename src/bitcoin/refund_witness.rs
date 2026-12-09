//! Review a captured unilateral spend through the committed refund leaf.

use bitcoin::{
    Sequence, TapLeafHash, Txid, Wtxid,
    hashes::Hash,
    secp256k1::{Message, Secp256k1, XOnlyPublicKey, schnorr::Signature},
    sighash::{Prevouts, SighashCache, TapSighashType},
    transaction::Version,
};

use super::{
    RefundLocktime,
    funding_proof::{MatchedOutput, PayoutError},
    spend_capture,
};
use spend_capture::{BlockCapture, Capture, Inclusion};

pub const MAX_REFUND_BYTES: usize = 4096;
const REFUND_SEQUENCE: Sequence = Sequence(0xffff_fffe);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Capture(spend_capture::Error),
    Shape,
    Outpoint,
    Locktime,
    Sequence,
    RecipientKey,
    Recipient,
    Fee,
    WitnessShape,
    ScriptPath,
    Sighash,
    Signature,
}

/// Independently selected refund output and exact fee.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Terms {
    pub recipient_output_key: [u8; 32],
    pub fee_sat: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Review {
    pub txid: Txid,
    pub wtxid: Wtxid,
    pub transaction_sha256: [u8; 32],
    pub locktime: RefundLocktime,
    pub sighash: [u8; 32],
    pub recipient_amount_sat: u64,
    pub inclusion: Option<Inclusion>,
}

/// Verify a captured spend against the exact funding output and refund terms.
/// The refund's absolute locktime at inclusion is checked in the header window.
pub fn review(
    funding: &MatchedOutput,
    terms: Terms,
    capture: Capture<'_>,
    block: Option<BlockCapture<'_>>,
) -> Result<Review, Error> {
    let transaction =
        spend_capture::transaction(capture, MAX_REFUND_BYTES).map_err(Error::Capture)?;
    let ([input], [output]) = (transaction.input.as_slice(), transaction.output.as_slice()) else {
        return Err(Error::Shape);
    };
    if transaction.version != Version::TWO || !input.script_sig.is_empty() {
        return Err(Error::Shape);
    }
    let spent_outpoint = funding.report().outpoint;
    if input.previous_output != spent_outpoint {
        return Err(Error::Outpoint);
    }
    let locktime = funding.refund_locktime;
    if transaction.lock_time.to_consensus_u32() != locktime.value() {
        return Err(Error::Locktime);
    }
    if input.sequence != REFUND_SEQUENCE {
        return Err(Error::Sequence);
    }
    let recipient_amount_sat = funding
        .match_payout(output, terms.recipient_output_key, terms.fee_sat)
        .map_err(|error| match error {
            PayoutError::Key => Error::RecipientKey,
            PayoutError::Recipient => Error::Recipient,
            PayoutError::Fee => Error::Fee,
        })?;
    let mut stack = input.witness.iter();
    let (Some(alice), Some(script), Some(control), None) =
        (stack.next(), stack.next(), stack.next(), stack.next())
    else {
        return Err(Error::WitnessShape);
    };
    if script != funding.refund_script || control != funding.refund_control {
        return Err(Error::ScriptPath);
    }
    if alice.len() != 64 {
        return Err(Error::WitnessShape);
    }
    let digest = SighashCache::new(&transaction)
        .taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(std::slice::from_ref(&funding.previous_output)),
            TapLeafHash::from_byte_array(funding.refund_leaf),
            TapSighashType::Default,
        )
        .map_err(|_| Error::Sighash)?
        .to_byte_array();
    let key = XOnlyPublicKey::from_slice(&funding.alice_xonly).map_err(|_| Error::Signature)?;
    let signature = Signature::from_slice(alice).map_err(|_| Error::Signature)?;
    Secp256k1::verification_only()
        .verify_schnorr(&signature, &Message::from_digest(digest), &key)
        .map_err(|_| Error::Signature)?;
    let txid = transaction.compute_txid();
    let inclusion = block
        .map(|block| {
            spend_capture::check_block(&transaction, txid, spent_outpoint, block)
                .map_err(Error::Capture)
        })
        .transpose()?;
    Ok(Review {
        txid,
        wtxid: transaction.compute_wtxid(),
        transaction_sha256: capture.sha256,
        locktime,
        sighash: digest,
        recipient_amount_sat,
        inclusion,
    })
}
