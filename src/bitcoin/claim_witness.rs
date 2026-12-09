//! Review a captured claim witness for the fixed two-signature tapscript.

use bitcoin::{
    Txid, Witness, Wtxid,
    consensus::serialize,
    secp256k1::{Message, Secp256k1, XOnlyPublicKey, schnorr::Signature},
};
use ptlc_crypto_core::{AdaptorPoint, PRESIGNATURE_BYTES, PreSignature, VerificationKey};
use sha2::{Digest, Sha256};

use super::{
    claim_template::{MAX_TEMPLATE_BYTES, MatchedClaim},
    spend_capture,
};

pub use spend_capture::{BlockCapture, Capture, Inclusion, MAX_BLOCK_BYTES};

pub const MAX_CLAIM_BYTES: usize = MAX_TEMPLATE_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Size,
    Digest,
    Encoding,
    Template,
    WitnessShape,
    ScriptPath,
    AliceSignature,
    BobSignature,
    AdaptorPreSignature,
    AdaptorCompletion,
    BlockSize,
    BlockDigest,
    BlockEncoding,
    BlockHeader,
    TransactionRoot,
    BlockTransactions,
    BlockWitnessCommitment,
    TransactionMissing,
    DifferentWitness,
}

impl From<spend_capture::Error> for Error {
    fn from(error: spend_capture::Error) -> Self {
        use spend_capture::Error as CaptureError;
        match error {
            CaptureError::Size => Self::Size,
            CaptureError::Digest => Self::Digest,
            CaptureError::Encoding => Self::Encoding,
            CaptureError::BlockSize => Self::BlockSize,
            CaptureError::BlockDigest => Self::BlockDigest,
            CaptureError::BlockEncoding => Self::BlockEncoding,
            CaptureError::BlockHeader => Self::BlockHeader,
            CaptureError::TransactionRoot => Self::TransactionRoot,
            CaptureError::BlockTransactions => Self::BlockTransactions,
            CaptureError::BlockWitnessCommitment => Self::BlockWitnessCommitment,
            CaptureError::TransactionMissing => Self::TransactionMissing,
            CaptureError::DifferentWitness => Self::DifferentWitness,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Review {
    pub txid: Txid,
    pub wtxid: Wtxid,
    pub transaction_sha256: [u8; 32],
    pub alice_nonce_x: [u8; 32],
    pub inclusion: Option<Inclusion>,
}

#[derive(Clone, Copy)]
pub struct CompletionPin<'a> {
    pub adaptor_point: [u8; 33],
    pub wire: &'a [u8; PRESIGNATURE_BYTES],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Completion {
    Matched,
    DifferentNonce,
}

/// Check the exact template and its Alice/Bob signatures. An optional full
/// block binds the exact witness to an independently selected header.
pub fn review(
    claim: &MatchedClaim<'_>,
    capture: Capture<'_>,
    block: Option<BlockCapture<'_>>,
) -> Result<Review, Error> {
    review_with_completion(claim, capture, block, None).map(|(review, _)| review)
}

/// Also verify an explicitly selected adaptor relationship using public data.
pub fn review_with_completion(
    claim: &MatchedClaim<'_>,
    capture: Capture<'_>,
    block: Option<BlockCapture<'_>>,
    pin: Option<CompletionPin<'_>>,
) -> Result<(Review, Option<Completion>), Error> {
    let mut transaction = spend_capture::transaction(capture, MAX_CLAIM_BYTES)?;
    let [input] = transaction.input.as_mut_slice() else {
        return Err(Error::Template);
    };
    let witness = std::mem::take(&mut input.witness);
    if <[u8; 32]>::from(Sha256::digest(serialize(&transaction)))
        != claim.report().raw_template_sha256
    {
        return Err(Error::Template);
    }
    let alice = check_witness(claim, &witness)?;
    let alice_nonce_x = alice[..32].try_into().map_err(|_| Error::WitnessShape)?;
    let completion = pin
        .map(|pin| check_completion(claim, alice, pin))
        .transpose()?;
    transaction.input[0].witness = witness;
    let txid = claim.report().txid;
    let spent_outpoint = claim.funding.report().outpoint;
    let inclusion = block
        .map(|block| spend_capture::check_block(&transaction, txid, spent_outpoint, block))
        .transpose()?;
    let review = Review {
        txid,
        wtxid: transaction.compute_wtxid(),
        transaction_sha256: capture.sha256,
        alice_nonce_x,
        inclusion,
    };
    Ok((review, completion))
}

fn check_completion(
    claim: &MatchedClaim<'_>,
    signature: &[u8; 64],
    pin: CompletionPin<'_>,
) -> Result<Completion, Error> {
    let point =
        AdaptorPoint::from_bytes(pin.adaptor_point).map_err(|_| Error::AdaptorPreSignature)?;
    let pre = PreSignature::from_bytes(pin.wire).map_err(|_| Error::AdaptorPreSignature)?;
    let key = VerificationKey::from_bytes(claim.funding.alice_xonly)
        .map_err(|_| Error::AdaptorPreSignature)?;
    let sighash = claim.report().sighash;
    let verified = pre
        .verify(&key, &point, &sighash)
        .map_err(|_| Error::AdaptorPreSignature)?;
    match verified.verify_completion(signature) {
        Ok(()) => Ok(Completion::Matched),
        Err(ptlc_crypto_core::Error::NonceMismatch) => Ok(Completion::DifferentNonce),
        Err(_) => Err(Error::AdaptorCompletion),
    }
}

fn check_witness<'a>(
    claim: &MatchedClaim<'_>,
    witness: &'a Witness,
) -> Result<&'a [u8; 64], Error> {
    let mut stack = witness.iter();
    let (Some(bob), Some(alice), Some(script), Some(control), None) = (
        stack.next(),
        stack.next(),
        stack.next(),
        stack.next(),
        stack.next(),
    ) else {
        return Err(Error::WitnessShape);
    };
    let funding = claim.funding;
    if script != funding.claim_script || control != funding.claim_control {
        return Err(Error::ScriptPath);
    }
    let alice: &[u8; 64] = alice.try_into().map_err(|_| Error::WitnessShape)?;
    let bob: &[u8; 64] = bob.try_into().map_err(|_| Error::WitnessShape)?;
    let secp = Secp256k1::verification_only();
    let message = Message::from_digest(claim.report().sighash);
    for (key, signature, error) in [
        (funding.alice_xonly, alice, Error::AliceSignature),
        (funding.bob_xonly, bob, Error::BobSignature),
    ] {
        let key = XOnlyPublicKey::from_slice(&key).map_err(|_| error)?;
        let signature = Signature::from_slice(signature).map_err(|_| error)?;
        secp.verify_schnorr(&signature, &message, &key)
            .map_err(|_| error)?;
    }
    Ok(alice)
}
