//! Review a captured claim witness for the fixed two-signature tapscript.

use bitcoin::{
    Txid, Witness, Wtxid, consensus::serialize,
    secp256k1::{Message, Secp256k1, XOnlyPublicKey, schnorr::Signature},
};
use sha2::{Digest, Sha256};

use super::{claim_template::{MAX_TEMPLATE_BYTES, MatchedClaim}, spend_capture};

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

/// Check the exact template and its Alice/Bob signatures. An optional full
/// block binds the exact witness to an independently selected header.
pub fn review(
    claim: &MatchedClaim<'_>, capture: Capture<'_>, block: Option<BlockCapture<'_>>,
) -> Result<Review, Error> {
    let mut transaction = spend_capture::transaction(capture, MAX_CLAIM_BYTES)?;
    let [input] = transaction.input.as_mut_slice() else {
        return Err(Error::Template);
    };
    let witness = std::mem::take(&mut input.witness);
    if <[u8; 32]>::from(Sha256::digest(serialize(&transaction))) != claim.report().raw_template_sha256 {
        return Err(Error::Template);
    }
    let alice_nonce_x = check_witness(claim, &witness)?;
    transaction.input[0].witness = witness;
    let txid = claim.report().txid;
    let spent_outpoint = claim.funding.report().outpoint;
    let inclusion = block.map(|block| spend_capture::check_block(&transaction, txid, spent_outpoint, block)).transpose()?;
    Ok(Review {
        txid, wtxid: transaction.compute_wtxid(), transaction_sha256: capture.sha256, alice_nonce_x, inclusion,
    })
}

fn check_witness(claim: &MatchedClaim<'_>, witness: &Witness) -> Result<[u8; 32], Error> {
    let mut stack = witness.iter();
    let (Some(bob), Some(alice), Some(script), Some(control), None) =
        (stack.next(), stack.next(), stack.next(), stack.next(), stack.next())
    else {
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
        secp.verify_schnorr(&signature, &message, &key).map_err(|_| error)?;
    }
    let mut nonce = [0; 32];
    nonce.copy_from_slice(&alice[..32]);
    Ok(nonce)
}
