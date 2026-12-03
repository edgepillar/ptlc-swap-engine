//! Review a captured claim witness for the fixed two-signature tapscript.

use std::collections::HashSet;

use bitcoin::{
    Block, BlockHash, OutPoint, Transaction, Txid, Witness, Wtxid,
    consensus::{deserialize, serialize},
    secp256k1::{Message, Secp256k1, XOnlyPublicKey, schnorr::Signature},
};
use sha2::{Digest, Sha256};

use super::claim_template::{MAX_TEMPLATE_BYTES, MatchedClaim};

pub const MAX_CLAIM_BYTES: usize = MAX_TEMPLATE_BYTES;
pub const MAX_BLOCK_BYTES: usize = 4_000_000;

#[derive(Clone, Copy)]
pub struct Capture<'a> {
    pub bytes: &'a [u8],
    pub sha256: [u8; 32],
}

#[derive(Clone, Copy)]
pub struct BlockCapture<'a> {
    pub hash: BlockHash,
    pub capture: Capture<'a>,
}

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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Inclusion {
    pub block: BlockHash,
    pub index: usize,
    pub block_sha256: [u8; 32],
    pub spent_outpoint: OutPoint,
    pub funding_index: Option<usize>,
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
    if capture.bytes.len() > MAX_CLAIM_BYTES {
        return Err(Error::Size);
    }
    if <[u8; 32]>::from(Sha256::digest(capture.bytes)) != capture.sha256 {
        return Err(Error::Digest);
    }
    let mut transaction: Transaction = deserialize(capture.bytes).map_err(|_| Error::Encoding)?;
    if serialize(&transaction) != capture.bytes {
        return Err(Error::Encoding);
    }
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
    let inclusion = block.map(|block| check_block(&transaction, txid, spent_outpoint, block)).transpose()?;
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

fn check_block(
    transaction: &Transaction, txid: Txid, spent_outpoint: OutPoint, selected: BlockCapture<'_>,
) -> Result<Inclusion, Error> {
    let capture = selected.capture;
    if capture.bytes.len() > MAX_BLOCK_BYTES {
        return Err(Error::BlockSize);
    }
    if <[u8; 32]>::from(Sha256::digest(capture.bytes)) != capture.sha256 {
        return Err(Error::BlockDigest);
    }
    let block: Block = deserialize(capture.bytes).map_err(|_| Error::BlockEncoding)?;
    if serialize(&block) != capture.bytes || block.weight().to_wu() > MAX_BLOCK_BYTES as u64 {
        return Err(Error::BlockEncoding);
    }
    if block.block_hash() != selected.hash {
        return Err(Error::BlockHeader);
    }
    if !block.check_merkle_root() {
        return Err(Error::TransactionRoot);
    }
    let mut ids = HashSet::with_capacity(block.txdata.len());
    let mut member = None;
    let mut funding_index = None;
    for (index, candidate) in block.txdata.iter().enumerate() {
        let id = candidate.compute_txid();
        if candidate.is_coinbase() != (index == 0) || !ids.insert(id) {
            return Err(Error::BlockTransactions);
        }
        if id == txid {
            member = Some((index, candidate));
        }
        if id == spent_outpoint.txid {
            funding_index = Some(index);
        }
    }
    let (index, member) = member.ok_or(Error::TransactionMissing)?;
    if member != transaction {
        return Err(Error::DifferentWitness);
    }
    if !block.check_witness_commitment() {
        return Err(Error::BlockWitnessCommitment);
    }
    Ok(Inclusion { block: selected.hash, index, block_sha256: capture.sha256, spent_outpoint, funding_index })
}
