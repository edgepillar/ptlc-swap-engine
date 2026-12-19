//! Offline matching of a selected outpoint and optional block proof.

use bitcoin::{
    BlockHash, MerkleBlock, OutPoint, Transaction, TxOut,
    consensus::{deserialize, serialize},
};
use ptlc_crypto_core::VerificationKey;
use sha2::{Digest, Sha256};

use super::{Contract, RefundLocktime};

pub const MAX_TRANSACTION_BYTES: usize = 4_000_000;
pub const MAX_PROOF_BYTES: usize = 1_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    TransactionSize,
    TransactionEncoding,
    /// A coinbase output can be spent only 100 blocks after its own, which
    /// can hold a claim back past the refund locktime.
    Coinbase,
    TransactionId,
    OutputIndex,
    Output(super::Error),
    ProofSize,
    ProofEncoding,
    BlockHash,
    MerkleTree,
    TransactionMatch,
}

/// A retained Bitcoin Core gettxoutproof payload and an independently selected block hash.
#[derive(Clone, Copy)]
pub struct Proof<'a> {
    pub block_hash: BlockHash,
    pub bytes: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Inclusion {
    pub block_hash: BlockHash,
    pub proof_index: u32,
    pub proof_sha256: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Review {
    pub outpoint: OutPoint,
    pub transaction_sha256: [u8; 32],
    pub output_sha256: [u8; 32],
    pub inclusion: Option<Inclusion>,
}

/// An output matched to the selected transaction, outpoint and contract.
pub struct MatchedOutput {
    report: Review,
    pub(super) previous_output: TxOut,
    pub(super) claim_leaf: [u8; 32],
    pub(super) alice_xonly: [u8; 32],
    pub(super) bob_xonly: [u8; 32],
    pub(super) claim_script: [u8; 68],
    pub(super) claim_control: [u8; 65],
    pub(super) refund_leaf: [u8; 32],
    pub(super) refund_script: Vec<u8>,
    pub(super) refund_control: [u8; 65],
    pub(super) refund_locktime: RefundLocktime,
}

pub(super) enum PayoutError {
    Key,
    Recipient,
    Fee,
}

impl MatchedOutput {
    pub fn report(&self) -> Review {
        self.report
    }

    pub(super) fn match_payout(
        &self,
        output: &TxOut,
        recipient: [u8; 32],
        fee_sat: u64,
    ) -> Result<u64, PayoutError> {
        VerificationKey::from_bytes(recipient).map_err(|_| PayoutError::Key)?;
        let mut script = [0; 34];
        script[..2].copy_from_slice(&[0x51, 32]);
        script[2..].copy_from_slice(&recipient);
        if output.script_pubkey.as_bytes() != script
            || output.script_pubkey == self.previous_output.script_pubkey
        {
            return Err(PayoutError::Recipient);
        }
        let amount = self
            .previous_output
            .value
            .to_sat()
            .checked_sub(fee_sat)
            .filter(|amount| *amount > 0)
            .ok_or(PayoutError::Fee)?;
        if output.value.to_sat() != amount {
            return Err(PayoutError::Fee);
        }
        Ok(amount)
    }
}

/// Match the exact selected output and optionally the transaction ID's membership
/// under the selected header. Membership leaves witness validity, header chain
/// selection, confirmation depth and unspent status unresolved.
pub fn review(
    contract: &Contract,
    outpoint: OutPoint,
    bytes: &[u8],
    proof: Option<Proof<'_>>,
) -> Result<Review, Error> {
    Ok(match_output(contract, outpoint, bytes, proof)?.report())
}

/// Retain the exact previous output and committed claim and refund paths.
pub fn match_output(
    contract: &Contract,
    outpoint: OutPoint,
    bytes: &[u8],
    proof: Option<Proof<'_>>,
) -> Result<MatchedOutput, Error> {
    if bytes.len() > MAX_TRANSACTION_BYTES {
        return Err(Error::TransactionSize);
    }
    let transaction: Transaction = deserialize(bytes).map_err(|_| Error::TransactionEncoding)?;
    if transaction.input.is_empty() || serialize(&transaction) != bytes {
        return Err(Error::TransactionEncoding);
    }
    if transaction.is_coinbase() {
        return Err(Error::Coinbase);
    }
    if transaction.compute_txid() != outpoint.txid {
        return Err(Error::TransactionId);
    }
    let index = usize::try_from(outpoint.vout).map_err(|_| Error::OutputIndex)?;
    let output = transaction.output.get(index).ok_or(Error::OutputIndex)?;
    let encoded_output = serialize(output);
    contract
        .verify_funding_output(&encoded_output)
        .map_err(Error::Output)?;
    let inclusion = proof
        .map(|proof| check_inclusion(outpoint, proof))
        .transpose()?;
    let [claim_leaf, refund_leaf] = contract.commitment().leaf_hashes();
    let [claim_control, refund_control] = contract.commitment().control_blocks();
    Ok(MatchedOutput {
        report: Review {
            outpoint,
            transaction_sha256: Sha256::digest(bytes).into(),
            output_sha256: Sha256::digest(encoded_output).into(),
            inclusion,
        },
        previous_output: output.clone(),
        claim_leaf,
        alice_xonly: contract.alice_xonly,
        bob_xonly: contract.bob_xonly,
        claim_script: contract.claim,
        claim_control,
        refund_leaf,
        refund_script: contract.refund.clone(),
        refund_control,
        refund_locktime: contract.refund_locktime(),
    })
}

fn check_inclusion(outpoint: OutPoint, proof: Proof<'_>) -> Result<Inclusion, Error> {
    if proof.bytes.len() > MAX_PROOF_BYTES {
        return Err(Error::ProofSize);
    }
    let block: MerkleBlock = deserialize(proof.bytes).map_err(|_| Error::ProofEncoding)?;
    if block.header.block_hash() != proof.block_hash {
        return Err(Error::BlockHash);
    }
    let mut matches = Vec::new();
    let mut indexes = Vec::new();
    block
        .extract_matches(&mut matches, &mut indexes)
        .map_err(|_| Error::MerkleTree)?;
    let mut selected = matches
        .iter()
        .zip(indexes)
        .filter(|(txid, _)| **txid == outpoint.txid);
    let (_, proof_index) = selected.next().ok_or(Error::TransactionMatch)?;
    if selected.next().is_some() {
        return Err(Error::TransactionMatch);
    }
    Ok(Inclusion {
        block_hash: proof.block_hash,
        proof_index,
        proof_sha256: Sha256::digest(proof.bytes).into(),
    })
}
