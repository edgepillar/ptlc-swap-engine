//! Match bounded public Bitcoin spend captures and their witness commitments.

use std::collections::HashSet;

use bitcoin::{
    Block, BlockHash, OutPoint, Transaction, Txid,
    consensus::{deserialize, serialize},
};
use sha2::{Digest, Sha256};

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

pub(super) fn transaction(capture: Capture<'_>, limit: usize) -> Result<Transaction, Error> {
    if capture.bytes.len() > limit {
        return Err(Error::Size);
    }
    if <[u8; 32]>::from(Sha256::digest(capture.bytes)) != capture.sha256 {
        return Err(Error::Digest);
    }
    let transaction: Transaction = deserialize(capture.bytes).map_err(|_| Error::Encoding)?;
    if serialize(&transaction) != capture.bytes {
        return Err(Error::Encoding);
    }
    Ok(transaction)
}

pub(super) fn check_block(
    transaction: &Transaction,
    txid: Txid,
    spent_outpoint: OutPoint,
    selected: BlockCapture<'_>,
) -> Result<Inclusion, Error> {
    let (block, ids) = checked_block(selected)?;
    let index = ids
        .iter()
        .position(|id| *id == txid)
        .ok_or(Error::TransactionMissing)?;
    if &block.txdata[index] != transaction {
        return Err(Error::DifferentWitness);
    }
    let funding_index = ids.iter().position(|id| *id == spent_outpoint.txid);
    Ok(Inclusion {
        block: selected.hash,
        index,
        block_sha256: selected.capture.sha256,
        spent_outpoint,
        funding_index,
    })
}

pub(super) fn checked_block(selected: BlockCapture<'_>) -> Result<(Block, Vec<Txid>), Error> {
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
    let mut unique = HashSet::with_capacity(block.txdata.len());
    let mut ids = Vec::with_capacity(block.txdata.len());
    for (index, candidate) in block.txdata.iter().enumerate() {
        let id = candidate.compute_txid();
        if candidate.is_coinbase() != (index == 0) || !unique.insert(id) {
            return Err(Error::BlockTransactions);
        }
        ids.push(id);
    }
    if !block.check_witness_commitment() {
        return Err(Error::BlockWitnessCommitment);
    }
    Ok((block, ids))
}
