//! Retain and replay one bounded account-block lookup by its selected hash.

use std::io;

use sha2::{Digest, Sha256};

use crate::{
    Hash,
    archive::ExchangeArchive,
    rpc::{RpcBlock, RpcError},
    scan::{self, MAX_REPLY_BYTES, ObservationSource, Receipt, ScanError},
};

mod submission;
pub use submission::{SubmissionError, SubmissionExchange, SubmissionRequest};

#[derive(Clone, Copy)]
pub struct Selection {
    pub source_id: Hash,
    pub request_id: u64,
    pub block_hash: Hash,
}

#[derive(Debug)]
pub enum Error {
    Selection,
    SourceMismatch,
    Read(io::Error),
    Envelope(ScanError),
    Block(RpcError),
    BlockHash,
    Descendants,
    Retention(io::Error),
}

/// Exact account object bytes tied to the retained read receipt.
pub struct AccountCapture {
    pub receipt: Receipt,
    pub body: Vec<u8>,
}

fn checked_hash(wire: &RpcBlock, children: &[Hash]) -> Result<Hash, Error> {
    let data = wire.data().map_err(Error::Block)?;
    let block = wire.fields(&data, children).map_err(Error::Block)?;
    let hash = block.computed_hash();
    if hash == [0; 32] || wire.advertised_hash().map_err(Error::Block)? != hash {
        return Err(Error::BlockHash);
    }
    Ok(hash)
}

fn check_account(body: &[u8], selected: Hash) -> Result<(), Error> {
    let wire = RpcBlock::parse(body).map_err(Error::Block)?;
    let children = wire
        .descendant_blocks
        .iter()
        .map(|raw| {
            let child = RpcBlock::parse(raw.get().as_bytes()).map_err(Error::Block)?;
            if !child.descendant_blocks.is_empty() {
                return Err(Error::Descendants);
            }
            checked_hash(&child, &[])
        })
        .collect::<Result<Vec<_>, _>>()?;
    if checked_hash(&wire, &children)? != selected {
        return Err(Error::BlockHash);
    }
    Ok(())
}

/// Look up one caller-selected hash and retain the exact request and response before returning.
/// A null reply records no capture and supplies no conclusion about chain state.
pub fn fetch<S: ObservationSource>(
    source: &mut S,
    selected: Selection,
) -> Result<Option<AccountCapture>, Error> {
    if selected.source_id == [0; 32] || selected.request_id == 0 || selected.block_hash == [0; 32] {
        return Err(Error::Selection);
    }
    if source.source_id() != selected.source_id {
        return Err(Error::SourceMismatch);
    }
    let request = scan::account_by_hash_request(selected.request_id, selected.block_hash);
    let reply = source
        .read(&request, MAX_REPLY_BYTES)
        .map_err(Error::Read)?;
    if source.source_id() != selected.source_id {
        return Err(Error::SourceMismatch);
    }
    let raw = scan::checked_result(&reply, selected.request_id).map_err(Error::Envelope)?;
    if raw.get() == "null" {
        return Ok(None);
    }
    let body = raw.get().as_bytes();
    check_account(body, selected.block_hash)?;
    let receipt = Receipt {
        source_id: selected.source_id,
        request_digest: Sha256::digest(&request).into(),
        reply_digest: Sha256::digest(&reply).into(),
        capture_digest: Sha256::digest(body).into(),
        block_hash: selected.block_hash,
    };
    source
        .retain_match(&receipt, &request, &reply)
        .map_err(Error::Retention)?;
    Ok(Some(AccountCapture {
        receipt,
        body: body.to_vec(),
    }))
}

/// Replay a retained by-hash exchange from the operator's selected source.
pub fn load(
    archive: &ExchangeArchive,
    source_id: Hash,
    digest: &Hash,
) -> Result<AccountCapture, Error> {
    let exchange = archive.load(digest).map_err(Error::Retention)?;
    if exchange.receipt.source_id != source_id {
        return Err(Error::SourceMismatch);
    }
    let raw = scan::checked_by_hash_result(
        &exchange.request,
        &exchange.reply,
        exchange.receipt.block_hash,
    )
    .map_err(Error::Envelope)?;
    let body = raw.get().as_bytes();
    check_account(body, exchange.receipt.block_hash)?;
    Ok(AccountCapture {
        receipt: exchange.receipt,
        body: body.to_vec(),
    })
}
