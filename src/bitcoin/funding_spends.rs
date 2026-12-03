//! Inspect an exact full-block archive from a matched funding block to the selected tip.

use bitcoin::{BlockHash, Txid, Wtxid, consensus::serialize, hashes::Hash};
use sha2::{Digest, Sha256};

use super::{funding_proof::MatchedOutput, refund_context::{MAX_HEADER_WINDOW_BYTES, Window}, spend_capture};

pub const MAX_BLOCKS: usize = 64;
pub const MAX_ARCHIVE_BYTES: usize = 32 * 1024 * 1024;
const MAX_SPEND_REFERENCES: usize = 64;
const HEADER_BYTES: usize = 80;

#[derive(Clone, Copy)]
pub struct BlockPin<'a> {
    pub height: u32,
    pub block: spend_capture::BlockCapture<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Window,
    Coverage,
    Size,
    BlockPosition(u32),
    Block { height: u32, error: spend_capture::Error },
    FundingPosition,
    FundingCapture,
    FundingRepeated(u32),
    SpendLimit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Spend {
    pub txid: Txid,
    pub wtxid: Wtxid,
    pub block: BlockHash,
    pub height: u32,
    pub transaction_index: usize,
    pub input_index: usize,
    pub before_funding: bool,
}

pub struct Review {
    pub archive_sha256: [u8; 32],
    pub block_count: usize,
    pub spends: Vec<Spend>,
}

/// Check complete coverage in an already verified header window. This
/// enumerates references to one outpoint without a full UTXO or script check.
pub fn review(
    funding: &MatchedOutput, window: &Window, header_bytes: &[u8], archive: &[BlockPin<'_>],
) -> Result<Review, Error> {
    let funding_report = funding.report();
    let inclusion = funding_report.inclusion.ok_or(Error::FundingPosition)?;
    let headers = header_bytes.chunks_exact(HEADER_BYTES);
    let window_count = window.tip.height.checked_sub(window.anchor.height)
        .and_then(|distance| distance.checked_add(1)).ok_or(Error::Window)? as usize;
    if header_bytes.len() > MAX_HEADER_WINDOW_BYTES || !headers.remainder().is_empty()
        || headers.len() != window_count || <[u8; 32]>::from(Sha256::digest(header_bytes)) != window.header_bytes_sha256
    {
        return Err(Error::Window);
    }
    let offset = window.funding_height.checked_sub(window.anchor.height).ok_or(Error::Window)? as usize;
    let coverage = window_count.checked_sub(offset).ok_or(Error::Window)?;
    if coverage == 0 || coverage > MAX_BLOCKS || archive.len() != coverage {
        return Err(Error::Coverage);
    }
    let total_bytes = archive.iter().try_fold(0usize, |sum, pin| sum.checked_add(pin.block.capture.bytes.len()))
        .ok_or(Error::Size)?;
    if total_bytes > MAX_ARCHIVE_BYTES {
        return Err(Error::Size);
    }

    let mut archive_digest = Sha256::new();
    archive_digest.update(b"Zenon/PTLC/Bitcoin/funding-block-archive/v1\0");
    archive_digest.update(window.header_bytes_sha256);
    archive_digest.update(funding_report.outpoint.txid.to_byte_array());
    archive_digest.update(funding_report.outpoint.vout.to_be_bytes());
    archive_digest.update((archive.len() as u32).to_be_bytes());
    let mut spends = Vec::new();
    for (position, (raw_header, pin)) in headers.skip(offset).zip(archive).enumerate() {
        let height = window.funding_height + position as u32;
        if pin.height != height || pin.block.hash != BlockHash::hash(raw_header) {
            return Err(Error::BlockPosition(height));
        }
        let (block, ids) = spend_capture::checked_block(pin.block)
            .map_err(|error| Error::Block { height, error })?;
        let funding_index = inclusion.proof_index as usize;
        if position == 0 {
            if inclusion.block_hash != pin.block.hash || ids.get(funding_index) != Some(&funding_report.outpoint.txid) {
                return Err(Error::FundingPosition);
            }
            let digest = Sha256::digest(serialize(&block.txdata[funding_index]));
            if <[u8; 32]>::from(digest) != funding_report.transaction_sha256 {
                return Err(Error::FundingCapture);
            }
        } else if ids.contains(&funding_report.outpoint.txid) {
            return Err(Error::FundingRepeated(height));
        }
        archive_digest.update(height.to_be_bytes());
        archive_digest.update(pin.block.hash.to_byte_array());
        archive_digest.update(pin.block.capture.sha256);
        for (transaction_index, (transaction, txid)) in block.txdata.iter().zip(ids).enumerate().skip(1) {
            let matching_inputs = transaction.input.iter().enumerate()
                .filter(|(_, input)| input.previous_output == funding_report.outpoint);
            for (input_index, _) in matching_inputs {
                if spends.len() == MAX_SPEND_REFERENCES {
                    return Err(Error::SpendLimit);
                }
                spends.push(Spend {
                    txid, wtxid: transaction.compute_wtxid(), block: pin.block.hash, height,
                    transaction_index, input_index, before_funding: position == 0 && transaction_index < funding_index,
                });
            }
        }
    }
    Ok(Review { archive_sha256: archive_digest.finalize().into(), block_count: archive.len(), spends })
}
