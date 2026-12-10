//! Review the creator's selected Reclaim for the same type-2 Create.

use crate::{
    Hash, funding, reclaim as ordinary,
    view::{AccountHeader, MomentumId, View},
};

use super::{Capture, Terms, checked_digest};

pub struct Evidence<'a> {
    pub send: Capture<'a>,
    pub block_hash: Hash,
    pub contract_receive: Option<Capture<'a>>,
    pub funder_receive: Option<Capture<'a>>,
}

#[derive(Debug)]
pub enum Error {
    Capture,
    MissingContractReceive,
    Reclaim(ordinary::Error),
}

pub struct SelectedReview {
    pub send: AccountHeader,
    pub acknowledged: MomentumId,
    pub capture_sha256: Hash,
    pub contract_receive_sha256: Option<Hash>,
    pub funder_receive_sha256: Option<Hash>,
    pub progress: ordinary::Progress,
}

pub(super) fn review_selected(
    view: &View,
    terms: Terms,
    funding: funding::Observation,
    evidence: Evidence<'_>,
) -> Result<SelectedReview, Error> {
    if evidence.funder_receive.is_some() && evidence.contract_receive.is_none() {
        return Err(Error::MissingContractReceive);
    }
    let digest = |capture: Option<&Capture<'_>>| {
        capture
            .map(checked_digest)
            .transpose()
            .map_err(|_| Error::Capture)
    };
    let contract_receive_sha256 = digest(evidence.contract_receive.as_ref())?;
    let funder_receive_sha256 = digest(evidence.funder_receive.as_ref())?;
    let capture_sha256 = checked_digest(&evidence.send).map_err(|_| Error::Capture)?;
    let send = ordinary::Send {
        block_json: evidence.send.bytes,
        capture_digest: capture_sha256,
        block_hash: evidence.block_hash,
    };
    let verified =
        ordinary::verify_send(&send, terms.chain_id, terms.deposit.funder, terms.entry_id)
            .map_err(Error::Reclaim)?;
    let progress = ordinary::observe_selected(
        view,
        &verified,
        funding,
        terms.deposit,
        terms.asset,
        evidence.contract_receive.map(|capture| capture.bytes),
        evidence.funder_receive.map(|capture| capture.bytes),
    )
    .map_err(Error::Reclaim)?;
    Ok(SelectedReview {
        send: verified.header,
        acknowledged: verified.acknowledged,
        capture_sha256,
        contract_receive_sha256,
        funder_receive_sha256,
        progress,
    })
}

#[cfg(test)]
mod tests;
