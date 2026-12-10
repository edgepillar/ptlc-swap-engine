//! Observe the ordinary creator-only PTLC reclaim path in a checked view.

use ptlc_crypto_core::{nom_send::SendError, nom_unlock::PTLC_CONTRACT};
use sha2::{Digest, Sha256};

use crate::{
    Hash, PreparedTerms, funding, payout,
    rpc::{RpcBlock, RpcError},
    view::{AccountHeader, Leg, MomentumId, RetainedSend, View},
};

const RECLAIM: [u8; 4] = [0x7e, 0x00, 0x3c, 0x8d];

#[derive(Clone, Copy)]
pub struct Send<'a> {
    pub block_json: &'a [u8],
    pub capture_digest: Hash,
    pub block_hash: Hash,
}

/// Observations supplied for an independently selected reclaim attempt.
#[derive(Clone, Copy)]
pub struct Attempt<'a> {
    pub send: Option<Send<'a>>,
    pub contract_receive: Option<&'a [u8]>,
    pub funder_receive: Option<&'a [u8]>,
}

pub struct Evidence<'a> {
    pub create: &'a [u8],
    pub create_receive: Option<&'a [u8]>,
    pub send: Option<Send<'a>>,
    pub contract_receive: Option<&'a [u8]>,
    pub funder_receive: Option<&'a [u8]>,
}

#[derive(Debug)]
pub enum Error {
    Funding(funding::Error),
    Rpc(RpcError),
    CaptureDigest,
    SendFields,
    Arguments,
    Authorization,
    Send(SendError),
    Payout(payout::Error),
    FundingAfterReclaim,
    ReclaimNotDue,
    ContractOrder,
}

impl From<RpcError> for Error {
    fn from(error: RpcError) -> Self {
        Self::Rpc(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(
    clippy::large_enum_variant,
    reason = "Phase 1 code, frozen: the change would alter its public API"
)]
pub enum Progress {
    AwaitingFundingAcceptance,
    AwaitingReclaimSend,
    SendOutsideView(AccountHeader),
    InView {
        send_included_at: MomentumId,
        refund: payout::Observation,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    pub funding: funding::Observation,
    pub reclaim: Progress,
}

pub(crate) fn verify_send(
    selected: &Send<'_>,
    chain_id: u64,
    funder: [u8; 20],
    entry_id: Hash,
) -> Result<RetainedSend, Error> {
    let wire = RpcBlock::parse(selected.block_json)?;
    if <Hash>::from(Sha256::digest(selected.block_json)) != selected.capture_digest {
        return Err(Error::CaptureDigest);
    }
    let data = wire.data()?;
    let fields = wire.fields(&data, &[])?;
    if fields.chain_id != chain_id
        || fields.sender != funder
        || fields.destination != PTLC_CONTRACT
        || fields.amount != [0; 32]
        || fields.height == 0
        || (fields.height == 1) != (fields.previous_hash == [0; 32])
        || !wire.descendant_blocks.is_empty()
    {
        return Err(Error::SendFields);
    }
    if data.len() != 36 || data[..4] != RECLAIM || data[4..] != entry_id {
        return Err(Error::Arguments);
    }
    let (key, signature) = wire.authorization()?;
    let key = key.try_into().map_err(|_| Error::Authorization)?;
    let signature = signature.try_into().map_err(|_| Error::Authorization)?;
    fields
        .verify(
            &selected.block_hash,
            &wire.advertised_hash()?,
            &key,
            &signature,
        )
        .map_err(Error::Send)?;
    Ok(RetainedSend {
        header: AccountHeader {
            address: fields.sender,
            height: fields.height,
            hash: selected.block_hash,
        },
        acknowledged: MomentumId {
            height: fields.momentum_height,
            hash: fields.momentum_hash,
        },
        amount: fields.amount,
        previous_hash: Some(fields.previous_hash),
    })
}

struct ConfirmedCreation {
    receive: AccountHeader,
    included_at: MomentumId,
}

fn observe_verified_send(
    view: &View,
    send: &RetainedSend,
    creation: ConfirmedCreation,
    deposit: funding::Deposit,
    asset: payout::Asset,
    contract_receive: Option<&[u8]>,
    funder_receive: Option<&[u8]>,
) -> Result<Progress, Error> {
    let Some(send_included_at) = payout::confirmed_send(view, send).map_err(Error::Payout)? else {
        return Ok(Progress::SendOutsideView(send.header));
    };
    let checked = payout::checked_transfer(
        view,
        send.header.hash,
        send_included_at,
        deposit.funder,
        asset,
        contract_receive,
        funder_receive,
    )
    .map_err(Error::Payout)?;
    if let Some(paid) = checked.payout() {
        if creation.included_at.height > send_included_at.height {
            return Err(Error::FundingAfterReclaim);
        }
        let timestamp = view
            .momentum_timestamp(send_included_at)
            .ok_or(Error::ContractOrder)?;
        if timestamp < deposit.expires_at {
            return Err(Error::ReclaimNotDue);
        }
        if !checked.follows_creation(paid, creation.receive) {
            return Err(Error::ContractOrder);
        }
    }
    Ok(Progress::InView {
        send_included_at,
        refund: checked.outcome,
    })
}

/// Check a reclaim, its contract refund and an optional signed receive by the funder.
/// The selected funding must have used the ordinary fixed-recipient Create method.
pub fn observed_reclaim(
    terms: &PreparedTerms,
    view: &View,
    leg: Leg,
    funding_terms: &funding::Opening,
    assets: &payout::Opening,
    evidence: Evidence<'_>,
) -> Result<Observation, Error> {
    let funding = funding::observed_funding(
        terms,
        view,
        leg,
        funding_terms,
        assets,
        evidence.create,
        evidence.create_receive,
    )
    .map_err(Error::Funding)?;
    let attempt = Attempt {
        send: evidence.send,
        contract_receive: evidence.contract_receive,
        funder_receive: evidence.funder_receive,
    };
    let reclaim = observe_attempt(terms, view, leg, funding_terms, assets, funding, attempt)?;
    Ok(Observation { funding, reclaim })
}

pub(crate) fn observe_attempt(
    terms: &PreparedTerms,
    view: &View,
    leg: Leg,
    funding_terms: &funding::Opening,
    assets: &payout::Opening,
    funding: funding::Observation,
    attempt: Attempt<'_>,
) -> Result<Progress, Error> {
    let (entry_id, deposit, asset) = match leg {
        Leg::Short => (terms.short.entry_id, funding_terms.short, assets.short),
        Leg::Long => (terms.long.entry_id, funding_terms.long, assets.long),
    };
    let funding::Observation::AcceptedInView { .. } = funding else {
        return Ok(Progress::AwaitingFundingAcceptance);
    };
    let Some(raw) = attempt.send else {
        return Ok(Progress::AwaitingReclaimSend);
    };
    let send = verify_send(&raw, terms.chain_id, deposit.funder, entry_id)?;
    observe_selected(
        view,
        &send,
        funding,
        deposit,
        asset,
        attempt.contract_receive,
        attempt.funder_receive,
    )
}

pub(crate) fn observe_selected(
    view: &View,
    send: &RetainedSend,
    funding: funding::Observation,
    deposit: funding::Deposit,
    asset: payout::Asset,
    contract_receive: Option<&[u8]>,
    funder_receive: Option<&[u8]>,
) -> Result<Progress, Error> {
    let funding::Observation::AcceptedInView {
        receive,
        receive_included_at,
        ..
    } = funding
    else {
        return Ok(Progress::AwaitingFundingAcceptance);
    };
    let creation = ConfirmedCreation {
        receive,
        included_at: receive_included_at,
    };
    observe_verified_send(
        view,
        send,
        creation,
        deposit,
        asset,
        contract_receive,
        funder_receive,
    )
}

#[cfg(test)]
mod tests;
