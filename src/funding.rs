//! Observe fixed-recipient PTLC funding inside a selected momentum view.

use ptlc_crypto_core::{
    nom_send::{AccountBlock, SendError},
    nom_unlock::PTLC_CONTRACT,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::{
    Hash, PreparedTerms,
    payout::{Asset, Opening as AssetOpening},
    rpc::{RpcBlock, RpcError},
    view::{self, AccountHeader, Leg, MomentumId, View},
};

const CREATE: [u8; 4] = [0x22, 0xce, 0xc8, 0xee];
const BIP340_POINT_TYPE: u8 = 1;
const SECP256K1_POINT_TYPE: u8 = 2;
const CONTRACT_RECEIVE: u64 = 5;
const SUCCESS: [u8; 8] = 1u64.to_be_bytes();

pub mod entry;

#[derive(Clone, Copy)]
pub struct Deposit {
    pub funder: [u8; 20],
    pub expires_at: u64,
}

/// Open the context digest used by the economic agreement.
pub struct Opening {
    pub context_root: Hash,
    pub short: Deposit,
    pub long: Deposit,
    pub minimum_gap_seconds: u64,
}

impl Opening {
    pub fn context_digest(&self) -> Hash {
        let mut hash = Sha256::new();
        hash.update(b"Zenon/PTLC/NoM/funding-context/v1\0");
        hash.update(self.context_root);
        for deposit in [self.short, self.long] {
            hash.update(deposit.funder);
            hash.update(deposit.expires_at.to_be_bytes());
        }
        hash.update(self.minimum_gap_seconds.to_be_bytes());
        hash.finalize().into()
    }

    fn is_valid(&self) -> bool {
        self.context_root != [0; 32]
            && self.minimum_gap_seconds != 0
            && self
                .long
                .expires_at
                .checked_sub(self.short.expires_at)
                .is_some_and(|gap| gap >= self.minimum_gap_seconds)
            && [self.short, self.long].iter().all(|deposit| {
                deposit.funder[0] == 0
                    && deposit.funder != [0; 20]
                    && (1..=i64::MAX as u64).contains(&deposit.expires_at)
            })
    }

    fn is_bound_to(&self, terms: &PreparedTerms, assets: &AssetOpening) -> bool {
        self.is_valid()
            && self.context_digest() == assets.context_digest
            && assets.matches(terms.agreement_digest)
    }

    /// Compare delay bounds for a prospective path through the short contract receive.
    ///
    /// The reference time and delay bounds are assumptions supplied by the caller.
    /// A positive margin conveys no admission, settlement, or action authority.
    pub fn disclosure_timing(
        &self,
        terms: &PreparedTerms,
        assets: &AssetOpening,
        reference_time: u64,
        budget: DisclosureBudget,
    ) -> Result<DisclosureTiming, TimingError> {
        self.disclosure_timing_with_observation(
            terms,
            assets,
            reference_time,
            SendConfirmedDisclosureBudget {
                short_confirmation_seconds: budget.short_confirmation_seconds,
                long_confirmation_seconds: budget.long_confirmation_seconds,
            },
            Some(budget.short_execution_observation_seconds),
        )
    }

    /// Compare prospective bounds for a long handoff after the verified short send.
    ///
    /// The short budget covers obtaining and verifying the selected confirmation.
    /// A positive margin conveys no admission, settlement, or action authority.
    pub fn send_confirmed_disclosure_timing(
        &self,
        terms: &PreparedTerms,
        assets: &AssetOpening,
        reference_time: u64,
        budget: SendConfirmedDisclosureBudget,
    ) -> Result<DisclosureTiming, TimingError> {
        self.disclosure_timing_with_observation(terms, assets, reference_time, budget, None)
    }

    fn disclosure_timing_with_observation(
        &self,
        terms: &PreparedTerms,
        assets: &AssetOpening,
        reference_time: u64,
        budget: SendConfirmedDisclosureBudget,
        observation_seconds: Option<u64>,
    ) -> Result<DisclosureTiming, TimingError> {
        if !self.is_bound_to(terms, assets) {
            return Err(TimingError::Agreement);
        }
        if [
            reference_time,
            budget.short_confirmation_seconds,
            budget.long_confirmation_seconds,
        ]
        .contains(&0)
            || observation_seconds == Some(0)
        {
            return Err(TimingError::Policy);
        }
        let short_bound = reference_time
            .checked_add(budget.short_confirmation_seconds)
            .ok_or(TimingError::Overflow)?;
        let long_bound = short_bound
            .checked_add(observation_seconds.unwrap_or(0))
            .and_then(|time| time.checked_add(budget.long_confirmation_seconds))
            .ok_or(TimingError::Overflow)?;
        Ok(DisclosureTiming {
            short: ConfirmationWindow {
                bound: short_bound,
                expires_at: self.short.expires_at,
            },
            long: ConfirmationWindow {
                bound: long_bound,
                expires_at: self.long.expires_at,
            },
        })
    }
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisclosureBudget {
    pub short_confirmation_seconds: u64,
    pub short_execution_observation_seconds: u64,
    pub long_confirmation_seconds: u64,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendConfirmedDisclosureBudget {
    pub short_confirmation_seconds: u64,
    pub long_confirmation_seconds: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimingError {
    Agreement,
    Policy,
    Overflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfirmationWindow {
    pub bound: u64,
    pub expires_at: u64,
}

impl ConfirmationWindow {
    /// The confirming context must be strictly earlier than expiration.
    pub fn fits(self) -> bool {
        self.bound < self.expires_at
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DisclosureTiming {
    pub short: ConfirmationWindow,
    pub long: ConfirmationWindow,
}

#[derive(Debug)]
pub enum Error {
    Terms,
    Rpc(RpcError),
    View(view::Error),
    SendProfile,
    CreateArguments,
    Authorization,
    Send(SendError),
    ReceiveProfile,
    ExecutionStatus,
    Confirmation,
    ExpiredAtConfirmation,
}

impl From<RpcError> for Error {
    fn from(error: RpcError) -> Self {
        Self::Rpc(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Observation {
    SendOutsideView(AccountHeader),
    AwaitingReceive {
        send_included_at: MomentumId,
    },
    ReceiveOutsideView {
        send_included_at: MomentumId,
        receive: AccountHeader,
    },
    AcceptedInView {
        send_included_at: MomentumId,
        receive: AccountHeader,
        receive_included_at: MomentumId,
    },
}

pub(crate) enum CreatePoint<'a> {
    Bip340(&'a [u8; 32]),
    Secp256k1(&'a [u8; 33]),
}

pub(crate) struct CreateSelection<'a> {
    pub(crate) chain_id: u64,
    pub(crate) entry_id: Hash,
    pub(crate) recipient: [u8; 20],
    pub(crate) deposit: Deposit,
    pub(crate) asset: Asset,
    pub(crate) point: CreatePoint<'a>,
}

fn create_data(selected: &CreateSelection<'_>) -> Vec<u8> {
    let (point_type, point): (u8, &[u8]) = match selected.point {
        CreatePoint::Bip340(point) => (BIP340_POINT_TYPE, point),
        CreatePoint::Secp256k1(point) => (SECP256K1_POINT_TYPE, point),
    };
    let mut data = vec![0; 164 + point.len().next_multiple_of(32)];
    data[..4].copy_from_slice(&CREATE);
    data[28..36].copy_from_slice(&selected.deposit.expires_at.to_be_bytes());
    data[67] = point_type;
    data[99] = 128; // Point bytes offset after four head words.
    data[112..132].copy_from_slice(&selected.recipient);
    data[163] = point.len() as u8;
    data[164..164 + point.len()].copy_from_slice(point);
    data
}

fn acknowledgement(fields: &AccountBlock<'_>) -> MomentumId {
    MomentumId {
        height: fields.momentum_height,
        hash: fields.momentum_hash,
    }
}

fn verify_send(
    raw: &[u8],
    chain_id: u64,
    leg: &crate::Leg,
    deposit: Deposit,
    asset: Asset,
) -> Result<(AccountHeader, MomentumId), Error> {
    verify_create_send(
        raw,
        CreateSelection {
            chain_id,
            entry_id: leg.entry_id,
            recipient: leg.recipient,
            deposit,
            asset,
            point: CreatePoint::Bip340(&leg.point_lock),
        },
    )
}

pub(crate) fn verify_create_send(
    raw: &[u8],
    selected: CreateSelection<'_>,
) -> Result<(AccountHeader, MomentumId), Error> {
    let wire = RpcBlock::parse(raw)?;
    let data = wire.data()?;
    let fields = wire.fields(&data, &[])?;
    if fields.chain_id != selected.chain_id
        || fields.sender != selected.deposit.funder
        || fields.destination != PTLC_CONTRACT
        || fields.amount != selected.asset.amount
        || fields.token != selected.asset.token
        || fields.height == 0
        || (fields.height == 1) != (fields.previous_hash == [0; 32])
        || !wire.descendant_blocks.is_empty()
    {
        return Err(Error::SendProfile);
    }
    if data != create_data(&selected) {
        return Err(Error::CreateArguments);
    }
    let (key, signature) = wire.authorization()?;
    let key = key.try_into().map_err(|_| Error::Authorization)?;
    let signature = signature.try_into().map_err(|_| Error::Authorization)?;
    fields
        .verify(
            &selected.entry_id,
            &wire.advertised_hash()?,
            &key,
            &signature,
        )
        .map_err(Error::Send)?;
    let header = AccountHeader {
        address: fields.sender,
        height: fields.height,
        hash: selected.entry_id,
    };
    Ok((header, acknowledgement(&fields)))
}

fn verify_receive(
    raw: &[u8],
    chain_id: u64,
    send_hash: Hash,
) -> Result<(AccountHeader, MomentumId), Error> {
    let wire = RpcBlock::parse(raw)?;
    let data = wire.data()?;
    if data != SUCCESS {
        return Err(Error::ExecutionStatus);
    }
    let fields = wire.fields(&data, &[])?;
    if fields.version != 1
        || fields.chain_id != chain_id
        || fields.block_type != CONTRACT_RECEIVE
        || fields.sender != PTLC_CONTRACT
        || fields.height == 0
        || (fields.height == 1) != (fields.previous_hash == [0; 32])
        || fields.from_block_hash != send_hash
        || fields.amount != [0; 32]
        || fields.token != [0; 10]
        || fields.destination != [0; 20]
        || fields.fused_plasma != 0
        || fields.difficulty != 0
        || fields.nonce != [0; 8]
        || !wire.descendant_blocks.is_empty()
    {
        return Err(Error::ReceiveProfile);
    }
    let (key, signature) = wire.authorization()?;
    if !key.is_empty() || !signature.is_empty() {
        return Err(Error::Authorization);
    }
    let hash = fields.computed_hash();
    if hash == [0; 32] || wire.advertised_hash()? != hash {
        return Err(Error::ReceiveProfile);
    }
    Ok((
        AccountHeader {
            address: fields.sender,
            height: fields.height,
            hash,
        },
        acknowledgement(&fields),
    ))
}

/// Check a signed Create and, when supplied, its successful contract receive.
/// Funding observation does not admit recovery terms or certify the view's authority.
pub fn observed_funding(
    terms: &PreparedTerms,
    view: &View,
    leg: Leg,
    funding: &Opening,
    assets: &AssetOpening,
    send: &[u8],
    receive: Option<&[u8]>,
) -> Result<Observation, Error> {
    observe_with_acknowledgment(terms, view, leg, funding, assets, send, receive)
        .map(|(observation, _)| observation)
}

// Return the acknowledgment authenticated by the exact signed Create.
pub(crate) fn observe_with_acknowledgment(
    terms: &PreparedTerms,
    view: &View,
    leg: Leg,
    funding: &Opening,
    assets: &AssetOpening,
    send: &[u8],
    receive: Option<&[u8]>,
) -> Result<(Observation, MomentumId), Error> {
    if view.chain_id() != terms.chain_id || !funding.is_bound_to(terms, assets) {
        return Err(Error::Terms);
    }
    let (selected, deposit, asset) = match leg {
        Leg::Short => (&terms.short, funding.short, assets.short),
        Leg::Long => (&terms.long, funding.long, assets.long),
    };
    let (send, acknowledged) = verify_send(send, terms.chain_id, selected, deposit, asset)?;
    let observation = check_confirmation(
        view,
        terms.chain_id,
        deposit.expires_at,
        send,
        acknowledged,
        receive,
    )?;
    Ok((observation, acknowledged))
}

pub(crate) fn check_confirmation(
    view: &View,
    chain_id: u64,
    expires_at: u64,
    send: AccountHeader,
    acknowledged: MomentumId,
    receive: Option<&[u8]>,
) -> Result<Observation, Error> {
    let Some(send_included_at) = view.membership(&send).map_err(Error::View)? else {
        return Ok(Observation::SendOutsideView(send));
    };
    if acknowledged.height >= send_included_at.height || !view.contains_momentum(acknowledged) {
        return Err(Error::Confirmation);
    }
    let Some(raw) = receive else {
        return Ok(Observation::AwaitingReceive { send_included_at });
    };
    let (receive, execution_context) = verify_receive(raw, chain_id, send.hash)?;
    let Some(receive_included_at) = view.membership(&receive).map_err(Error::View)? else {
        return Ok(Observation::ReceiveOutsideView {
            send_included_at,
            receive,
        });
    };
    if receive_included_at.height <= send_included_at.height
        || execution_context != send_included_at
    {
        return Err(Error::Confirmation);
    }
    let confirmed_at = view
        .momentum_timestamp(send_included_at)
        .ok_or(Error::Confirmation)?;
    if confirmed_at >= expires_at {
        return Err(Error::ExpiredAtConfirmation);
    }
    Ok(Observation::AcceptedInView {
        send_included_at,
        receive,
        receive_included_at,
    })
}

#[cfg(test)]
mod tests;
