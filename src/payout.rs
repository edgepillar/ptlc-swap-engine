//! Check a PTLC payout path inside a selected momentum view.

use ptlc_crypto_core::{nom_send::AccountBlock, nom_unlock::PTLC_CONTRACT};
use sha2::{Digest, Sha256};

use crate::{
    Hash, JournalEvidence, RecoveryJournal,
    rpc::{RpcBlock, RpcError},
    view::{self, AccountHeader, Leg, MomentumId, View},
};

const USER_RECEIVE: u64 = 3;
const CONTRACT_SEND: u64 = 4;
pub(crate) const CONTRACT_RECEIVE: u64 = 5;

#[derive(Clone, Copy)]
pub struct Asset {
    pub token: [u8; 10],
    pub amount: [u8; 32],
}

/// An opening of the economic terms selected when the journal was created.
/// The context digest binds any additional authenticated agreement fields.
pub struct Opening {
    pub context_digest: Hash,
    pub short: Asset,
    pub long: Asset,
}

impl Opening {
    pub fn agreement_digest(&self) -> Hash {
        let mut hash = Sha256::new();
        hash.update(b"Zenon/PTLC/NoM/payout-agreement/v1\0");
        hash.update(self.context_digest);
        for asset in [&self.short, &self.long] {
            hash.update(asset.token);
            hash.update(asset.amount);
        }
        hash.finalize().into()
    }

    pub(crate) fn matches(&self, agreement_digest: Hash) -> bool {
        self.context_digest != [0; 32]
            && self.agreement_digest() == agreement_digest
            && [&self.short, &self.long].iter().all(|asset| {
                asset.amount != [0; 32] && asset.amount[0] & 0x80 == 0 && asset.token != [0; 10]
            })
    }
}

#[derive(Debug)]
pub enum Error {
    Terms,
    View(view::Error),
    Rpc(RpcError),
    Hash,
    Link,
    ReceiveShape,
    Authorization,
    ExecutionStatus,
    Descendants,
    Payout,
    Confirmation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContractExecution {
    Success,
    MethodError,
}

impl ContractExecution {
    pub(crate) fn from_data(data: &[u8]) -> Result<Self, Error> {
        match data {
            [0, 0, 0, 0, 0, 0, 0, 1] => Ok(Self::Success),
            [0, 0, 0, 0, 0, 0, 0, 2] => Ok(Self::MethodError),
            _ => Err(Error::ExecutionStatus),
        }
    }
}

impl From<RpcError> for Error {
    fn from(error: RpcError) -> Self {
        Self::Rpc(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Component {
    UnlockSend,
    ContractReceive,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfirmedPayout {
    pub parent: AccountHeader,
    pub child: AccountHeader,
    pub included_at: MomentumId,
}

/// A result scoped to the supplied checked view.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Observation {
    OutsideView(Component),
    AwaitingContractReceive,
    MethodErrorInView {
        parent: AccountHeader,
        included_at: MomentumId,
    },
    PayoutInView(ConfirmedPayout),
    RecipientOutsideView {
        payout: ConfirmedPayout,
        receipt: AccountHeader,
    },
    RecipientInView {
        payout: ConfirmedPayout,
        receipt: AccountHeader,
        included_at: MomentumId,
    },
}

/// Signed receive evidence for a payout verified in the selected view.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CreditEvidence {
    ReceiveNotSupplied,
    SignedReceiveOutsideView {
        receipt: AccountHeader,
    },
    ReceiveInView {
        receipt: AccountHeader,
        included_at: MomentumId,
    },
}

impl Observation {
    pub fn credit_evidence(self) -> Option<CreditEvidence> {
        match self {
            Self::PayoutInView(_) => Some(CreditEvidence::ReceiveNotSupplied),
            Self::RecipientOutsideView { receipt, .. } => {
                Some(CreditEvidence::SignedReceiveOutsideView { receipt })
            }
            Self::RecipientInView {
                receipt,
                included_at,
                ..
            } => Some(CreditEvidence::ReceiveInView {
                receipt,
                included_at,
            }),
            _ => None,
        }
    }

    pub(crate) fn payout(self) -> Option<ConfirmedPayout> {
        match self {
            Self::PayoutInView(paid)
            | Self::RecipientOutsideView { payout: paid, .. }
            | Self::RecipientInView { payout: paid, .. } => Some(paid),
            _ => None,
        }
    }
}

struct Parent {
    header: AccountHeader,
    execution_context: MomentumId,
    child: Option<Child>,
}

struct Child {
    header: AccountHeader,
    previous_hash: Hash,
}

pub(crate) struct CheckedPayout {
    pub(crate) outcome: Observation,
    pub(crate) send_hash: Hash,
    pub(crate) send_included_at: Option<MomentumId>,
    pub(crate) child_previous_hash: Option<Hash>,
}

impl CheckedPayout {
    pub(crate) fn payout(&self) -> Option<ConfirmedPayout> {
        self.outcome.payout()
    }

    pub(crate) fn follows_creation(
        &self,
        payout: ConfirmedPayout,
        create_receive: AccountHeader,
    ) -> bool {
        payout.child.height > create_receive.height
            && (create_receive.height.checked_add(1) != Some(payout.child.height)
                || self.child_previous_hash == Some(create_receive.hash))
    }
}

pub(crate) fn header(wire: &RpcBlock, fields: &AccountBlock<'_>) -> Result<AccountHeader, Error> {
    let hash = fields.computed_hash();
    if hash != wire.advertised_hash()? || hash == [0; 32] {
        return Err(Error::Hash);
    }
    Ok(AccountHeader {
        address: fields.sender,
        height: fields.height,
        hash,
    })
}

pub(crate) fn acknowledgement(fields: &AccountBlock<'_>) -> MomentumId {
    MomentumId {
        height: fields.momentum_height,
        hash: fields.momentum_hash,
    }
}

pub(crate) fn empty_authorization(wire: &RpcBlock) -> Result<(), Error> {
    let (key, signature) = wire.authorization()?;
    if !key.is_empty() || !signature.is_empty() {
        return Err(Error::Authorization);
    }
    Ok(())
}

pub(crate) fn receive_fields(
    fields: &AccountBlock<'_>,
    chain_id: u64,
    kind: u64,
) -> Result<(), Error> {
    if fields.version != 1
        || fields.chain_id != chain_id
        || fields.block_type != kind
        || fields.height == 0
        || fields.amount != [0; 32]
        || fields.token != [0; 10]
        || fields.destination != [0; 20]
        || (fields.height == 1) != (fields.previous_hash == [0; 32])
    {
        return Err(Error::ReceiveShape);
    }
    Ok(())
}

fn verify_child(
    raw: &[u8],
    chain_id: u64,
    recipient: [u8; 20],
    asset: Asset,
    execution_context: MomentumId,
) -> Result<Child, Error> {
    let wire = RpcBlock::parse(raw)?;
    if !wire.descendant_blocks.is_empty() {
        return Err(Error::Descendants);
    }
    empty_authorization(&wire)?;
    let data = wire.data()?;
    let fields = wire.fields(&data, &[])?;
    if fields.version != 1
        || fields.chain_id != chain_id
        || fields.block_type != CONTRACT_SEND
        || fields.sender != PTLC_CONTRACT
        || fields.destination != recipient
        || fields.height == 0
        || fields.amount != asset.amount
        || fields.token != asset.token
        || fields.from_block_hash != [0; 32]
        || !data.is_empty()
        || acknowledgement(&fields) != execution_context
        || fields.difficulty != 0
    {
        return Err(Error::Payout);
    }
    Ok(Child {
        header: header(&wire, &fields)?,
        previous_hash: fields.previous_hash,
    })
}

fn verify_parent(
    raw: &[u8],
    chain_id: u64,
    unlock_hash: Hash,
    recipient: [u8; 20],
    asset: Asset,
) -> Result<Parent, Error> {
    let wire = RpcBlock::parse(raw)?;
    empty_authorization(&wire)?;
    let data = wire.data()?;
    let fields = wire.fields(&data, &[])?;
    let execution_context = acknowledgement(&fields);
    let child = match ContractExecution::from_data(&data)? {
        ContractExecution::Success => {
            let [child] = wire.descendant_blocks.as_slice() else {
                return Err(Error::Descendants);
            };
            Some(verify_child(
                child.get().as_bytes(),
                chain_id,
                recipient,
                asset,
                execution_context,
            )?)
        }
        ContractExecution::MethodError if wire.descendant_blocks.is_empty() => None,
        ContractExecution::MethodError => return Err(Error::ExecutionStatus),
    };
    let hashes: Vec<Hash> = child.iter().map(|child| child.header.hash).collect();
    let fields = AccountBlock {
        descendant_hashes: &hashes,
        ..fields
    };
    receive_fields(&fields, chain_id, CONTRACT_RECEIVE)?;
    if fields.sender != PTLC_CONTRACT
        || fields.from_block_hash != unlock_hash
        || fields.difficulty != 0
    {
        return Err(Error::Link);
    }
    if let Some(child) = &child {
        if child.header.height.checked_add(1) != Some(fields.height)
            || fields.previous_hash != child.header.hash
        {
            return Err(Error::Link);
        }
    }
    Ok(Parent {
        header: header(&wire, &fields)?,
        execution_context,
        child,
    })
}

fn verify_recipient(
    raw: &[u8],
    chain_id: u64,
    expected_recipient: [u8; 20],
    payout: AccountHeader,
) -> Result<(AccountHeader, MomentumId), Error> {
    let wire = RpcBlock::parse(raw)?;
    if !wire.descendant_blocks.is_empty() {
        return Err(Error::Descendants);
    }
    let data = wire.data()?;
    let fields = wire.fields(&data, &[])?;
    receive_fields(&fields, chain_id, USER_RECEIVE)?;
    if fields.sender != expected_recipient || fields.from_block_hash != payout.hash {
        return Err(Error::Link);
    }
    let advertised = wire.advertised_hash()?;
    let (key, signature) = wire.authorization()?;
    let key = key.try_into().map_err(|_| Error::Authorization)?;
    let signature = signature.try_into().map_err(|_| Error::Authorization)?;
    fields
        .verify_receive(&advertised, &advertised, &key, &signature)
        .map_err(|_| Error::Authorization)?;
    Ok((
        AccountHeader {
            address: fields.sender,
            height: fields.height,
            hash: advertised,
        },
        acknowledgement(&fields),
    ))
}

/// Verify a PTLC receive, its committed payout and an optional signed recipient receive.
/// The result assumes the caller's authority selection for the supplied momentum view.
pub fn observed_payout(
    journal: &RecoveryJournal<'_>,
    view: &View,
    leg: Leg,
    opening: &Opening,
    contract_receive: Option<&[u8]>,
    recipient_receive: Option<&[u8]>,
) -> Result<Observation, Error> {
    Ok(checked_payout(
        journal.evidence(),
        view,
        leg,
        opening,
        contract_receive,
        recipient_receive,
    )?
    .outcome)
}

pub(crate) fn checked_payout(
    journal: JournalEvidence<'_>,
    view: &View,
    leg: Leg,
    opening: &Opening,
    contract_receive: Option<&[u8]>,
    recipient_receive: Option<&[u8]>,
) -> Result<CheckedPayout, Error> {
    if !opening.matches(journal.terms.agreement_digest) || view.chain_id() != journal.terms.chain_id
    {
        return Err(Error::Terms);
    }
    let (recipient, asset) = match leg {
        Leg::Short => (journal.terms.short.recipient, opening.short),
        Leg::Long => (journal.terms.long.recipient, opening.long),
    };
    let unlock = view::retained_send_in(journal, leg).map_err(Error::View)?;
    if unlock.amount != [0; 32] {
        return Err(Error::Terms);
    }
    let Some(unlock_included) = confirmed_send(view, &unlock)? else {
        return Ok(CheckedPayout {
            outcome: Observation::OutsideView(Component::UnlockSend),
            send_hash: unlock.header.hash,
            send_included_at: None,
            child_previous_hash: None,
        });
    };
    checked_transfer(
        view,
        unlock.header.hash,
        unlock_included,
        recipient,
        asset,
        contract_receive,
        recipient_receive,
    )
}

pub(crate) fn confirmed_send(
    view: &View,
    send: &view::RetainedSend,
) -> Result<Option<MomentumId>, Error> {
    let Some(included_at) = view.membership(&send.header).map_err(Error::View)? else {
        return Ok(None);
    };
    if send.acknowledged.height >= included_at.height || !view.contains_momentum(send.acknowledged)
    {
        return Err(Error::Confirmation);
    }
    Ok(Some(included_at))
}

pub(crate) fn checked_transfer(
    view: &View,
    send_hash: Hash,
    send_included_at: MomentumId,
    recipient: [u8; 20],
    asset: Asset,
    contract_receive: Option<&[u8]>,
    recipient_receive: Option<&[u8]>,
) -> Result<CheckedPayout, Error> {
    let checked = |outcome, child_previous_hash| CheckedPayout {
        outcome,
        send_hash,
        send_included_at: Some(send_included_at),
        child_previous_hash,
    };
    let Some(raw) = contract_receive else {
        return Ok(checked(Observation::AwaitingContractReceive, None));
    };
    let result = verify_parent(raw, view.chain_id(), send_hash, recipient, asset)?;
    let Some(parent_included) = view.membership(&result.header).map_err(Error::View)? else {
        return Ok(checked(
            Observation::OutsideView(Component::ContractReceive),
            None,
        ));
    };
    if parent_included.height <= send_included_at.height
        || result.execution_context != send_included_at
    {
        return Err(Error::Confirmation);
    }
    let Some(child) = result.child else {
        return Ok(checked(
            Observation::MethodErrorInView {
                parent: result.header,
                included_at: parent_included,
            },
            None,
        ));
    };
    // The parent commits the child and their chain entries are applied together.
    if let Some((child_included, header)) =
        view.account_position(&child.header).map_err(Error::View)?
    {
        if child_included != parent_included || header != &child.header {
            return Err(Error::Confirmation);
        }
    }
    let payout = ConfirmedPayout {
        parent: result.header,
        child: child.header,
        included_at: parent_included,
    };
    let previous_hash = Some(child.previous_hash);
    let Some(raw) = recipient_receive else {
        return Ok(checked(Observation::PayoutInView(payout), previous_hash));
    };
    let (receipt, ack) = verify_recipient(raw, view.chain_id(), recipient, child.header)?;
    let Some(included_at) = view.membership(&receipt).map_err(Error::View)? else {
        return Ok(checked(
            Observation::RecipientOutsideView { payout, receipt },
            previous_hash,
        ));
    };
    if ack.height < parent_included.height
        || !view.contains_momentum(ack)
        || included_at.height <= ack.height
    {
        return Err(Error::Confirmation);
    }
    Ok(checked(
        Observation::RecipientInView {
            payout,
            receipt,
            included_at,
        },
        previous_hash,
    ))
}

pub mod archive;

#[cfg(test)]
mod tests;
