//! Verify a fixed-recipient point-lock credit transition in a historical archive.

use crate::{
    Hash,
    bitcoin::nom_point_lock::{Capture, Terms, checked_digest, unlock},
    funding::{self, CreatePoint, CreateSelection},
    view::{self, AccountHeader, AccountMembership, MomentumId, PinnedArchive},
};

use super::{ConfirmedPayout, Observation, checked_transfer};

pub struct Evidence<'a> {
    pub point: [u8; 33],
    pub unlock_hash: Hash,
    pub create: Capture<'a>,
    pub unlock: Capture<'a>,
    pub contract_receive: Capture<'a>,
    pub recipient_receive: Capture<'a>,
}

#[derive(Debug)]
pub enum Error {
    Terms,
    Capture,
    Create(funding::Error),
    Unlock(unlock::Error),
    Archive(view::Error),
    UnlockPlacement,
    Expiry,
    CreatePlacement,
    Transfer(super::Error),
    CreditTransition,
}

pub struct Credit {
    pub create: AccountHeader,
    pub create_placement: AccountMembership,
    pub unlock: unlock::Report,
    pub unlock_included_at: MomentumId,
    pub unlock_timestamp: u64,
    pub payout: ConfirmedPayout,
    pub recipient_receive: AccountHeader,
    pub recipient_included_at: MomentumId,
}

/// Check the exact send, its payout and the first observed credit between two selected prefixes.
/// The Create signature binds the terms. Its execution may fall outside the archive.
pub fn review_credit(
    archive: &PinnedArchive,
    earlier: MomentumId,
    end: MomentumId,
    terms: Terms,
    evidence: Evidence<'_>,
) -> Result<Credit, Error> {
    let current = archive.historical_prefix(end).map_err(Error::Archive)?;
    if !terms.valid() || current.chain_id() != terms.chain_id {
        return Err(Error::Terms);
    }
    if earlier.height >= end.height {
        return Err(Error::CreditTransition);
    }
    for capture in [
        &evidence.create,
        &evidence.contract_receive,
        &evidence.recipient_receive,
    ] {
        checked_digest(capture).map_err(|_| Error::Capture)?;
    }
    let (create, _) = funding::verify_create_send(
        evidence.create.bytes,
        CreateSelection {
            chain_id: terms.chain_id,
            entry_id: terms.entry_id,
            recipient: terms.recipient,
            deposit: terms.deposit,
            asset: terms.asset,
            point: CreatePoint::Secp256k1(&evidence.point),
        },
    )
    .map_err(Error::Create)?;
    let unlock = unlock::verify_point_lock_unlock(
        &terms,
        &evidence.point,
        evidence.unlock_hash,
        evidence.unlock,
    )
    .map_err(Error::Unlock)?
    .report();
    let unlock_included_at = current
        .membership(&unlock.account)
        .map_err(Error::Archive)?
        .ok_or(Error::UnlockPlacement)?;
    if !current.contains_momentum(unlock.acknowledged)
        || unlock.acknowledged.height >= unlock_included_at.height
    {
        return Err(Error::UnlockPlacement);
    }
    let unlock_timestamp = current
        .momentum_timestamp(unlock_included_at)
        .ok_or(Error::UnlockPlacement)?;
    if unlock_timestamp >= terms.deposit.expires_at {
        return Err(Error::Expiry);
    }
    let create_placement = current.membership_at(&create).map_err(Error::Archive)?;
    match create_placement {
        AccountMembership::DifferentBlock { .. } => return Err(Error::CreatePlacement),
        AccountMembership::Included { momentum } if momentum.height > unlock_included_at.height => {
            return Err(Error::CreatePlacement);
        }
        _ => (),
    }
    let result = checked_transfer(
        &current,
        unlock.account.hash,
        unlock_included_at,
        terms.recipient,
        terms.asset,
        Some(evidence.contract_receive.bytes),
        Some(evidence.recipient_receive.bytes),
    )
    .map_err(Error::Transfer)?;
    let Observation::RecipientInView {
        payout,
        receipt: recipient_receive,
        included_at: recipient_included_at,
    } = result.outcome
    else {
        return Err(Error::CreditTransition);
    };
    let placed = |header| {
        archive
            .membership_through(earlier, header)
            .map_err(Error::Archive)
    };
    if placed(&unlock.account)?
        != (AccountMembership::Included {
            momentum: unlock_included_at,
        })
        || placed(&payout.parent)?
            != (AccountMembership::Included {
                momentum: payout.included_at,
            })
        || placed(&recipient_receive)? != AccountMembership::Unobserved
    {
        return Err(Error::CreditTransition);
    }
    Ok(Credit {
        create,
        create_placement,
        unlock,
        unlock_included_at,
        unlock_timestamp,
        payout,
        recipient_receive,
        recipient_included_at,
    })
}

#[cfg(test)]
#[path = "archive_tests.rs"]
mod tests;
