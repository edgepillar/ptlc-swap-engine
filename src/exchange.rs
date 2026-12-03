//! Relate both funding and payout paths without advancing the recovery journal.

use crate::{RecoveryJournal, funding, payout, view::{self, Leg, MomentumId, View}};

pub struct LegEvidence<'a> {
    pub create: &'a [u8],
    pub create_receive: Option<&'a [u8]>,
    pub unlock_receive: Option<&'a [u8]>,
    pub recipient_receive: Option<&'a [u8]>,
}

#[derive(Debug)]
pub enum LegError {
    Funding(funding::Error),
    Payout(payout::Error),
    FundingAfterUnlock,
    UnlockExpired,
    ContractOrder,
}

#[derive(Debug)]
pub struct Error {
    pub leg: Leg,
    pub cause: LegError,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    AwaitingFundingAcceptance,
    AwaitingRetainedUnlock,
    Payout { unlock_included_at: Option<MomentumId>, observation: payout::Observation },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LegObservation {
    pub funding: funding::Observation,
    pub unlock: Progress,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    pub tip: MomentumId,
    pub short: Option<LegObservation>,
    pub long: Option<LegObservation>,
}

/// Observe both legs against the same caller-selected view and agreement.
/// The result describes evidence in that view and does not authorize handoff.
pub fn observed_exchange(
    journal: &RecoveryJournal<'_>,
    view: &View,
    funding: &funding::Opening,
    assets: &payout::Opening,
    short: Option<LegEvidence<'_>>,
    long: Option<LegEvidence<'_>>,
) -> Result<Observation, Error> {
    let check = |leg, evidence: Option<LegEvidence<'_>>| {
        evidence.map(|proof| observe_leg(journal, view, leg, funding, assets, proof))
            .transpose().map_err(|cause| Error { leg, cause })
    };
    Ok(Observation { tip: view.tip(), short: check(Leg::Short, short)?, long: check(Leg::Long, long)? })
}

fn observe_leg(
    journal: &RecoveryJournal<'_>,
    view: &View,
    leg: Leg,
    funding_terms: &funding::Opening,
    assets: &payout::Opening,
    evidence: LegEvidence<'_>,
) -> Result<LegObservation, LegError> {
    let funding = funding::observed_funding(journal.terms, view, leg, funding_terms, assets,
        evidence.create, evidence.create_receive).map_err(LegError::Funding)?;
    let funding::Observation::AcceptedInView { receive, receive_included_at, .. } = funding else {
        return Ok(LegObservation { funding, unlock: Progress::AwaitingFundingAcceptance });
    };
    let checked = match payout::checked_payout(journal, view, leg, assets, evidence.unlock_receive, evidence.recipient_receive) {
        Ok(checked) => checked,
        Err(payout::Error::View(view::Error::MissingSend)) => {
            return Ok(LegObservation { funding, unlock: Progress::AwaitingRetainedUnlock });
        }
        Err(error) => return Err(LegError::Payout(error)),
    };
    match checked.outcome {
        payout::Observation::PayoutInView(paid) | payout::Observation::RecipientOutsideView { payout: paid, .. }
        | payout::Observation::RecipientInView { payout: paid, .. } => {
            let included = checked.unlock_included_at.ok_or(LegError::ContractOrder)?;
            if receive_included_at.height > included.height {
                return Err(LegError::FundingAfterUnlock);
            }
            let expires_at = match leg { Leg::Short => funding_terms.short.expires_at, Leg::Long => funding_terms.long.expires_at };
            let confirmed_at = view.momentum_timestamp(included).ok_or(LegError::ContractOrder)?;
            if confirmed_at >= expires_at {
                return Err(LegError::UnlockExpired);
            }
            if paid.child.height <= receive.height || (receive.height.checked_add(1) == Some(paid.child.height)
                && checked.child_previous_hash != Some(receive.hash))
            {
                return Err(LegError::ContractOrder);
            }
        }
        _ => {}
    }
    let unlock = Progress::Payout { unlock_included_at: checked.unlock_included_at, observation: checked.outcome };
    Ok(LegObservation { funding, unlock })
}

#[cfg(test)]
mod tests;
