//! Evaluate mutually exclusive consumption paths for each funded entry.

use crate::{Hash, RecoveryJournal, funding, payout, reclaim, view::{self, Leg, MomentumId, Relation, View},
    view_history::{self, Checkpoint, ViewHistory, ViewPair}};

use super::{LegEvidence, LegObservation, Progress, observe_leg};

pub mod review;

#[derive(Clone, Copy)]
pub struct Evidence<'a> {
    pub unlock: LegEvidence<'a>,
    pub reclaim: Option<reclaim::Attempt<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Transfer {
    pub payout: payout::ConfirmedPayout,
    pub credit: Option<(view::AccountHeader, MomentumId)>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Resolution {
    Unresolved,
    Claimed(Transfer),
    Reclaimed(Transfer),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LegResolution {
    pub unlock: LegObservation,
    pub reclaim: Option<reclaim::Progress>,
    pub resolution: Resolution,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    pub tip: MomentumId,
    pub short: Option<LegResolution>,
    pub long: Option<LegResolution>,
}

#[derive(Debug)]
pub enum Cause {
    Unlock(super::LegError),
    Reclaim(reclaim::Error),
    ConflictingConsumption { claim: MomentumId, refund: MomentumId },
}

#[derive(Debug)]
pub struct Error {
    pub leg: Leg,
    pub cause: Cause,
}

#[derive(Debug)]
pub enum ReplayError {
    History(view_history::Error),
    EmptyHistory,
    View(view::Error),
    Previous(Error),
    Current(Error),
}

#[derive(Debug)]
pub struct Reconciliation {
    pub baseline: Checkpoint,
    pub head: Checkpoint,
    pub relation: Relation,
    pub previous: Observation,
    pub current: Observation,
}

fn verified_transfer(observation: payout::Observation) -> Option<Transfer> {
    match observation {
        payout::Observation::PayoutInView(payout) | payout::Observation::RecipientOutsideView { payout, .. } => {
            Some(Transfer { payout, credit: None })
        }
        payout::Observation::RecipientInView { payout, receipt, included_at } => {
            Some(Transfer { payout, credit: Some((receipt, included_at)) })
        }
        _ => None,
    }
}

fn resolve_paths(unlock: Progress, reclaim: Option<reclaim::Progress>) -> Result<Resolution, Cause> {
    let claim = match unlock {
        Progress::Payout { observation, .. } => verified_transfer(observation),
        _ => None,
    };
    let refund = match reclaim {
        Some(reclaim::Progress::InView { refund, .. }) => verified_transfer(refund),
        _ => None,
    };
    match (claim, refund) {
        (None, None) => Ok(Resolution::Unresolved),
        (Some(claim), None) => Ok(Resolution::Claimed(claim)),
        (None, Some(refund)) => Ok(Resolution::Reclaimed(refund)),
        (Some(claim), Some(refund)) => Err(Cause::ConflictingConsumption {
            claim: claim.payout.included_at, refund: refund.payout.included_at,
        }),
    }
}

/// Observe claim and reclaim against the same checked view and Create evidence.
pub fn observe(
    journal: &RecoveryJournal<'_>,
    view: &View,
    funding: &funding::Opening,
    assets: &payout::Opening,
    short: Option<Evidence<'_>>,
    long: Option<Evidence<'_>>,
) -> Result<Observation, Error> {
    let observe = |leg, evidence: Option<Evidence<'_>>| {
        evidence.map(|evidence| {
            let unlock = observe_leg(journal, view, leg, funding, assets, evidence.unlock)
                .map_err(Cause::Unlock)?;
            let reclaim = evidence.reclaim.map(|attempt| {
                reclaim::observe_attempt(journal.terms, view, leg, funding, assets, unlock.funding, attempt)
            }).transpose().map_err(Cause::Reclaim)?;
            let resolution = resolve_paths(unlock.unlock, reclaim)?;
            Ok(LegResolution { unlock, reclaim, resolution })
        }).transpose().map_err(|cause| Error { leg, cause })
    };
    Ok(Observation { tip: view.tip(), short: observe(Leg::Short, short)?, long: observe(Leg::Long, long)? })
}

/// Compare the same account evidence at a retained baseline and current head.
pub fn reconcile(
    journal: &RecoveryJournal<'_>,
    history: &ViewHistory,
    baseline: &Hash,
    funding: &funding::Opening,
    assets: &payout::Opening,
    short: Option<Evidence<'_>>,
    long: Option<Evidence<'_>>,
) -> Result<Reconciliation, ReplayError> {
    let pair = history.checked_pair(baseline).map_err(ReplayError::History)?.ok_or(ReplayError::EmptyHistory)?;
    reconcile_pair(journal, &pair, funding, assets, short, long)
}

fn reconcile_pair(
    journal: &RecoveryJournal<'_>,
    pair: &ViewPair,
    funding: &funding::Opening,
    assets: &payout::Opening,
    short: Option<Evidence<'_>>,
    long: Option<Evidence<'_>>,
) -> Result<Reconciliation, ReplayError> {
    let previous = observe(journal, &pair.before, funding, assets, short, long).map_err(ReplayError::Previous)?;
    let (relation, current) = if let Some(after) = &pair.after {
        let relation = after.relation_to(&pair.before).map_err(ReplayError::View)?;
        let current = if relation == Relation::Same { previous } else {
            observe(journal, after, funding, assets, short, long).map_err(ReplayError::Current)?
        };
        (relation, current)
    } else {
        (Relation::Same, previous)
    };
    Ok(Reconciliation { baseline: pair.previous, head: pair.head, relation, previous, current })
}

#[cfg(test)]
mod tests;
