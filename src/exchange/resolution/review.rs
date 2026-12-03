//! Review a stored resolution against a caller-selected head and depth policy.

use crate::{Hash, RecoveryJournal, funding, payout, view::{MomentumId, View}, view_history::{self, ViewHistory}};

use super::{Evidence, LegResolution, Reconciliation, ReplayError, Resolution, reconcile_pair};

/// The caller provisions the expected head, producer selection and reference time independently.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub expected_head: Hash,
    pub producer_selection: Hash,
    pub reference_time: u64,
    pub maximum_age_seconds: u64,
    pub minimum_successors: u64,
}

#[derive(Debug)]
pub enum Error {
    Policy,
    History(view_history::Error),
    EmptyHistory,
    HeadMismatch { recorded: Hash },
    ProducerSelection,
    MissingTipTime,
    FutureTip { timestamp: u64 },
    StaleTip { age_seconds: u64 },
    Replay(ReplayError),
    ConfirmationOutsideView(MomentumId),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Depth {
    Unobserved,
    Below { included_at: MomentumId, successors: u64 },
    Reached { included_at: MomentumId, successors: u64 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LegDepth {
    pub payout: Depth,
    pub credit: Depth,
}

#[derive(Debug)]
pub struct Review {
    pub policy: Policy,
    pub tip_timestamp: u64,
    pub age_seconds: u64,
    pub reconciliation: Reconciliation,
    pub short: Option<LegDepth>,
    pub long: Option<LegDepth>,
}

fn depth(view: &View, included: Option<MomentumId>, minimum: u64) -> Result<Depth, Error> {
    let Some(included_at) = included else { return Ok(Depth::Unobserved); };
    if view.momentum_timestamp(included_at).is_none() {
        return Err(Error::ConfirmationOutsideView(included_at));
    }
    let successors = view.tip().height.checked_sub(included_at.height).ok_or(Error::ConfirmationOutsideView(included_at))?;
    if successors >= minimum {
        Ok(Depth::Reached { included_at, successors })
    } else {
        Ok(Depth::Below { included_at, successors })
    }
}

fn leg_depth(view: &View, leg: LegResolution, minimum: u64) -> Result<LegDepth, Error> {
    let (payout, credit) = match leg.resolution {
        Resolution::Claimed(transfer) | Resolution::Reclaimed(transfer) => {
            (Some(transfer.payout.included_at), transfer.credit.map(|(_, included)| included))
        }
        Resolution::Unresolved => (None, None),
    };
    Ok(LegDepth { payout: depth(view, payout, minimum)?, credit: depth(view, credit, minimum)? })
}

/// Recheck history and classify observed depth at the exact selected head.
pub fn evaluate(
    journal: &RecoveryJournal<'_>,
    history: &ViewHistory,
    baseline: &Hash,
    policy: Policy,
    funding: &funding::Opening,
    assets: &payout::Opening,
    short: Option<Evidence<'_>>,
    long: Option<Evidence<'_>>,
) -> Result<Review, Error> {
    if policy.expected_head == [0; 32] || policy.producer_selection == [0; 32] || policy.reference_time == 0 {
        return Err(Error::Policy);
    }
    let (head, _) = history.latest().map_err(Error::History)?.ok_or(Error::EmptyHistory)?;
    if head.digest != policy.expected_head {
        return Err(Error::HeadMismatch { recorded: head.digest });
    }
    let pair = history.checked_pair(baseline).map_err(Error::History)?.ok_or(Error::EmptyHistory)?;
    let view = pair.after.as_ref().unwrap_or(&pair.before);
    if view.producer_selection_digest() != Some(policy.producer_selection) {
        return Err(Error::ProducerSelection);
    }
    let tip_timestamp = view.tip_timestamp().ok_or(Error::MissingTipTime)?;
    let age_seconds = policy.reference_time.checked_sub(tip_timestamp).ok_or(Error::FutureTip { timestamp: tip_timestamp })?;
    if age_seconds > policy.maximum_age_seconds {
        return Err(Error::StaleTip { age_seconds });
    }
    let reconciliation = reconcile_pair(journal, &pair, funding, assets, short, long).map_err(Error::Replay)?;
    let assess = |leg| leg_depth(view, leg, policy.minimum_successors);
    let short = reconciliation.current.short.map(assess).transpose()?;
    let long = reconciliation.current.long.map(assess).transpose()?;
    Ok(Review { policy, tip_timestamp, age_seconds, reconciliation, short, long })
}

#[cfg(test)]
mod tests;
