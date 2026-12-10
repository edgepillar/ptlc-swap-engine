//! Evaluate mutually exclusive consumption paths for each funded entry.

use crate::{
    Hash, JournalEvidence, RecoveryJournal, ReviewJournal, funding, payout, reclaim,
    view::{self, Leg, MomentumId, PinnedArchive, Relation, View},
    view_history::{self, Checkpoint, ViewHistory, ViewPair},
};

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

/// Placement of an earlier verified receive header in another checked view.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignedReceivePlacement {
    pub receipt: view::AccountHeader,
    pub membership: view::AccountMembership,
}

impl LegResolution {
    /// Report the receive evidence for the selected payout path.
    pub fn credit_evidence(self) -> Option<payout::CreditEvidence> {
        match (self.resolution, self.unlock.unlock, self.reclaim) {
            (Resolution::Claimed(_), Progress::Payout { observation, .. }, _) => {
                observation.credit_evidence()
            }
            (Resolution::Reclaimed(_), _, Some(reclaim::Progress::InView { refund, .. })) => {
                refund.credit_evidence()
            }
            _ => None,
        }
    }

    /// Check the earlier signed header's placement without resolving credit in this view.
    pub fn signed_receive_placement(
        self,
        selected: &View,
    ) -> Result<Option<SignedReceivePlacement>, view::Error> {
        let receipt = match self.credit_evidence() {
            Some(
                payout::CreditEvidence::SignedReceiveOutsideView { receipt }
                | payout::CreditEvidence::ReceiveInView { receipt, .. },
            ) => receipt,
            _ => return Ok(None),
        };
        let membership = selected.membership_at(&receipt)?;
        Ok(Some(SignedReceivePlacement {
            receipt,
            membership,
        }))
    }

    /// Check the header of an earlier confirmed Unlock receive, including a method error.
    /// Placement in the later view does not establish execution there.
    pub fn unlock_receive_placement(
        self,
        selected: &View,
    ) -> Result<Option<(view::AccountHeader, view::AccountMembership)>, view::Error> {
        let Progress::Payout {
            unlock_included_at: Some(_),
            observation,
            ..
        } = self.unlock.unlock
        else {
            return Ok(None);
        };
        let receipt = match observation {
            payout::Observation::MethodErrorInView { parent, .. } => Some(parent),
            observation => observation.payout().map(|payout| payout.parent),
        };
        receipt
            .map(|receipt| {
                selected
                    .membership_at(&receipt)
                    .map(|membership| (receipt, membership))
            })
            .transpose()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FundingSequenceRelation {
    AcknowledgmentOutsideView,
    EarlierAcknowledgment,
    AcknowledgmentCoversLongReceive,
}

/// Relationship between the short signed Create and the long Create receive
/// in one checked view.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FundingSequence {
    pub short_acknowledgment: MomentumId,
    pub long_receive_included_at: MomentumId,
    pub relation: FundingSequenceRelation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    pub tip: MomentumId,
    pub short: Option<LegResolution>,
    pub long: Option<LegResolution>,
    pub funding_sequence: Option<FundingSequence>,
}

#[derive(Debug)]
pub enum Cause {
    Unlock(super::LegError),
    Reclaim(reclaim::Error),
    ConflictingConsumption {
        claim: MomentumId,
        refund: MomentumId,
    },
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
        payout::Observation::PayoutInView(payout)
        | payout::Observation::RecipientOutsideView { payout, .. } => Some(Transfer {
            payout,
            credit: None,
        }),
        payout::Observation::RecipientInView {
            payout,
            receipt,
            included_at,
        } => Some(Transfer {
            payout,
            credit: Some((receipt, included_at)),
        }),
        _ => None,
    }
}

fn resolve_paths(
    unlock: Progress,
    reclaim: Option<reclaim::Progress>,
) -> Result<Resolution, Cause> {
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
            claim: claim.payout.included_at,
            refund: refund.payout.included_at,
        }),
    }
}

fn funding_sequence(
    view: &View,
    short_acknowledgment: Option<MomentumId>,
    long_funding: Option<funding::Observation>,
) -> Option<FundingSequence> {
    let short_acknowledgment = short_acknowledgment?;
    let funding::Observation::AcceptedInView {
        receive_included_at,
        ..
    } = long_funding?
    else {
        return None;
    };
    let relation = if !view.contains_momentum(short_acknowledgment) {
        FundingSequenceRelation::AcknowledgmentOutsideView
    } else if short_acknowledgment.height < receive_included_at.height {
        FundingSequenceRelation::EarlierAcknowledgment
    } else {
        FundingSequenceRelation::AcknowledgmentCoversLongReceive
    };
    Some(FundingSequence {
        short_acknowledgment,
        long_receive_included_at: receive_included_at,
        relation,
    })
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
    observe_in(journal.evidence(), view, funding, assets, short, long)
}

#[derive(Debug)]
pub enum ArchiveError {
    Prefix(view::Error),
    Resolution(Error),
}

/// Observe the retained originals in an exact prefix of a verified signed archive.
pub fn observe_archived(
    archive: &PinnedArchive,
    tip: MomentumId,
    journal: &ReviewJournal<'_>,
    funding: &funding::Opening,
    assets: &payout::Opening,
    short: Option<Evidence<'_>>,
    long: Option<Evidence<'_>>,
) -> Result<Observation, ArchiveError> {
    let view = archive
        .historical_prefix(tip)
        .map_err(ArchiveError::Prefix)?;
    observe_in(
        journal.journal().evidence(),
        &view,
        funding,
        assets,
        short,
        long,
    )
    .map_err(ArchiveError::Resolution)
}

pub(super) fn observe_in(
    journal: JournalEvidence<'_>,
    view: &View,
    funding: &funding::Opening,
    assets: &payout::Opening,
    short: Option<Evidence<'_>>,
    long: Option<Evidence<'_>>,
) -> Result<Observation, Error> {
    let observe = |leg, evidence: Option<Evidence<'_>>| {
        evidence
            .map(|evidence| {
                let (unlock, acknowledgment) =
                    observe_leg(journal, view, leg, funding, assets, evidence.unlock)
                        .map_err(Cause::Unlock)?;
                let reclaim = evidence
                    .reclaim
                    .map(|attempt| {
                        reclaim::observe_attempt(
                            journal.terms,
                            view,
                            leg,
                            funding,
                            assets,
                            unlock.funding,
                            attempt,
                        )
                    })
                    .transpose()
                    .map_err(Cause::Reclaim)?;
                let resolution = resolve_paths(unlock.unlock, reclaim)?;
                Ok((
                    LegResolution {
                        unlock,
                        reclaim,
                        resolution,
                    },
                    acknowledgment,
                ))
            })
            .transpose()
            .map_err(|cause| Error { leg, cause })
    };
    let short = observe(Leg::Short, short)?;
    let long = observe(Leg::Long, long)?;
    let funding_sequence = funding_sequence(
        view,
        short.map(|(_, acknowledgment)| acknowledgment),
        long.map(|(leg, _)| leg.unlock.funding),
    );
    Ok(Observation {
        tip: view.tip(),
        short: short.map(|(leg, _)| leg),
        long: long.map(|(leg, _)| leg),
        funding_sequence,
    })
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
    let pair = history
        .checked_pair(baseline)
        .map_err(ReplayError::History)?
        .ok_or(ReplayError::EmptyHistory)?;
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
    let previous = observe(journal, &pair.before, funding, assets, short, long)
        .map_err(ReplayError::Previous)?;
    let (relation, current) = if let Some(after) = &pair.after {
        let relation = after.relation_to(&pair.before).map_err(ReplayError::View)?;
        let current = if relation == Relation::Same {
            previous
        } else {
            observe(journal, after, funding, assets, short, long).map_err(ReplayError::Current)?
        };
        (relation, current)
    } else {
        (Relation::Same, previous)
    };
    Ok(Reconciliation {
        baseline: pair.previous,
        head: pair.head,
        relation,
        previous,
        current,
    })
}

#[cfg(test)]
mod tests;
