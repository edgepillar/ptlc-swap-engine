//! Relate both funding and payout paths without advancing the recovery journal.

use crate::{
    Hash, JournalEvidence, RecoveryJournal, funding, payout,
    view::{self, Leg, MomentumId, Relation, View},
    view_history::{self, Checkpoint, ViewHistory},
};

mod capture;
mod collection;
pub mod resolution;
pub use capture::collection_attempt::AttemptError as CollectionAttemptError;
pub use capture::{
    CaptureArchive, CaptureError, ReclaimReceipts, ResolutionRpcEvidence, ResolutionRpcLegEvidence,
    RetainedCapture, RetainedResolution, RpcEvidence, RpcLegEvidence,
};
pub use collection::{
    AccountReadProgress, Collection, CollectionError, CollectionPlan, LegBlocks, ReclaimBlocks,
    RecoveryPreview,
};

#[derive(Clone, Copy)]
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
#[allow(
    clippy::large_enum_variant,
    reason = "Phase 1 code, frozen: the change would alter its public API"
)]
pub enum Progress {
    AwaitingFundingAcceptance,
    AwaitingRetainedUnlock,
    Payout {
        unlock_hash: Hash,
        unlock_included_at: Option<MomentumId>,
        observation: payout::Observation,
    },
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

#[derive(Debug)]
pub enum ReconcileError {
    History(view_history::Error),
    EmptyHistory,
    View(view::Error),
    Previous(Error),
    Current(Error),
}

#[derive(Debug)]
pub struct Reconciliation {
    pub previous: Checkpoint,
    pub head: Checkpoint,
    pub transition: Transition,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Transition {
    pub relation: Relation,
    pub previous: Observation,
    pub current: Observation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfirmationChange {
    Unobserved,
    Retained(MomentumId),
    Gained(MomentumId),
    Lost(MomentumId),
    Moved { from: MomentumId, to: MomentumId },
}

impl ConfirmationChange {
    fn between(previous: Option<MomentumId>, current: Option<MomentumId>) -> Self {
        match (previous, current) {
            (None, None) => Self::Unobserved,
            (None, Some(to)) => Self::Gained(to),
            (Some(from), None) => Self::Lost(from),
            (Some(from), Some(to)) if from == to => Self::Retained(to),
            (Some(from), Some(to)) => Self::Moved { from, to },
        }
    }
}

/// Changes in confirmation evidence that qualifies along the linked path.
#[derive(Debug, Eq, PartialEq)]
pub struct LegChanges {
    pub funding_acceptance: ConfirmationChange,
    pub linked_unlock: ConfirmationChange,
    pub linked_payout: ConfirmationChange,
    pub linked_recipient: ConfirmationChange,
}

#[derive(Default)]
struct Confirmations {
    funding: Option<MomentumId>,
    unlock: Option<MomentumId>,
    payout: Option<MomentumId>,
    recipient: Option<MomentumId>,
}

impl From<LegObservation> for Confirmations {
    fn from(leg: LegObservation) -> Self {
        let mut result = Self::default();
        if let funding::Observation::AcceptedInView {
            receive_included_at,
            ..
        } = leg.funding
        {
            result.funding = Some(receive_included_at);
        }
        if let Progress::Payout {
            unlock_included_at,
            observation,
            ..
        } = leg.unlock
        {
            result.unlock = unlock_included_at;
            match observation {
                payout::Observation::PayoutInView(paid)
                | payout::Observation::RecipientOutsideView { payout: paid, .. } => {
                    result.payout = Some(paid.included_at);
                }
                payout::Observation::RecipientInView {
                    payout,
                    included_at,
                    ..
                } => {
                    result.payout = Some(payout.included_at);
                    result.recipient = Some(included_at);
                }
                _ => {}
            }
        }
        result
    }
}

impl Transition {
    pub fn leg_changes(&self, leg: Leg) -> Option<LegChanges> {
        let (previous, current) = match leg {
            Leg::Short => (self.previous.short, self.current.short),
            Leg::Long => (self.previous.long, self.current.long),
        };
        let previous = Confirmations::from(previous?);
        let current = Confirmations::from(current?);
        Some(LegChanges {
            funding_acceptance: ConfirmationChange::between(previous.funding, current.funding),
            linked_unlock: ConfirmationChange::between(previous.unlock, current.unlock),
            linked_payout: ConfirmationChange::between(previous.payout, current.payout),
            linked_recipient: ConfirmationChange::between(previous.recipient, current.recipient),
        })
    }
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
        evidence
            .map(|proof| {
                observe_leg(journal.evidence(), view, leg, funding, assets, proof)
                    .map(|(observation, _)| observation)
            })
            .transpose()
            .map_err(|cause| Error { leg, cause })
    };
    Ok(Observation {
        tip: view.tip(),
        short: check(Leg::Short, short)?,
        long: check(Leg::Long, long)?,
    })
}

/// Replay the same evidence at a recorded baseline and the retained head.
/// Both views are rechecked. The history and recovery journal are read-only.
pub fn reconcile_exchange(
    journal: &RecoveryJournal<'_>,
    history: &ViewHistory,
    previous_digest: &Hash,
    funding: &funding::Opening,
    assets: &payout::Opening,
    short: Option<LegEvidence<'_>>,
    long: Option<LegEvidence<'_>>,
) -> Result<Reconciliation, ReconcileError> {
    let pair = history
        .checked_pair(previous_digest)
        .map_err(ReconcileError::History)?
        .ok_or(ReconcileError::EmptyHistory)?;
    let transition = observe_transition(
        journal,
        &pair.before,
        pair.after.as_ref().unwrap_or(&pair.before),
        funding,
        assets,
        short,
        long,
    )?;
    Ok(Reconciliation {
        previous: pair.previous,
        head: pair.head,
        transition,
    })
}

fn observe_transition(
    journal: &RecoveryJournal<'_>,
    before: &View,
    after: &View,
    funding: &funding::Opening,
    assets: &payout::Opening,
    short: Option<LegEvidence<'_>>,
    long: Option<LegEvidence<'_>>,
) -> Result<Transition, ReconcileError> {
    let relation = after.relation_to(before).map_err(ReconcileError::View)?;
    let previous = observed_exchange(journal, before, funding, assets, short, long)
        .map_err(ReconcileError::Previous)?;
    let current = if relation == Relation::Same {
        previous
    } else {
        observed_exchange(journal, after, funding, assets, short, long)
            .map_err(ReconcileError::Current)?
    };
    Ok(Transition {
        relation,
        previous,
        current,
    })
}

fn observe_leg(
    journal: JournalEvidence<'_>,
    view: &View,
    leg: Leg,
    funding_terms: &funding::Opening,
    assets: &payout::Opening,
    evidence: LegEvidence<'_>,
) -> Result<(LegObservation, MomentumId), LegError> {
    let (funding, acknowledgment) = funding::observe_with_acknowledgment(
        journal.terms,
        view,
        leg,
        funding_terms,
        assets,
        evidence.create,
        evidence.create_receive,
    )
    .map_err(LegError::Funding)?;
    let result = |unlock| (LegObservation { funding, unlock }, acknowledgment);
    let funding::Observation::AcceptedInView {
        receive,
        receive_included_at,
        ..
    } = funding
    else {
        return Ok(result(Progress::AwaitingFundingAcceptance));
    };
    let checked = match payout::checked_payout(
        journal,
        view,
        leg,
        assets,
        evidence.unlock_receive,
        evidence.recipient_receive,
    ) {
        Ok(checked) => checked,
        Err(payout::Error::View(view::Error::MissingSend)) => {
            return Ok(result(Progress::AwaitingRetainedUnlock));
        }
        Err(error) => return Err(LegError::Payout(error)),
    };
    if let Some(paid) = checked.payout() {
        let included = checked.send_included_at.ok_or(LegError::ContractOrder)?;
        if receive_included_at.height > included.height {
            return Err(LegError::FundingAfterUnlock);
        }
        let expires_at = match leg {
            Leg::Short => funding_terms.short.expires_at,
            Leg::Long => funding_terms.long.expires_at,
        };
        let confirmed_at = view
            .momentum_timestamp(included)
            .ok_or(LegError::ContractOrder)?;
        if confirmed_at >= expires_at {
            return Err(LegError::UnlockExpired);
        }
        if !checked.follows_creation(paid, receive) {
            return Err(LegError::ContractOrder);
        }
    }
    let unlock = Progress::Payout {
        unlock_hash: checked.send_hash,
        unlock_included_at: checked.send_included_at,
        observation: checked.outcome,
    };
    Ok(result(unlock))
}

#[cfg(test)]
mod tests;
