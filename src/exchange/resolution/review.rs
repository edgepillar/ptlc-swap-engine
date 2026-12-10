//! Review a stored resolution against a caller-selected head and depth policy.

use std::num::NonZeroU64;

use crate::{
    Hash, JournalEvidence, RecoveryJournal, ReviewJournal, ShortEvidence, Status,
    exchange::{Progress, RetainedResolution},
    funding, payout,
    view::{
        self, AccountHeader, AccountMembership, BranchComparison, Leg, MomentumId, PinnedArchive,
        View,
    },
    view_history::{self, Checkpoint, ViewHistory},
};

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
    Timing(funding::TimingError),
    Replay(ReplayError),
    ConfirmationOutsideView(MomentumId),
    RetainedShortRejection,
    RetainedHandoffOutcome,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Depth {
    Unobserved,
    Below {
        included_at: MomentumId,
        successors: u64,
    },
    Reached {
        included_at: MomentumId,
        successors: u64,
    },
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
    pub capture_journal_checkpoint: Option<Hash>,
    pub reconciliation: Reconciliation,
    pub short: Option<LegDepth>,
    pub long: Option<LegDepth>,
    pub retained_short_rejection: Option<RetainedShortRejectionAtHead>,
    short_claim: Option<ShortClaim>,
    short_send: ShortSend,
    long_expires_at: u64,
}

/// Independently selected captures and the required checked history tail.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CaptureSelection {
    pub previous_manifest: Hash,
    pub current_manifest: Hash,
    pub expected_head: Hash,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CaptureReviewOptions {
    pub previous_journal_checkpoint: Option<Hash>,
    pub include_short_admission: bool,
}

/// Evaluate both captured views at one independently selected reference time.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureTimingPolicy {
    pub reference_time: NonZeroU64,
    pub maximum_age_seconds: u64,
    pub long_confirmation_seconds: NonZeroU64,
}

/// Select timing policy and an independently retained, earlier rejection capture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CaptureTimingReview {
    pub policy: CaptureTimingPolicy,
    pub retained_short_rejection: Option<Hash>,
}

/// A stale view retains its age and tip time without a timing assessment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CaptureHandoffTiming {
    pub tip_timestamp: u64,
    pub age_seconds: u64,
    pub window: Option<EarlyLongWindow>,
}

#[derive(Debug)]
pub enum ArchivedShortHandoffError {
    Archive(view::Error),
    Resolution(super::Error),
    Timing(Error),
}

pub struct ArchivedShortHandoff {
    pub observation: super::Observation,
    pub confirmation: Option<ShortSendConfirmation>,
    pub receive: Option<ArchivedShortReceive>,
    pub timing: CaptureHandoffTiming,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArchivedShortReceive {
    pub header: AccountHeader,
    pub included_at: MomentumId,
    pub timestamp: u64,
    pub execution: payout::ContractExecution,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArchivedReceiveTransition {
    pub confirmation: ShortSendConfirmation,
    pub early_long_window: funding::ConfirmationWindow,
    pub receive: ArchivedShortReceive,
}

impl ArchivedShortHandoff {
    /// Compare two checked prefixes from the same signed archive.
    pub fn receive_after_early_window(
        &self,
        ending: &Self,
        archive: &PinnedArchive,
    ) -> Option<ArchivedReceiveTransition> {
        let confirmation = self.confirmation?;
        let receive = ending.receive?;
        let EarlyLongWindow::Confirmed {
            long_confirmation, ..
        } = self.timing.window?
        else {
            return None;
        };
        if !long_confirmation.fits()
            || self.receive.is_some()
            || ending.confirmation != Some(confirmation)
            || receive.included_at.height <= self.observation.tip.height
            || receive.timestamp <= self.timing.tip_timestamp
            || !archive.contains_momentum(self.observation.tip)
            || !archive.contains_momentum(ending.observation.tip)
        {
            return None;
        }
        Some(ArchivedReceiveTransition {
            confirmation,
            early_long_window: long_confirmation,
            receive,
        })
    }
}

/// Evaluate a retained short Unlock in one exact historical prefix.
/// The result applies to the archived view and the caller's selected clock.
pub fn archived_short_handoff(
    archive: &PinnedArchive,
    end: MomentumId,
    journal: &ReviewJournal<'_>,
    funding: &funding::Opening,
    assets: &payout::Opening,
    short: Evidence<'_>,
    policy: CaptureTimingPolicy,
) -> Result<ArchivedShortHandoff, ArchivedShortHandoffError> {
    let view = archive
        .historical_prefix(end)
        .map_err(ArchivedShortHandoffError::Archive)?;
    let observation = super::observe_in(
        journal.journal().evidence(),
        &view,
        funding,
        assets,
        Some(short),
        None,
    )
    .map_err(ArchivedShortHandoffError::Resolution)?;
    let timing = capture_handoff_timing(&view, &observation, funding, policy, None)
        .map_err(ArchivedShortHandoffError::Timing)?;
    let confirmation = match observation.short.map(|leg| leg.unlock.unlock) {
        Some(Progress::Payout {
            unlock_hash,
            unlock_included_at: Some(included_at),
            observation: payout::Observation::MethodErrorInView { .. },
        }) => Some(
            confirmation_at(&view, unlock_hash, included_at, funding.short.expires_at)
                .map_err(ArchivedShortHandoffError::Timing)?,
        ),
        _ => short_send(&view, observation.short, funding.short.expires_at)
            .map_err(ArchivedShortHandoffError::Timing)?
            .confirmation(),
    };
    let receive =
        match observation.short.map(|leg| leg.unlock.unlock) {
            Some(Progress::Payout {
                observation:
                    payout::Observation::MethodErrorInView {
                        parent,
                        included_at,
                    },
                ..
            }) => Some((parent, included_at, payout::ContractExecution::MethodError)),
            Some(Progress::Payout { observation, .. }) => observation.payout().map(|paid| {
                (
                    paid.parent,
                    paid.included_at,
                    payout::ContractExecution::Success,
                )
            }),
            _ => None,
        }
        .map(
            |(header, included_at, execution)| -> Result<_, ArchivedShortHandoffError> {
                let timestamp = view.momentum_timestamp(included_at).ok_or(
                    ArchivedShortHandoffError::Timing(Error::ConfirmationOutsideView(included_at)),
                )?;
                Ok(ArchivedShortReceive {
                    header,
                    included_at,
                    timestamp,
                    execution,
                })
            },
        )
        .transpose()?;
    Ok(ArchivedShortHandoff {
        observation,
        confirmation,
        receive,
        timing,
    })
}

/// Placement of the prior short method error and its execution context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PriorShortRejection {
    pub short_block_hash: Hash,
    pub short_included_at: MomentumId,
    pub receive: AccountHeader,
    pub previous_included_at: MomentumId,
    pub current_placement: AccountMembership,
    pub same_send_context: bool,
}

impl PriorShortRejection {
    pub fn applies_to_current_send(self) -> bool {
        self.same_send_context
            && matches!(self.current_placement, AccountMembership::Included { momentum }
            if momentum.height > self.short_included_at.height)
    }
}

/// Projection of one verified earlier rejection into both selected views.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetainedShortRejection {
    pub capture_manifest: Hash,
    pub checkpoint: Checkpoint,
    pub journal_checkpoint: Hash,
    pub previous: PriorShortRejection,
    pub current: PriorShortRejection,
}

/// One earlier rejection replayed and placed at the selected head.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetainedShortRejectionAtHead {
    pub capture_manifest: Hash,
    pub checkpoint: Checkpoint,
    pub journal_checkpoint: Hash,
    pub placement: PriorShortRejection,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShortAdmissionKind {
    Original,
    RpcBody,
}

/// Placement of the exact retained short send, scoped to the two selected views.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetainedShortAdmission {
    pub recorded_receipt: Hash,
    pub block_hash: Hash,
    pub kind: ShortAdmissionKind,
    pub previously_admitted: bool,
    pub previous_placement: AccountMembership,
    pub current_placement: AccountMembership,
    pub acknowledgment: MomentumId,
    pub acknowledgment_in_previous: bool,
    pub acknowledgment_in_current: bool,
}

/// Placement of the exact previously verified payout and account credit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PriorTransferPlacement {
    pub payout_parent: AccountMembership,
    pub payout_child: AccountMembership,
    pub credit: Option<AccountMembership>,
}

/// Placement of the exact headers from an earlier verified long Unlock outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HandoffOutcomePlacement {
    pub send: AccountMembership,
    pub contract_receive: AccountMembership,
    pub payout_child: Option<AccountMembership>,
    pub signed_recipient_receive: Option<AccountMembership>,
}

#[derive(Debug)]
pub struct RetainedHandoffOutcome {
    pub source: RetainedResolution,
    pub send_included_at: MomentumId,
    pub previous: HandoffOutcomePlacement,
    pub current: HandoffOutcomePlacement,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HandoffOutcomeRelation {
    NotEstablished,
    RetainedContextOnly,
    CapturedOutcomeOnly,
    SameUnlockOutcome,
    ConflictingOutcomes,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HandoffOutcomeReconciliation {
    pub retained_context_supported: bool,
    pub captured_unlock_outcome: bool,
    pub captured_reclaim: bool,
    pub relation: HandoffOutcomeRelation,
}

#[derive(Clone, Copy)]
struct HandoffExecution {
    send: Hash,
    send_included_at: MomentumId,
    receive: AccountHeader,
    receive_included_at: MomentumId,
    payout_child: Option<AccountHeader>,
}

fn handoff_execution(leg: LegResolution) -> Option<HandoffExecution> {
    let Progress::Payout {
        unlock_hash: send,
        unlock_included_at: Some(send_included_at),
        observation,
    } = leg.unlock.unlock
    else {
        return None;
    };
    let (receive, receive_included_at, payout_child) = match observation {
        payout::Observation::MethodErrorInView {
            parent,
            included_at,
        } => (parent, included_at, None),
        other => {
            let payout = other.payout()?;
            (payout.parent, payout.included_at, Some(payout.child))
        }
    };
    Some(HandoffExecution {
        send,
        send_included_at,
        receive,
        receive_included_at,
        payout_child,
    })
}

impl HandoffExecution {
    fn context_supported(self, placement: HandoffOutcomePlacement) -> bool {
        let AccountMembership::Included {
            momentum: receive_at,
        } = placement.contract_receive
        else {
            return false;
        };
        if placement.send
            != (AccountMembership::Included {
                momentum: self.send_included_at,
            })
            || receive_at.height <= self.send_included_at.height
        {
            return false;
        }
        match (self.payout_child, placement.payout_child) {
            (None, None) | (Some(_), Some(AccountMembership::Unobserved)) => true,
            (Some(_), Some(AccountMembership::Included { momentum })) => momentum == receive_at,
            _ => false,
        }
    }
}

impl RetainedHandoffOutcome {
    /// Compare a later capture with the retained execution context in that same view.
    pub fn reconcile(
        &self,
        placement: HandoffOutcomePlacement,
        captured: Option<LegResolution>,
    ) -> Result<HandoffOutcomeReconciliation, Error> {
        let source = self
            .source
            .observation
            .long
            .and_then(handoff_execution)
            .ok_or(Error::RetainedHandoffOutcome)?;
        if source.send_included_at != self.send_included_at {
            return Err(Error::RetainedHandoffOutcome);
        }
        let captured_reclaim =
            captured.is_some_and(|leg| matches!(leg.resolution, Resolution::Reclaimed(_)));
        let captured = captured.and_then(handoff_execution);
        if let Some(execution) = captured
            && (execution.send != source.send
                || placement.send
                    != (AccountMembership::Included {
                        momentum: execution.send_included_at,
                    })
                || execution.receive_included_at.height <= execution.send_included_at.height
                || (execution.receive == source.receive
                    && placement.contract_receive
                        != (AccountMembership::Included {
                            momentum: execution.receive_included_at,
                        })))
        {
            return Err(Error::RetainedHandoffOutcome);
        }
        let retained_context_supported = source.context_supported(placement);
        let relation = match (retained_context_supported, captured, captured_reclaim) {
            (false, None, false) => HandoffOutcomeRelation::NotEstablished,
            (false, _, _) => HandoffOutcomeRelation::CapturedOutcomeOnly,
            (true, _, true) if source.payout_child.is_some() => {
                HandoffOutcomeRelation::ConflictingOutcomes
            }
            (true, Some(execution), _)
                if execution.receive == source.receive
                    && execution.payout_child == source.payout_child =>
            {
                HandoffOutcomeRelation::SameUnlockOutcome
            }
            (true, Some(_), _) => HandoffOutcomeRelation::ConflictingOutcomes,
            (true, None, _) => HandoffOutcomeRelation::RetainedContextOnly,
        };
        Ok(HandoffOutcomeReconciliation {
            retained_context_supported,
            captured_unlock_outcome: captured.is_some(),
            captured_reclaim,
            relation,
        })
    }
}

#[derive(Debug)]
pub struct CaptureComparison {
    pub branch: BranchComparison,
    pub previous_journal_phase: Status,
    pub previous: RetainedResolution,
    pub current: RetainedResolution,
    pub previous_short_in_current: Option<PriorTransferPlacement>,
    pub previous_long_in_current: Option<PriorTransferPlacement>,
    pub short_admission: Option<RetainedShortAdmission>,
    pub handoff_timing: Option<(CaptureHandoffTiming, CaptureHandoffTiming)>,
    pub previous_short_rejection: Option<PriorShortRejection>,
    pub retained_short_rejection: Option<RetainedShortRejection>,
}

pub(crate) fn compare_short_admission(
    previous: JournalEvidence<'_>,
    current: JournalEvidence<'_>,
    before: &View,
    after: &View,
) -> Result<Option<RetainedShortAdmission>, view::Error> {
    let Some((receipt, original)) = &current.state.short else {
        return Ok(None);
    };
    let send = view::retained_send_in(current, Leg::Short)?;
    let kind = match original {
        ShortEvidence::Original(_) => ShortAdmissionKind::Original,
        ShortEvidence::Rpc { .. } => ShortAdmissionKind::RpcBody,
    };
    Ok(Some(RetainedShortAdmission {
        recorded_receipt: *receipt,
        block_hash: send.header.hash,
        kind,
        previously_admitted: previous
            .state
            .short
            .as_ref()
            .is_some_and(|(digest, _)| digest == receipt),
        previous_placement: before.membership_at(&send.header)?,
        current_placement: after.membership_at(&send.header)?,
        acknowledgment: send.acknowledged,
        acknowledgment_in_previous: before.contains_momentum(send.acknowledged),
        acknowledgment_in_current: after.contains_momentum(send.acknowledged),
    }))
}

pub(crate) fn prior_transfer_placement(
    leg: Option<LegResolution>,
    current: &View,
) -> Result<Option<PriorTransferPlacement>, view::Error> {
    let transfer = match leg.map(|leg| leg.resolution) {
        Some(Resolution::Claimed(transfer) | Resolution::Reclaimed(transfer)) => transfer,
        _ => return Ok(None),
    };
    Ok(Some(PriorTransferPlacement {
        payout_parent: current.membership_at(&transfer.payout.parent)?,
        payout_child: current.membership_at(&transfer.payout.child)?,
        credit: transfer
            .credit
            .map(|(header, _)| current.membership_at(&header))
            .transpose()?,
    }))
}

pub(crate) fn retained_handoff_outcome(
    source: RetainedResolution,
    retained_send: AccountHeader,
    previous: &View,
    current: &View,
) -> Result<RetainedHandoffOutcome, Error> {
    let leg = source
        .observation
        .long
        .ok_or(Error::RetainedHandoffOutcome)?;
    let execution = handoff_execution(leg).ok_or(Error::RetainedHandoffOutcome)?;
    if execution.send != retained_send.hash {
        return Err(Error::RetainedHandoffOutcome);
    }
    let placement = |view: &View| -> Result<HandoffOutcomePlacement, Error> {
        let view_error = |error| Error::History(view_history::Error::View(error));
        let (_, contract_receive) = leg
            .unlock_receive_placement(view)
            .map_err(view_error)?
            .ok_or(Error::RetainedHandoffOutcome)?;
        let payout_child = execution
            .payout_child
            .map(|child| view.membership_at(&child))
            .transpose()
            .map_err(view_error)?;
        let signed_recipient_receive = leg
            .signed_receive_placement(view)
            .map_err(view_error)?
            .map(|receive| receive.membership);
        Ok(HandoffOutcomePlacement {
            send: view.membership_at(&retained_send).map_err(view_error)?,
            contract_receive,
            payout_child,
            signed_recipient_receive,
        })
    };
    Ok(RetainedHandoffOutcome {
        source,
        send_included_at: execution.send_included_at,
        previous: placement(previous)?,
        current: placement(current)?,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ShortClaim {
    receive_hash: Hash,
    included_at: MomentumId,
    timestamp: u64,
    reference_time: u64,
    long_expires_at: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AfterShortClaim {
    pub short_receive_hash: Hash,
    pub short_included_at: MomentumId,
    pub short_timestamp: u64,
    pub long_confirmation: funding::ConfirmationWindow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ShortSend {
    Unobserved,
    Reclaimed,
    ReceiveRejected,
    FundingAfterSend,
    Confirmed {
        confirmation: ShortSendConfirmation,
        successors: u64,
    },
}

/// The exact short Unlock confirmation used to check the short expiry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ShortSendConfirmation {
    pub block_hash: Hash,
    pub included_at: MomentumId,
    pub timestamp: u64,
    pub expires_at: u64,
}

/// Witness timing for a long handoff, scoped to the selected checked view.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EarlyLongWindow {
    AwaitingShortSend,
    ShortReclaimed,
    ShortReceiveRejected,
    ShortFundingAfterSend,
    ShortSendExpired,
    Confirmed {
        short_block_hash: Hash,
        short_included_at: MomentumId,
        short_send_timestamp: u64,
        long_confirmation: funding::ConfirmationWindow,
    },
}

impl Review {
    /// Evaluate a prospective long confirmation after a verified short payout.
    ///
    /// The clock and long expiry come from this review's checked inputs.
    pub fn after_short_claim(
        &self,
        budget: NonZeroU64,
    ) -> Result<Option<AfterShortClaim>, funding::TimingError> {
        self.short_claim
            .map(|claim| claim.assess(budget))
            .transpose()
    }

    /// Use the verified short send and the selected current clock. A pending
    /// contract receive leaves the send-confirmed window available.
    pub fn early_long_window(
        &self,
        budget: NonZeroU64,
    ) -> Result<EarlyLongWindow, funding::TimingError> {
        self.short_send
            .assess(self.policy.reference_time, budget, self.long_expires_at)
    }

    /// Return the confirmation considered by the send timing rule, including at expiry.
    pub fn short_send_confirmation(&self) -> Option<ShortSendConfirmation> {
        self.short_send.confirmation()
    }

    /// Classify successors of the exact confirming momentum in the selected view.
    pub fn short_send_depth(&self, minimum_successors: u64) -> Depth {
        match self.short_send {
            ShortSend::Confirmed {
                confirmation,
                successors,
            } => observed_depth(confirmation.included_at, successors, minimum_successors),
            _ => Depth::Unobserved,
        }
    }

    pub(crate) fn apply_retained_rejection(
        &mut self,
        retained: &RetainedResolution,
        view: &View,
    ) -> Result<(), Error> {
        let journal_checkpoint = retained
            .capture_journal_checkpoint
            .ok_or(Error::RetainedShortRejection)?;
        let placement = rejection_placement(retained, &self.reconciliation.current, view)?;
        self.short_send = self.short_send.with_rejection(Some(placement));
        self.retained_short_rejection = Some(RetainedShortRejectionAtHead {
            capture_manifest: retained.digest,
            checkpoint: retained.checkpoint,
            journal_checkpoint,
            placement,
        });
        Ok(())
    }
}

impl ShortSend {
    fn confirmation(self) -> Option<ShortSendConfirmation> {
        match self {
            Self::Confirmed { confirmation, .. } => Some(confirmation),
            _ => None,
        }
    }

    fn with_rejection(self, prior: Option<PriorShortRejection>) -> Self {
        if matches!(self, Self::Confirmed { .. })
            && prior.is_some_and(PriorShortRejection::applies_to_current_send)
        {
            Self::ReceiveRejected
        } else {
            self
        }
    }

    fn assess(
        self,
        reference_time: u64,
        budget: NonZeroU64,
        long_expires_at: u64,
    ) -> Result<EarlyLongWindow, funding::TimingError> {
        Ok(match self {
            ShortSend::Unobserved => EarlyLongWindow::AwaitingShortSend,
            ShortSend::Reclaimed => EarlyLongWindow::ShortReclaimed,
            ShortSend::ReceiveRejected => EarlyLongWindow::ShortReceiveRejected,
            ShortSend::FundingAfterSend => EarlyLongWindow::ShortFundingAfterSend,
            ShortSend::Confirmed { confirmation, .. }
                if confirmation.timestamp >= confirmation.expires_at =>
            {
                EarlyLongWindow::ShortSendExpired
            }
            ShortSend::Confirmed { confirmation, .. } => {
                let bound = reference_time
                    .checked_add(budget.get())
                    .ok_or(funding::TimingError::Overflow)?;
                EarlyLongWindow::Confirmed {
                    short_block_hash: confirmation.block_hash,
                    short_included_at: confirmation.included_at,
                    short_send_timestamp: confirmation.timestamp,
                    long_confirmation: funding::ConfirmationWindow {
                        bound,
                        expires_at: long_expires_at,
                    },
                }
            }
        })
    }
}

pub(crate) fn capture_handoff_timing(
    view: &View,
    observed: &super::Observation,
    funding: &funding::Opening,
    policy: CaptureTimingPolicy,
    previous_rejection: Option<PriorShortRejection>,
) -> Result<CaptureHandoffTiming, Error> {
    let tip_timestamp = view.tip_timestamp().ok_or(Error::MissingTipTime)?;
    let reference_time = policy.reference_time.get();
    let age_seconds = reference_time
        .checked_sub(tip_timestamp)
        .ok_or(Error::FutureTip {
            timestamp: tip_timestamp,
        })?;
    let window = if age_seconds <= policy.maximum_age_seconds {
        let short = short_send(view, observed.short, funding.short.expires_at)?
            .with_rejection(previous_rejection);
        Some(
            short
                .assess(
                    reference_time,
                    policy.long_confirmation_seconds,
                    funding.long.expires_at,
                )
                .map_err(Error::Timing)?,
        )
    } else {
        None
    };
    Ok(CaptureHandoffTiming {
        tip_timestamp,
        age_seconds,
        window,
    })
}

pub(crate) fn prior_short_rejection(
    previous: &super::Observation,
    current: &super::Observation,
    view: &View,
) -> Result<Option<PriorShortRejection>, view::Error> {
    let Some(Progress::Payout {
        unlock_hash,
        unlock_included_at: Some(short_included_at),
        observation:
            payout::Observation::MethodErrorInView {
                parent,
                included_at,
            },
    }) = previous.short.map(|leg| leg.unlock.unlock)
    else {
        return Ok(None);
    };
    let same_send_context = matches!(current.short.map(|leg| leg.unlock.unlock),
        Some(Progress::Payout { unlock_hash: current_hash, unlock_included_at: Some(current_momentum), .. })
            if current_hash == unlock_hash && current_momentum == short_included_at);
    Ok(Some(PriorShortRejection {
        short_block_hash: unlock_hash,
        short_included_at,
        receive: parent,
        previous_included_at: included_at,
        current_placement: view.membership_at(&parent)?,
        same_send_context,
    }))
}

pub(crate) fn retained_short_rejection(
    retained: &RetainedResolution,
    previous: &RetainedResolution,
    before: &View,
    current: &RetainedResolution,
    after: &View,
) -> Result<RetainedShortRejection, Error> {
    let journal_checkpoint = retained
        .capture_journal_checkpoint
        .ok_or(Error::RetainedShortRejection)?;
    Ok(RetainedShortRejection {
        capture_manifest: retained.digest,
        checkpoint: retained.checkpoint,
        journal_checkpoint,
        previous: rejection_placement(retained, &previous.observation, before)?,
        current: rejection_placement(retained, &current.observation, after)?,
    })
}

fn rejection_placement(
    retained: &RetainedResolution,
    candidate: &super::Observation,
    view: &View,
) -> Result<PriorShortRejection, Error> {
    prior_short_rejection(&retained.observation, candidate, view)
        .map_err(|error| Error::History(view_history::Error::View(error)))?
        .ok_or(Error::RetainedShortRejection)
}

impl ShortClaim {
    fn assess(self, budget: NonZeroU64) -> Result<AfterShortClaim, funding::TimingError> {
        let bound = self
            .reference_time
            .checked_add(budget.get())
            .ok_or(funding::TimingError::Overflow)?;
        Ok(AfterShortClaim {
            short_receive_hash: self.receive_hash,
            short_included_at: self.included_at,
            short_timestamp: self.timestamp,
            long_confirmation: funding::ConfirmationWindow {
                bound,
                expires_at: self.long_expires_at,
            },
        })
    }
}

fn short_claim(
    view: &View,
    short: Option<LegResolution>,
    reference_time: u64,
    long_expires_at: u64,
) -> Result<Option<ShortClaim>, Error> {
    let Some(LegResolution {
        resolution: Resolution::Claimed(transfer),
        ..
    }) = short
    else {
        return Ok(None);
    };
    let payout = transfer.payout;
    let timestamp = view
        .momentum_timestamp(payout.included_at)
        .ok_or(Error::ConfirmationOutsideView(payout.included_at))?;
    Ok(Some(ShortClaim {
        receive_hash: payout.parent.hash,
        included_at: payout.included_at,
        timestamp,
        reference_time,
        long_expires_at,
    }))
}

fn confirmation_at(
    view: &View,
    block_hash: Hash,
    included_at: MomentumId,
    expires_at: u64,
) -> Result<ShortSendConfirmation, Error> {
    let timestamp = view
        .momentum_timestamp(included_at)
        .ok_or(Error::ConfirmationOutsideView(included_at))?;
    Ok(ShortSendConfirmation {
        block_hash,
        included_at,
        timestamp,
        expires_at,
    })
}

fn short_send(
    view: &View,
    short: Option<LegResolution>,
    expires_at: u64,
) -> Result<ShortSend, Error> {
    let Some(short) = short else {
        return Ok(ShortSend::Unobserved);
    };
    if matches!(short.resolution, Resolution::Reclaimed(_)) {
        return Ok(ShortSend::Reclaimed);
    }
    let Progress::Payout {
        unlock_hash,
        unlock_included_at: Some(included_at),
        observation,
    } = short.unlock.unlock
    else {
        return Ok(ShortSend::Unobserved);
    };
    if matches!(observation, payout::Observation::MethodErrorInView { .. }) {
        return Ok(ShortSend::ReceiveRejected);
    }
    let funding::Observation::AcceptedInView {
        receive_included_at,
        ..
    } = short.unlock.funding
    else {
        return Ok(ShortSend::Unobserved);
    };
    if receive_included_at.height > included_at.height {
        return Ok(ShortSend::FundingAfterSend);
    }
    let confirmation = confirmation_at(view, unlock_hash, included_at, expires_at)?;
    let successors = view
        .tip()
        .height
        .checked_sub(included_at.height)
        .ok_or(Error::ConfirmationOutsideView(included_at))?;
    Ok(ShortSend::Confirmed {
        confirmation,
        successors,
    })
}

fn observed_depth(included_at: MomentumId, successors: u64, minimum: u64) -> Depth {
    if successors >= minimum {
        Depth::Reached {
            included_at,
            successors,
        }
    } else {
        Depth::Below {
            included_at,
            successors,
        }
    }
}

fn depth(view: &View, included: Option<MomentumId>, minimum: u64) -> Result<Depth, Error> {
    let Some(included_at) = included else {
        return Ok(Depth::Unobserved);
    };
    if view.momentum_timestamp(included_at).is_none() {
        return Err(Error::ConfirmationOutsideView(included_at));
    }
    let successors = view
        .tip()
        .height
        .checked_sub(included_at.height)
        .ok_or(Error::ConfirmationOutsideView(included_at))?;
    Ok(observed_depth(included_at, successors, minimum))
}

fn leg_depth(view: &View, leg: LegResolution, minimum: u64) -> Result<LegDepth, Error> {
    let (payout, credit) = match leg.resolution {
        Resolution::Claimed(transfer) | Resolution::Reclaimed(transfer) => (
            Some(transfer.payout.included_at),
            transfer.credit.map(|(_, included)| included),
        ),
        Resolution::Unresolved => (None, None),
    };
    Ok(LegDepth {
        payout: depth(view, payout, minimum)?,
        credit: depth(view, credit, minimum)?,
    })
}

/// Recheck history and classify observed depth at the exact selected head.
#[allow(
    clippy::too_many_arguments,
    reason = "Phase 1 code, frozen: the change would alter its public API"
)]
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
    if policy.expected_head == [0; 32]
        || policy.producer_selection == [0; 32]
        || policy.reference_time == 0
    {
        return Err(Error::Policy);
    }
    let (head, _) = history
        .latest()
        .map_err(Error::History)?
        .ok_or(Error::EmptyHistory)?;
    if head.digest != policy.expected_head {
        return Err(Error::HeadMismatch {
            recorded: head.digest,
        });
    }
    let pair = history
        .checked_pair(baseline)
        .map_err(Error::History)?
        .ok_or(Error::EmptyHistory)?;
    let view = pair.after.as_ref().unwrap_or(&pair.before);
    if view.producer_selection_digest() != Some(policy.producer_selection) {
        return Err(Error::ProducerSelection);
    }
    let tip_timestamp = view.tip_timestamp().ok_or(Error::MissingTipTime)?;
    let age_seconds = policy
        .reference_time
        .checked_sub(tip_timestamp)
        .ok_or(Error::FutureTip {
            timestamp: tip_timestamp,
        })?;
    if age_seconds > policy.maximum_age_seconds {
        return Err(Error::StaleTip { age_seconds });
    }
    let reconciliation =
        reconcile_pair(journal, &pair, funding, assets, short, long).map_err(Error::Replay)?;
    summarize(
        view,
        policy,
        tip_timestamp,
        age_seconds,
        reconciliation,
        funding,
    )
}

fn summarize(
    view: &View,
    policy: Policy,
    tip_timestamp: u64,
    age_seconds: u64,
    reconciliation: Reconciliation,
    funding: &funding::Opening,
) -> Result<Review, Error> {
    let long_expires_at = funding.long.expires_at;
    let short_claim = short_claim(
        view,
        reconciliation.current.short,
        policy.reference_time,
        long_expires_at,
    )?;
    let short_send = short_send(view, reconciliation.current.short, funding.short.expires_at)?;
    let assess = |leg| leg_depth(view, leg, policy.minimum_successors);
    let short = reconciliation.current.short.map(assess).transpose()?;
    let long = reconciliation.current.long.map(assess).transpose()?;
    Ok(Review {
        policy,
        tip_timestamp,
        age_seconds,
        capture_journal_checkpoint: None,
        retained_short_rejection: None,
        reconciliation,
        short,
        long,
        short_claim,
        short_send,
        long_expires_at,
    })
}

#[cfg(test)]
mod tests;
