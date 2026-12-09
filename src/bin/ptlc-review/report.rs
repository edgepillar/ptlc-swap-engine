use std::num::NonZeroU64;

use ptlc_swap_engine::{
    LongOriginalReview, Status,
    exchange::{
        CaptureError, Progress,
        resolution::{
            FundingSequence, FundingSequenceRelation, LegResolution, Observation, Reconciliation,
            Resolution,
            review::{
                self, AfterShortClaim, Depth, EarlyLongWindow, LegDepth, PriorShortRejection,
                RetainedShortRejectionAtHead, Review, ShortSendConfirmation,
            },
        },
    },
    funding::{
        self,
        entry::state::trace::{Basis, Fact},
    },
    payout::{Component, CreditEvidence, Observation as PayoutObservation},
    view::{AccountMembership, LongSendContext, MembershipChange, MomentumId, SenderProgress},
    view_history::{Checkpoint, HandoffAccountProgress},
};
use serde_json::{Value, json};

use super::{
    config::hex,
    entry_patch::{StorageReview, storage_fact},
    observation_report::{journal_phase, membership_status, momentum, relation},
};

fn checkpoint(value: Checkpoint) -> Value {
    json!({"digest": hex(&value.digest), "tip": momentum(value.tip)})
}

fn depth(value: Depth) -> Value {
    match value {
        Depth::Unobserved => json!({"status":"unobserved"}),
        Depth::Below {
            included_at,
            successors,
        } => {
            json!({"status":"below_threshold", "included_at":momentum(included_at), "successors":successors})
        }
        Depth::Reached {
            included_at,
            successors,
        } => {
            json!({"status":"threshold_reached", "included_at":momentum(included_at), "successors":successors})
        }
    }
}

pub(super) fn resolution(leg: LegResolution) -> &'static str {
    match leg.resolution {
        Resolution::Unresolved => "unresolved",
        Resolution::Claimed(_) => "claimed",
        Resolution::Reclaimed(_) => "reclaimed",
    }
}

pub(super) fn funding_status(observation: funding::Observation) -> &'static str {
    match observation {
        funding::Observation::SendOutsideView(_) => "send_outside_view",
        funding::Observation::AwaitingReceive { .. } => "awaiting_receive",
        funding::Observation::ReceiveOutsideView { .. } => "receive_outside_view",
        funding::Observation::AcceptedInView { .. } => "accepted_in_view",
    }
}

fn leg(
    old: Option<LegResolution>,
    current: Option<LegResolution>,
    depths: Option<LegDepth>,
) -> Value {
    let (Some(current), Some(depths)) = (current, depths) else {
        return Value::Null;
    };
    json!({"funding":funding_status(current.unlock.funding), "previous_resolution":old.map(resolution), "resolution":resolution(current),
        "payout_depth":depth(depths.payout), "credit_depth":depth(depths.credit)})
}

pub(super) fn credit_evidence(previous: &Observation, current: &Observation) -> Value {
    let selected = |observation: &Observation| {
        json!({
            "short":credit_evidence_for_leg(observation.short),
            "long":credit_evidence_for_leg(observation.long),
        })
    };
    json!({"previous":selected(previous), "current":selected(current), "action_permission":"none"})
}

fn credit_evidence_for_leg(leg: Option<LegResolution>) -> Value {
    leg.and_then(LegResolution::credit_evidence)
        .map_or(Value::Null, credit_status)
}

fn credit_status(evidence: CreditEvidence) -> Value {
    match evidence {
        CreditEvidence::ReceiveNotSupplied => json!({"status":"receive_not_supplied"}),
        CreditEvidence::SignedReceiveOutsideView { receipt } => json!({
            "status":"signed_receive_outside_view","block_hash":hex(&receipt.hash),
        }),
        CreditEvidence::ReceiveInView {
            receipt,
            included_at,
        } => json!({
            "status":"receive_in_view","block_hash":hex(&receipt.hash),"included_at":momentum(included_at),
        }),
    }
}

pub fn review(value: &Review) -> Value {
    let replay = &value.reconciliation;
    let mut result = json!({"schema":"ptlc-nom-resolution-report-v1", "baseline":checkpoint(replay.baseline), "head":checkpoint(replay.head),
        "relation":relation(replay.relation), "tip_timestamp":value.tip_timestamp, "reference_time":value.policy.reference_time,
        "age_seconds":value.age_seconds, "maximum_age_seconds":value.policy.maximum_age_seconds,
        "minimum_successors":value.policy.minimum_successors, "producer_selection":hex(&value.policy.producer_selection),
        "short":leg(replay.previous.short, replay.current.short, value.short),
        "long":leg(replay.previous.long, replay.current.long, value.long)});
    if let Some(checkpoint) = value.capture_journal_checkpoint {
        result["capture_journal_checkpoint"] = json!(hex(&checkpoint));
    }
    if let Some(retained) = value.retained_short_rejection {
        result["retained_short_rejection"] = retained_short_rejection(retained);
    }
    result
}

pub(super) fn long_original(original: LongOriginalReview, membership: MembershipChange) -> Value {
    json!({
        "journal_checkpoint":hex(&original.checkpoint), "journal_phase":journal_phase(original.status),
        "original_sha256":hex(&original.original_digest), "block_hash":hex(&original.block_hash),
        "before":membership_status(membership.before), "after":membership_status(membership.after),
        "action_permission":"none",
    })
}

pub(super) fn handoff_outcome(
    replay: &Reconciliation,
    block_hash: [u8; 32],
    membership: MembershipChange,
) -> Result<Value, &'static str> {
    Ok(json!({
        "scope":"selected_momentum_windows",
        "before":handoff_observation(block_hash, membership.before, replay.previous.long)?,
        "after":handoff_observation(block_hash, membership.after, replay.current.long)?,
        "account_pool_frontier":"not_established", "finality":"not_established", "action_permission":"none",
    }))
}

pub(super) fn handoff_observation(
    block_hash: [u8; 32],
    membership: AccountMembership,
    long: Option<LegResolution>,
) -> Result<Value, &'static str> {
    let included = match membership {
        AccountMembership::Included { momentum } => Some(momentum),
        AccountMembership::Unobserved | AccountMembership::DifferentBlock { .. } => None,
    };
    let observation = match long.map(|leg| leg.unlock.unlock) {
        Some(Progress::Payout {
            unlock_hash,
            unlock_included_at,
            observation,
        }) => {
            let send_outside_view =
                observation == PayoutObservation::OutsideView(Component::UnlockSend);
            if unlock_hash != block_hash
                || unlock_included_at != included
                || send_outside_view != included.is_none()
            {
                return Err("handoff_outcome_context");
            }
            Some(observation)
        }
        _ => None,
    };
    let contract_receive = match observation {
        None | Some(PayoutObservation::OutsideView(Component::UnlockSend)) => {
            json!({"status":"not_established"})
        }
        Some(PayoutObservation::AwaitingContractReceive) => {
            json!({"status":"receive_not_supplied"})
        }
        Some(PayoutObservation::OutsideView(Component::ContractReceive)) => {
            json!({"status":"outside_selected_view"})
        }
        Some(PayoutObservation::MethodErrorInView {
            parent,
            included_at,
        }) => json!({
            "status":"method_error_in_view", "block_hash":hex(&parent.hash), "included_at":momentum(included_at),
        }),
        Some(
            PayoutObservation::PayoutInView(payout)
            | PayoutObservation::RecipientOutsideView { payout, .. }
            | PayoutObservation::RecipientInView { payout, .. },
        ) => json!({
            "status":"payout_in_view", "block_hash":hex(&payout.parent.hash),
            "payout_block_hash":hex(&payout.child.hash), "included_at":momentum(payout.included_at),
        }),
    };
    Ok(json!({
        "send":membership_status(membership), "contract_receive":contract_receive,
        "recipient_credit":observation.and_then(PayoutObservation::credit_evidence)
            .map_or_else(|| json!({"status":"not_established"}), credit_status),
    }))
}

pub(super) fn long_account_context(context: LongSendContext) -> Value {
    let predecessor = context.predecessor.map(|(header, change)| {
        json!({
            "height":header.height, "hash":hex(&header.hash),
            "before":membership_status(change.before), "after":membership_status(change.after),
        })
    });
    json!({
        "predecessor":predecessor,
        "acknowledgment":{"momentum":momentum(context.acknowledgment),
            "before":context.acknowledgment_before,"after":context.acknowledgment_after},
    })
}

fn long_sender_progress(progress: SenderProgress, retained_height: u64) -> Value {
    let status = match progress.membership {
        AccountMembership::Included { .. } => "retained_send_in_view",
        AccountMembership::DifferentBlock { .. } => "different_send_at_retained_position",
        AccountMembership::Unobserved => match progress.highest_observed {
            Some((_, header)) if header.height > retained_height => {
                "sender_observed_beyond_retained_position"
            }
            Some(_) => "sender_observed_below_retained_position",
            None => "sender_unobserved_in_window",
        },
    };
    let highest = progress.highest_observed.map(|(id, header)| {
        json!({
            "height":header.height, "block_hash":hex(&header.hash), "included_at":momentum(id),
        })
    });
    json!({"status":status, "membership":membership_status(progress.membership),
        "highest_observed":highest})
}

pub(super) fn handoff_account_progress(progress: HandoffAccountProgress) -> Value {
    json!({
        "scope":"selected_momentum_windows",
        "short":{"block_hash":hex(&progress.short.hash), "height":progress.short.height,
            "before":membership_status(progress.short_membership.before),
            "after":membership_status(progress.short_membership.after)},
        "long":{"block_hash":hex(&progress.long.hash), "height":progress.long.height,
            "before":long_sender_progress(progress.long_before, progress.long.height),
            "after":long_sender_progress(progress.long_after, progress.long.height)},
        "account_pool_frontier":"not_established", "action_permission":"none",
    })
}

pub(super) fn handoff_sender_position(progress: HandoffAccountProgress) -> Value {
    let check = handoff_sender_check(progress);
    json!({
        "status":check.status, "reason":check.reason, "retained_height":progress.long.height,
        "selected_view":long_sender_progress(progress.long_after, progress.long.height),
    })
}

fn handoff_sender_check(progress: HandoffAccountProgress) -> Check {
    let selected = progress.long_after;
    match selected.membership {
        AccountMembership::Included { .. } => check(Conflict, "long_send_already_in_view"),
        AccountMembership::DifferentBlock { .. } => {
            check(Conflict, "different_long_send_at_position")
        }
        AccountMembership::Unobserved
            if selected
                .highest_observed
                .is_some_and(|(_, header)| header.height > progress.long.height) =>
        {
            check(Conflict, "long_sender_observed_beyond_retained_position")
        }
        AccountMembership::Unobserved => check(Unknown, "account_pool_frontier_unestablished"),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum CheckStatus {
    Observed,
    Missing,
    Conflict,
    Unknown,
}

use CheckStatus::{Conflict, Missing, Observed, Unknown};

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
struct Check {
    status: CheckStatus,
    reason: &'static str,
}

fn check(status: CheckStatus, reason: &'static str) -> Check {
    Check { status, reason }
}

fn short_claim_check(leg: Option<LegResolution>, depth: Option<LegDepth>) -> Check {
    match (
        leg.map(|leg| leg.resolution),
        depth.map(|depth| depth.payout),
    ) {
        (Some(Resolution::Reclaimed(_)), _) => check(Conflict, "short_refund_observed"),
        (Some(Resolution::Claimed(_)), Some(Depth::Reached { .. })) => {
            check(Observed, "short_payout_depth_reached")
        }
        (Some(Resolution::Claimed(_)), Some(Depth::Below { .. })) => {
            check(Missing, "short_payout_below_required_depth")
        }
        _ => check(Missing, "short_payout_unobserved"),
    }
}

fn long_funding_check(leg: Option<LegResolution>) -> Check {
    match leg {
        Some(LegResolution {
            resolution: Resolution::Claimed(_) | Resolution::Reclaimed(_),
            ..
        }) => check(Conflict, "long_resolution_observed"),
        Some(leg)
            if matches!(
                leg.unlock.funding,
                funding::Observation::AcceptedInView { .. }
            ) =>
        {
            check(Observed, "long_funding_accepted_in_view")
        }
        _ => check(Missing, "long_funding_acceptance_unobserved"),
    }
}

fn long_timing_check(timing: EarlyLongWindow) -> Check {
    match timing {
        EarlyLongWindow::AwaitingShortSend => check(Missing, "verified_short_send_unobserved"),
        EarlyLongWindow::ShortReclaimed => check(Conflict, "short_refund_observed"),
        EarlyLongWindow::ShortReceiveRejected => {
            check(Conflict, "short_receive_rejection_requires_separate_policy")
        }
        EarlyLongWindow::ShortFundingAfterSend => {
            check(Conflict, "short_funding_confirmed_after_send")
        }
        EarlyLongWindow::ShortSendExpired => {
            check(Conflict, "short_send_confirmed_at_or_after_expiry")
        }
        EarlyLongWindow::Confirmed {
            long_confirmation, ..
        } if !long_confirmation.fits() => {
            check(Conflict, "long_confirmation_bound_at_or_after_expiry")
        }
        EarlyLongWindow::Confirmed { .. } => {
            check(Observed, "long_confirmation_bound_before_expiry")
        }
    }
}

pub(super) struct HandoffCandidateEvidence {
    pub(super) progress: HandoffAccountProgress,
    pub(super) short_depth: Option<Depth>,
}

pub(super) fn long_handoff_checks(
    review: &Review,
    status: Status,
    context: LongSendContext,
    timing: EarlyLongWindow,
    candidate: Option<HandoffCandidateEvidence>,
    entry: Option<EntryHandoffChecks>,
) -> Value {
    let journal = match status {
        Status::LongOriginalRetained => check(Observed, "long_original_retained"),
        Status::HandoffOutcomeUnknown => check(Unknown, "handoff_outcome_unknown"),
        _ => check(Missing, "long_original_unavailable"),
    };
    let predecessor = match context.predecessor.map(|(_, change)| change.after) {
        None => check(Observed, "first_account_block"),
        Some(AccountMembership::Included { .. }) => check(Observed, "exact_predecessor_in_view"),
        Some(AccountMembership::DifferentBlock { .. }) => {
            check(Conflict, "different_predecessor_at_position")
        }
        Some(AccountMembership::Unobserved) => check(Missing, "predecessor_outside_view"),
    };
    let acknowledgment = if context.acknowledgment_after {
        check(Observed, "acknowledgment_in_view")
    } else {
        check(Missing, "acknowledgment_outside_view")
    };
    let send = match context.send.after {
        AccountMembership::Included { .. } => check(Conflict, "long_send_already_in_view"),
        AccountMembership::DifferentBlock { .. } => {
            check(Conflict, "different_long_send_at_position")
        }
        AccountMembership::Unobserved => check(Unknown, "long_send_outside_view"),
    };
    let funding = long_funding_check(review.reconciliation.current.long);
    let timing = long_timing_check(timing);
    let mut result = json!({
        "journal":journal,
        "short_payout":short_claim_check(review.reconciliation.current.short, review.short),
        "long_funding":funding, "long_timing":timing,
        "predecessor":predecessor, "acknowledgment":acknowledgment, "long_send":send,
        "action_permission":"none",
    });
    if let Some(candidate) = candidate {
        result["selected_view_candidate"] = selected_view_candidate(
            status,
            [journal, timing, funding, predecessor, acknowledgment],
            handoff_sender_check(candidate.progress),
            entry.as_ref().map(|entry| entry.required),
            candidate.short_depth,
        );
    }
    if let Some(entry) = entry {
        result["entry"] = entry.report;
    }
    result
}

fn selected_view_candidate(
    status: Status,
    required: [Check; 5],
    sender: Check,
    entry: Option<[Check; 4]>,
    short_depth: Option<Depth>,
) -> Value {
    // The payout depth describes settlement. A selected successor threshold
    // applies to the short send in its own confirming momentum.
    let short_depth = short_depth.map(|depth| match depth {
        Depth::Unobserved => check(Missing, "short_send_depth_unobserved"),
        Depth::Below { .. } => check(Missing, "short_send_below_required_successors"),
        Depth::Reached { .. } => check(Observed, "short_send_successor_threshold_reached"),
    });
    let blockers: Vec<_> = required
        .into_iter()
        .chain(short_depth)
        .chain(entry.into_iter().flatten())
        .filter(|check| check.status != Observed)
        .chain((sender.status == Conflict).then_some(sender))
        .collect();
    let outcome = if status == Status::HandoffOutcomeUnknown {
        "handoff_outcome_unknown"
    } else if blockers.iter().any(|check| check.status == Conflict) {
        "conflict"
    } else if blockers.is_empty() {
        "checks_passed_in_selected_view"
    } else {
        "incomplete"
    };
    json!({
        "status":outcome, "blockers":blockers, "scope":"selected_momentum_view",
        "account_pool_frontier":"not_established", "action_permission":"none",
    })
}

#[derive(serde::Serialize)]
struct EntryCheck {
    #[serde(flatten)]
    check: Check,
    #[serde(flatten)]
    context: Value,
}

pub(super) struct EntryHandoffChecks {
    required: [Check; 4],
    report: Value,
}

#[derive(Clone, Copy, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ReclaimLockProfile {
    Rc3PlainCreate,
}

pub(super) fn entry_handoff_checks(
    review: &Review,
    storage: &StorageReview,
    expires_at: u64,
    confirmation_budget: NonZeroU64,
    reclaim_lock_profile: Option<ReclaimLockProfile>,
) -> Result<EntryHandoffChecks, &'static str> {
    let head = review.reconciliation.head.tip;
    let facts = storage.at(head).ok_or("entry_handoff_head")?;
    let long = review.reconciliation.current.long;
    let accepted_at = long.and_then(|leg| match leg.unlock.funding {
        funding::Observation::AcceptedInView {
            receive_included_at,
            ..
        } => Some(receive_included_at),
        _ => None,
    });
    let at_receive = accepted_at
        .map(|id| {
            storage
                .at(id)
                .map(|facts| facts.entry)
                .ok_or("entry_handoff_create_momentum")
        })
        .transpose()?
        .unwrap_or_default();
    let resolved = long.is_some_and(|leg| {
        matches!(
            leg.resolution,
            Resolution::Claimed(_) | Resolution::Reclaimed(_)
        )
    });
    let current = current_entry_check(facts.entry, resolved);
    let write = funding_write_check(at_receive, accepted_at, storage.expected_entry_sha256());
    let plain_create_receive = accepted_at.filter(|_| {
        current.check.status == Observed
            && write.check.status == Observed
            && facts.entry == at_receive
    });
    let reclaim = reclaim_policy_check(
        facts.reclaim_lock,
        reclaim_lock_profile,
        plain_create_receive,
    );
    let deadline = entry_deadline(
        expires_at,
        review.tip_timestamp,
        review.policy.reference_time,
        confirmation_budget,
    );
    Ok(EntryHandoffChecks {
        required: [current.check, write.check, reclaim.check, deadline.check],
        report: json!({
            "checkpoint":momentum(head), "current_entry":current, "funding_write":write,
            "reclaim_policy":reclaim, "deadline":deadline, "action_permission":"none",
        }),
    })
}

fn current_entry_check(fact: Fact, resolved: bool) -> EntryCheck {
    let check = match fact {
        Fact::Unobserved => check(Unknown, "long_entry_unobserved"),
        Fact::Known {
            basis: Basis::AnchorSnapshot,
            ..
        } => check(Unknown, "long_entry_snapshot_authority_unverified"),
        Fact::Known {
            value_sha256: None, ..
        } => check(Conflict, "long_entry_deleted_in_view"),
        Fact::Known {
            value_sha256: Some(_),
            ..
        } if resolved => check(Conflict, "long_entry_present_after_observed_resolution"),
        Fact::Known {
            value_sha256: Some(_),
            ..
        } => check(Observed, "long_entry_terms_in_signed_view"),
    };
    EntryCheck {
        check,
        context: json!({"evidence":storage_fact(fact)}),
    }
}

fn funding_write_check(
    at_receive: Fact,
    accepted_at: Option<MomentumId>,
    expected_entry: [u8; 32],
) -> EntryCheck {
    let check = match (accepted_at, at_receive) {
        (None, _) => check(Unknown, "long_create_receive_unobserved"),
        (
            Some(accepted),
            Fact::Known {
                basis: Basis::SignedPatch,
                momentum,
                value_sha256: Some(value),
            },
        ) if accepted == momentum && value == expected_entry => {
            check(Observed, "long_entry_written_at_create_receive")
        }
        (
            Some(accepted),
            Fact::Known {
                basis: Basis::SignedPatch,
                momentum,
                value_sha256: Some(_),
            },
        ) if accepted == momentum => check(Conflict, "long_entry_write_terms_mismatch"),
        (
            Some(_),
            Fact::Known {
                basis: Basis::SignedPatch,
                value_sha256: Some(_),
                ..
            },
        ) => check(Conflict, "long_entry_write_at_different_momentum"),
        (Some(_), _) => check(Unknown, "long_entry_write_unobserved"),
    };
    EntryCheck {
        check,
        context: json!({"create_receive":accepted_at.map(momentum)}),
    }
}

fn reclaim_policy_check(
    fact: Fact,
    profile: Option<ReclaimLockProfile>,
    plain_create_receive: Option<MomentumId>,
) -> EntryCheck {
    let mut context = json!({"evidence":storage_fact(fact)});
    if let Some(ReclaimLockProfile::Rc3PlainCreate) = profile {
        context["profile"] = json!(ReclaimLockProfile::Rc3PlainCreate);
        context["profile_source_revision"] = json!("d44923bb3407adb8fe7649d33e6b4e47af861cd7");
        // RC3 stores a companion key only for CreateWithReclaimLock, which
        // has distinct calldata and therefore a distinct entry ID. A verified
        // plain Create with its original signed entry write establishes the
        // initial policy; the complete signed window covers subsequent writes.
        if let (Fact::Unobserved, Some(receive)) = (fact, plain_create_receive) {
            context["plain_create_receive"] = momentum(receive);
            return EntryCheck {
                check: check(
                    Observed,
                    "long_reclaim_lock_absent_by_rc3_plain_create_rule",
                ),
                context,
            };
        }
    }
    let check = match fact {
        Fact::Unobserved => check(Unknown, "long_reclaim_lock_unobserved"),
        Fact::Known {
            basis: Basis::AnchorSnapshot,
            ..
        } => check(Unknown, "long_reclaim_lock_snapshot_authority_unverified"),
        Fact::Known {
            value_sha256: None, ..
        } => check(Observed, "long_reclaim_lock_absent_in_signed_view"),
        Fact::Known {
            value_sha256: Some(_),
            ..
        } => check(Conflict, "unexpected_long_reclaim_lock_in_view"),
    };
    EntryCheck { check, context }
}

fn entry_deadline(
    expires_at: u64,
    tip_time: u64,
    reference_time: u64,
    budget: NonZeroU64,
) -> EntryCheck {
    let remaining = expires_at.saturating_sub(reference_time);
    let check = if tip_time >= expires_at {
        check(Conflict, "long_entry_expired_at_selected_tip")
    } else if remaining == 0 {
        check(Conflict, "long_entry_expired_at_reference_time")
    } else if budget.get() >= remaining {
        check(Conflict, "long_confirmation_budget_reaches_expiry")
    } else {
        check(Observed, "long_confirmation_budget_fits_before_expiry")
    };
    EntryCheck {
        check,
        context: json!({
            "expires_at":expires_at, "tip_timestamp":tip_time,
            "reference_time":reference_time, "remaining_seconds":remaining, "confirmation_budget_seconds":budget,
        }),
    }
}

fn window(value: funding::ConfirmationWindow) -> Value {
    json!({
        "confirmation_bound":value.bound, "expires_at":value.expires_at, "fits":value.fits(),
    })
}

pub(super) fn disclosure_timing(
    budget: funding::DisclosureBudget,
    timing: funding::DisclosureTiming,
) -> Value {
    json!({
        "short_confirmation_seconds":budget.short_confirmation_seconds,
        "short_execution_observation_seconds":budget.short_execution_observation_seconds,
        "long_confirmation_seconds":budget.long_confirmation_seconds,
        "short":window(timing.short), "long":window(timing.long),
        "action_permission":"none",
    })
}

pub(super) fn send_confirmed_disclosure_timing(
    budget: funding::SendConfirmedDisclosureBudget,
    timing: funding::DisclosureTiming,
) -> Value {
    json!({
        "short_confirmation_seconds":budget.short_confirmation_seconds,
        "long_confirmation_seconds":budget.long_confirmation_seconds,
        "short":window(timing.short), "long":window(timing.long),
        "action_permission":"none",
    })
}

pub(super) fn after_short_claim(budget: NonZeroU64, timing: Option<AfterShortClaim>) -> Value {
    let observed = timing.map(|timing| json!({
        "short_receive_hash":hex(&timing.short_receive_hash),
        "short_included_at":momentum(timing.short_included_at),
        "short_timestamp":timing.short_timestamp,
        "short_received_before_long_expiry":timing.short_timestamp < timing.long_confirmation.expires_at,
        "long":window(timing.long_confirmation),
    }));
    json!({
        "long_confirmation_seconds":budget.get(),
        "observed_short_claim":observed,
        "action_permission":"none",
    })
}

pub(super) fn after_short_send(budget: NonZeroU64, timing: EarlyLongWindow) -> Value {
    let mut result = short_send_evidence(timing);
    result["long_confirmation_seconds"] = json!(budget.get());
    result["action_permission"] = json!("none");
    result
}

pub(super) fn short_send_confirmation(confirmation: Option<ShortSendConfirmation>) -> Value {
    confirmation.map_or(Value::Null, |confirmed| {
        json!({
            "short_block_hash":hex(&confirmed.block_hash),
            "short_included_at":momentum(confirmed.included_at),
            "short_send_timestamp":confirmed.timestamp,
            "short_expires_at":confirmed.expires_at,
        })
    })
}

pub(super) fn short_send_depth(minimum: u64, observed: Depth) -> Value {
    json!({"minimum_successors":minimum, "observation":depth(observed), "action_permission":"none"})
}

fn retained_short_rejection(value: RetainedShortRejectionAtHead) -> Value {
    json!({
        "capture_manifest":hex(&value.capture_manifest),
        "checkpoint":hex(&value.checkpoint.digest),
        "snapshot":hex(&value.checkpoint.snapshot),
        "journal_checkpoint":hex(&value.journal_checkpoint),
        "placement":short_rejection(value.placement),
        "action_permission":"none",
    })
}

pub(super) fn short_rejection(value: PriorShortRejection) -> Value {
    json!({
        "short_block_hash":hex(&value.short_block_hash),
        "short_included_at":momentum(value.short_included_at),
        "receive_block_hash":hex(&value.receive.hash),
        "previous_included_at":momentum(value.previous_included_at),
        "current_placement":membership_status(value.current_placement),
        "same_send_context":value.same_send_context,
        "applies_to_current_send":value.applies_to_current_send(),
    })
}

pub(super) fn short_send_evidence(timing: EarlyLongWindow) -> Value {
    let observation = match timing {
        EarlyLongWindow::Confirmed {
            short_block_hash,
            short_included_at,
            short_send_timestamp,
            long_confirmation,
        } => json!({
            "short_block_hash": hex(&short_block_hash),
            "short_included_at": momentum(short_included_at),
            "short_send_timestamp": short_send_timestamp,
            "long": window(long_confirmation),
        }),
        _ => Value::Null,
    };
    json!({
        "timing_check": long_timing_check(timing),
        "observed_short_send": observation,
    })
}

pub(super) fn funding_sequence(replay: &Reconciliation) -> Value {
    let describe = |sequence: Option<FundingSequence>| {
        let Some(sequence) = sequence else {
            return json!({"status":"unobserved"});
        };
        let status = match sequence.relation {
            FundingSequenceRelation::AcknowledgmentOutsideView => "acknowledgment_outside_view",
            FundingSequenceRelation::EarlierAcknowledgment => "earlier_acknowledgment",
            FundingSequenceRelation::AcknowledgmentCoversLongReceive => {
                "acknowledgment_covers_long_receive"
            }
        };
        json!({"status":status, "short_acknowledgment":momentum(sequence.short_acknowledgment),
            "long_receive_included_at":momentum(sequence.long_receive_included_at)})
    };
    json!({"previous":describe(replay.previous.funding_sequence), "current":describe(replay.current.funding_sequence),
        "action_permission":"none"})
}

pub fn error(error: CaptureError) -> &'static str {
    match error {
        CaptureError::Manifest | CaptureError::Digest | CaptureError::SnapshotSelection => {
            "capture_manifest"
        }
        CaptureError::CheckpointSelection => "capture_checkpoint",
        CaptureError::JournalSelection => "capture_journal_checkpoint",
        CaptureError::Agreement => "agreement",
        CaptureError::CandidateSelection => "candidate_selection",
        CaptureError::AccountRead(_) => "rpc_archive",
        CaptureError::ResolutionReview(review::Error::Policy) => "policy",
        CaptureError::ResolutionReview(review::Error::HeadMismatch { .. }) => "head_mismatch",
        CaptureError::ResolutionReview(review::Error::ProducerSelection) => "producer_selection",
        CaptureError::ResolutionReview(review::Error::FutureTip { .. }) => "future_tip",
        CaptureError::ResolutionReview(review::Error::StaleTip { .. }) => "stale_tip",
        CaptureError::ResolutionReview(review::Error::RetainedShortRejection) => {
            "retained_short_rejection"
        }
        CaptureError::ResolutionReview(review::Error::RetainedHandoffOutcome) => {
            "retained_handoff_outcome"
        }
        CaptureError::ResolutionReview(review::Error::Timing(funding::TimingError::Overflow)) => {
            "timing_overflow"
        }
        _ => "archive_review",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ptlc_swap_engine::{
        exchange::{LegObservation, Progress, resolution::Transfer},
        payout::ConfirmedPayout,
        view::{AccountHeader, MomentumId},
    };

    #[test]
    fn head_receipt_binds_retained_short_rejection_provenance() {
        use super::super::{Evaluation, receipt};

        let send = MomentumId {
            height: 4,
            hash: [4; 32],
        };
        let included = MomentumId {
            height: 5,
            hash: [5; 32],
        };
        let retained = RetainedShortRejectionAtHead {
            capture_manifest: [1; 32],
            journal_checkpoint: [2; 32],
            checkpoint: Checkpoint {
                digest: [3; 32],
                snapshot: [6; 32],
                tip: included,
                relation_to_previous: None,
            },
            placement: PriorShortRejection {
                short_block_hash: [7; 32],
                short_included_at: send,
                receive: AccountHeader {
                    address: [8; 20],
                    height: 9,
                    hash: [9; 32],
                },
                previous_included_at: included,
                current_placement: AccountMembership::Included { momentum: included },
                same_send_context: true,
            },
        };
        let issue = |retained| {
            let report = json!({
                "retained_short_rejection":retained_short_rejection(retained),
                "long_confirmation_after_verified_send":after_short_send(NonZeroU64::MIN, EarlyLongWindow::ShortReceiveRejected),
            });
            receipt::build(Evaluation {
                report,
                agreement: [10; 32],
                evidence: [11; 32],
                chain_id: 69,
                source: [12; 32],
                terms_binding: [13; 32],
                comparison_view: None,
                entry_storage: None,
            })
        };
        let issued = issue(retained);
        let source = &issued.document["payload"]["report"]["retained_short_rejection"];
        assert_eq!(source["capture_manifest"], hex(&retained.capture_manifest));
        assert_eq!(source["checkpoint"], hex(&retained.checkpoint.digest));
        assert_eq!(
            source["journal_checkpoint"],
            hex(&retained.journal_checkpoint)
        );
        assert_eq!(source["placement"]["applies_to_current_send"], true);
        assert_eq!(source["action_permission"], "none");
        assert!(receipt::verify(&issued.bytes(), &issue(retained)).is_ok());
        let changed = RetainedShortRejectionAtHead {
            checkpoint: Checkpoint {
                snapshot: [14; 32],
                ..retained.checkpoint
            },
            ..retained
        };
        assert_eq!(
            receipt::verify(&issued.bytes(), &issue(changed)),
            Err("receipt_mismatch")
        );
    }

    #[test]
    fn credit_report_separates_missing_signed_unplaced_and_included_receives() {
        use ptlc_swap_engine::payout::Observation as PayoutObservation;

        let paid_at = MomentumId {
            height: 4,
            hash: [4; 32],
        };
        let credited_at = MomentumId {
            height: 7,
            hash: [7; 32],
        };
        let parent = AccountHeader {
            height: 2,
            address: [2; 20],
            hash: [2; 32],
        };
        let child = AccountHeader {
            height: 1,
            hash: [3; 32],
            ..parent
        };
        let receipt = AccountHeader {
            height: 9,
            address: [9; 20],
            hash: [9; 32],
        };
        let payout = ConfirmedPayout {
            parent,
            child,
            included_at: paid_at,
        };
        let claim = |observation, credit| LegResolution {
            unlock: LegObservation {
                funding: funding::Observation::AcceptedInView {
                    send_included_at: paid_at,
                    receive: parent,
                    receive_included_at: paid_at,
                },
                unlock: Progress::Payout {
                    unlock_hash: [7; 32],
                    unlock_included_at: Some(paid_at),
                    observation,
                },
            },
            reclaim: None,
            resolution: Resolution::Claimed(Transfer { payout, credit }),
        };
        let before = Observation {
            tip: paid_at,
            funding_sequence: None,
            short: Some(claim(
                PayoutObservation::RecipientOutsideView { payout, receipt },
                None,
            )),
            long: Some(claim(PayoutObservation::PayoutInView(payout), None)),
        };
        let after = Observation {
            tip: credited_at,
            funding_sequence: None,
            short: Some(claim(
                PayoutObservation::RecipientInView {
                    payout,
                    receipt,
                    included_at: credited_at,
                },
                Some((receipt, credited_at)),
            )),
            long: None,
        };
        let result = credit_evidence(&before, &after);
        assert_eq!(
            result["previous"]["long"],
            json!({"status":"receive_not_supplied"})
        );
        assert_eq!(
            result["previous"]["short"],
            json!({"status":"signed_receive_outside_view","block_hash":hex(&receipt.hash)})
        );
        assert_eq!(
            result["current"]["short"],
            json!({
                "status":"receive_in_view","block_hash":hex(&receipt.hash),"included_at":momentum(credited_at),
            })
        );
        assert!(result["current"]["long"].is_null());
        assert_eq!(result["action_permission"], "none");
    }

    #[test]
    fn handoff_outcome_keeps_payout_and_lost_credit_bound_to_the_selected_send() {
        let send_at = MomentumId {
            height: 3,
            hash: [3; 32],
        };
        let paid_at = MomentumId {
            height: 4,
            hash: [4; 32],
        };
        let credited_at = MomentumId {
            height: 7,
            hash: [7; 32],
        };
        let parent = AccountHeader {
            height: 2,
            address: [2; 20],
            hash: [2; 32],
        };
        let child = AccountHeader {
            height: 1,
            hash: [5; 32],
            ..parent
        };
        let receipt = AccountHeader {
            height: 9,
            address: [9; 20],
            hash: [9; 32],
        };
        let payout = ConfirmedPayout {
            parent,
            child,
            included_at: paid_at,
        };
        let block_hash = [10; 32];
        let send = AccountMembership::Included { momentum: send_at };
        let leg = |observation| {
            Some(LegResolution {
                unlock: LegObservation {
                    funding: funding::Observation::AcceptedInView {
                        send_included_at: send_at,
                        receive: parent,
                        receive_included_at: send_at,
                    },
                    unlock: Progress::Payout {
                        unlock_hash: block_hash,
                        unlock_included_at: Some(send_at),
                        observation,
                    },
                },
                reclaim: None,
                resolution: Resolution::Unresolved,
            })
        };
        let credited = PayoutObservation::RecipientInView {
            payout,
            receipt,
            included_at: credited_at,
        };
        let unplaced = PayoutObservation::RecipientOutsideView { payout, receipt };
        let checkpoint = Checkpoint {
            digest: [11; 32],
            snapshot: [12; 32],
            tip: credited_at,
            relation_to_previous: None,
        };
        let replay = Reconciliation {
            baseline: checkpoint,
            head: Checkpoint {
                digest: [13; 32],
                tip: paid_at,
                ..checkpoint
            },
            relation: ptlc_swap_engine::view::Relation::ShorterPrefix,
            previous: Observation {
                tip: credited_at,
                short: None,
                long: leg(credited),
                funding_sequence: None,
            },
            current: Observation {
                tip: paid_at,
                short: None,
                long: leg(unplaced),
                funding_sequence: None,
            },
        };
        let membership = MembershipChange {
            relation: replay.relation,
            before: send,
            after: send,
        };
        let outcome = handoff_outcome(&replay, block_hash, membership).unwrap();
        assert_eq!(
            outcome["before"]["contract_receive"],
            json!({
                "status":"payout_in_view", "block_hash":hex(&parent.hash),
                "payout_block_hash":hex(&child.hash), "included_at":momentum(paid_at),
            })
        );
        assert_eq!(
            outcome["after"]["contract_receive"],
            outcome["before"]["contract_receive"]
        );
        assert_eq!(
            outcome["before"]["recipient_credit"],
            json!({
                "status":"receive_in_view", "block_hash":hex(&receipt.hash), "included_at":momentum(credited_at),
            })
        );
        assert_eq!(
            outcome["after"]["recipient_credit"],
            json!({
                "status":"signed_receive_outside_view", "block_hash":hex(&receipt.hash),
            })
        );
        assert_eq!(outcome["action_permission"], "none");
        assert_eq!(
            handoff_outcome(&replay, [14; 32], membership),
            Err("handoff_outcome_context")
        );
        let same_height_fork = AccountMembership::Included {
            momentum: MomentumId {
                hash: [15; 32],
                ..send_at
            },
        };
        assert_eq!(
            handoff_observation(block_hash, same_height_fork, leg(credited)),
            Err("handoff_outcome_context")
        );

        let rejected = PayoutObservation::MethodErrorInView {
            parent,
            included_at: paid_at,
        };
        let result = handoff_observation(block_hash, send, leg(rejected)).unwrap();
        assert_eq!(
            result["contract_receive"],
            json!({
                "status":"method_error_in_view", "block_hash":hex(&parent.hash), "included_at":momentum(paid_at),
            })
        );
        assert_eq!(
            result["recipient_credit"],
            json!({"status":"not_established"})
        );
        let pending = handoff_observation(
            block_hash,
            send,
            leg(PayoutObservation::AwaitingContractReceive),
        )
        .unwrap();
        assert_eq!(
            pending["contract_receive"],
            json!({"status":"receive_not_supplied"})
        );
        let other = AccountMembership::DifferentBlock {
            momentum: send_at,
            block_hash: [16; 32],
        };
        let incomplete = handoff_observation(block_hash, other, None).unwrap();
        assert_eq!(incomplete["send"]["status"], "different_block_at_position");
        assert_eq!(
            incomplete["contract_receive"],
            json!({"status":"not_established"})
        );
        let mut missing_send = leg(credited).unwrap();
        missing_send.unlock.unlock = Progress::Payout {
            unlock_hash: block_hash,
            unlock_included_at: None,
            observation: credited,
        };
        assert_eq!(
            handoff_observation(block_hash, other, Some(missing_send)),
            Err("handoff_outcome_context")
        );
    }

    #[test]
    fn report_keeps_a_late_short_receive_and_the_long_bound_distinct() {
        let observed = AfterShortClaim {
            short_receive_hash: [8; 32],
            short_included_at: MomentumId {
                height: 4,
                hash: [9; 32],
            },
            short_timestamp: 110,
            long_confirmation: funding::ConfirmationWindow {
                bound: 112,
                expires_at: 110,
            },
        };
        let result = after_short_claim(NonZeroU64::new(2).unwrap(), Some(observed));
        let claim = &result["observed_short_claim"];
        assert_eq!(claim["short_receive_hash"], hex(&[8; 32]));
        assert_eq!(
            claim["short_included_at"],
            momentum(observed.short_included_at)
        );
        assert_eq!(claim["short_received_before_long_expiry"], false);
        assert_eq!(
            claim["long"],
            json!({"confirmation_bound":112,"expires_at":110,"fits":false})
        );
        assert_eq!(result["action_permission"], "none");
        let early = EarlyLongWindow::Confirmed {
            short_block_hash: [10; 32],
            short_included_at: observed.short_included_at,
            short_send_timestamp: 100,
            long_confirmation: funding::ConfirmationWindow {
                bound: 109,
                expires_at: 110,
            },
        };
        assert_eq!(
            long_timing_check(early),
            check(Observed, "long_confirmation_bound_before_expiry")
        );
        let send = after_short_send(NonZeroU64::new(2).unwrap(), early);
        assert_eq!(
            send["observed_short_send"]["short_block_hash"],
            hex(&[10; 32])
        );
        assert_eq!(
            send["observed_short_send"]["short_included_at"],
            momentum(observed.short_included_at)
        );
        assert_eq!(send["action_permission"], "none");
        let expired = EarlyLongWindow::Confirmed {
            short_block_hash: [10; 32],
            short_included_at: observed.short_included_at,
            short_send_timestamp: 100,
            long_confirmation: observed.long_confirmation,
        };
        assert_eq!(
            long_timing_check(expired),
            check(Conflict, "long_confirmation_bound_at_or_after_expiry")
        );
        let displaced = after_short_send(
            NonZeroU64::new(2).unwrap(),
            EarlyLongWindow::AwaitingShortSend,
        );
        assert_eq!(displaced["observed_short_send"], Value::Null);
    }

    #[test]
    fn expired_short_send_confirmation_keeps_the_selected_cutoff_evidence() {
        let included_at = MomentumId {
            height: 4,
            hash: [5; 32],
        };
        let confirmation = ShortSendConfirmation {
            block_hash: [8; 32],
            included_at,
            timestamp: 100,
            expires_at: 100,
        };
        let timing = EarlyLongWindow::ShortSendExpired;
        let mut report = after_short_send(NonZeroU64::MIN, timing);
        assert_eq!(report["observed_short_send"], Value::Null);
        report["short_confirmation"] = short_send_confirmation(Some(confirmation));
        assert_eq!(
            report["short_confirmation"],
            json!({
                "short_block_hash":hex(&[8; 32]), "short_included_at":momentum(included_at),
                "short_send_timestamp":100, "short_expires_at":100,
            })
        );
        assert_eq!(
            long_timing_check(timing),
            check(Conflict, "short_send_confirmed_at_or_after_expiry")
        );
        assert_eq!(report["action_permission"], "none");
    }

    #[test]
    fn handoff_checks_distinguish_short_refund_from_claim_and_long_funding() {
        let included_at = MomentumId {
            height: 4,
            hash: [4; 32],
        };
        let parent = AccountHeader {
            address: [5; 20],
            height: 2,
            hash: [5; 32],
        };
        let transfer = Transfer {
            payout: ConfirmedPayout {
                parent,
                child: AccountHeader {
                    height: 1,
                    hash: [6; 32],
                    ..parent
                },
                included_at,
            },
            credit: None,
        };
        let leg = LegResolution {
            unlock: LegObservation {
                funding: funding::Observation::AcceptedInView {
                    send_included_at: included_at,
                    receive: parent,
                    receive_included_at: included_at,
                },
                unlock: Progress::AwaitingRetainedUnlock,
            },
            reclaim: None,
            resolution: Resolution::Reclaimed(transfer),
        };
        let reached = LegDepth {
            payout: Depth::Reached {
                included_at,
                successors: 2,
            },
            credit: Depth::Unobserved,
        };
        assert_eq!(
            short_claim_check(Some(leg), Some(reached)),
            check(Conflict, "short_refund_observed")
        );
        assert_eq!(
            long_funding_check(Some(leg)),
            check(Conflict, "long_resolution_observed")
        );
        let claim = LegResolution {
            resolution: Resolution::Claimed(transfer),
            ..leg
        };
        assert_eq!(
            short_claim_check(Some(claim), Some(reached)),
            check(Observed, "short_payout_depth_reached")
        );
        let below = LegDepth {
            payout: Depth::Below {
                included_at,
                successors: 1,
            },
            ..reached
        };
        assert_eq!(
            short_claim_check(Some(claim), Some(below)),
            check(Missing, "short_payout_below_required_depth")
        );
        let funded = LegResolution {
            resolution: Resolution::Unresolved,
            ..leg
        };
        assert_eq!(
            long_funding_check(Some(funded)),
            check(Observed, "long_funding_accepted_in_view")
        );
    }

    #[test]
    fn selected_view_candidate_uses_send_timing_and_preserves_conflicts() {
        use ptlc_swap_engine::{
            exchange::{LegObservation, Progress},
            view::AccountHeader,
        };

        let included_at = MomentumId {
            height: 4,
            hash: [4; 32],
        };
        let short = EarlyLongWindow::Confirmed {
            short_block_hash: [5; 32],
            short_included_at: included_at,
            short_send_timestamp: 100,
            long_confirmation: funding::ConfirmationWindow {
                bound: 109,
                expires_at: 110,
            },
        };
        let funded = LegResolution {
            unlock: LegObservation {
                funding: funding::Observation::AcceptedInView {
                    send_included_at: included_at,
                    receive: AccountHeader {
                        height: 2,
                        address: [6; 20],
                        hash: [7; 32],
                    },
                    receive_included_at: included_at,
                },
                unlock: Progress::AwaitingRetainedUnlock,
            },
            reclaim: None,
            resolution: Resolution::Unresolved,
        };
        let clear = [
            check(Observed, "long_original_retained"),
            long_timing_check(short),
            long_funding_check(Some(funded)),
            check(Observed, "exact_predecessor_in_view"),
            check(Observed, "acknowledgment_in_view"),
        ];
        let sender = check(Unknown, "account_pool_frontier_unestablished");
        let status = Status::LongOriginalRetained;
        assert_eq!(
            short_claim_check(None, None),
            check(Missing, "short_payout_unobserved")
        );
        assert_eq!(
            selected_view_candidate(status, clear, sender, None, None),
            json!({
                "status":"checks_passed_in_selected_view", "blockers":[], "scope":"selected_momentum_view",
                "account_pool_frontier":"not_established", "action_permission":"none",
            })
        );
        for (timing, outcome, reason) in [
            (
                EarlyLongWindow::AwaitingShortSend,
                "incomplete",
                "verified_short_send_unobserved",
            ),
            (
                EarlyLongWindow::ShortReceiveRejected,
                "conflict",
                "short_receive_rejection_requires_separate_policy",
            ),
            (
                EarlyLongWindow::ShortSendExpired,
                "conflict",
                "short_send_confirmed_at_or_after_expiry",
            ),
            (
                EarlyLongWindow::Confirmed {
                    short_block_hash: [5; 32],
                    short_included_at: included_at,
                    short_send_timestamp: 100,
                    long_confirmation: funding::ConfirmationWindow {
                        bound: 110,
                        expires_at: 110,
                    },
                },
                "conflict",
                "long_confirmation_bound_at_or_after_expiry",
            ),
        ] {
            let mut required = clear;
            required[1] = long_timing_check(timing);
            let result = selected_view_candidate(status, required, sender, None, None);
            assert_eq!(result["status"], outcome);
            assert_eq!(result["blockers"][0]["reason"], reason);
        }
        let conflict = check(Conflict, "long_sender_observed_beyond_retained_position");
        let result = selected_view_candidate(status, clear, conflict, None, None);
        assert_eq!(result["status"], "conflict");
        assert_eq!(result["blockers"], json!([conflict]));
        let mut prior = clear;
        prior[0] = check(Unknown, "handoff_outcome_unknown");
        let result =
            selected_view_candidate(Status::HandoffOutcomeUnknown, prior, conflict, None, None);
        assert_eq!(result["status"], "handoff_outcome_unknown");
        assert_eq!(result["blockers"], json!([prior[0], conflict]));

        let written = Fact::Known {
            basis: Basis::SignedPatch,
            momentum: included_at,
            value_sha256: Some([9; 32]),
        };
        let deleted = Fact::Known {
            basis: Basis::SignedPatch,
            momentum: included_at,
            value_sha256: None,
        };
        let anchor = Fact::Known {
            basis: Basis::AnchorSnapshot,
            momentum: included_at,
            value_sha256: Some([9; 32]),
        };
        let entry = [
            current_entry_check(written, false).check,
            funding_write_check(written, Some(included_at), [9; 32]).check,
            reclaim_policy_check(deleted, None, None).check,
            entry_deadline(110, 104, 104, NonZeroU64::MIN).check,
        ];
        assert_eq!(
            selected_view_candidate(status, clear, sender, Some(entry), None)["status"],
            "checks_passed_in_selected_view"
        );
        for (fact, expected) in [(deleted, "conflict"), (anchor, "incomplete")] {
            let mut checked = entry;
            checked[0] = current_entry_check(fact, false).check;
            let result = selected_view_candidate(status, clear, sender, Some(checked), None);
            assert_eq!(result["status"], expected);
            assert_eq!(result["blockers"], json!([checked[0]]));
        }
        let mut wrong_write = entry;
        wrong_write[1] = funding_write_check(written, Some(included_at), [8; 32]).check;
        let result = selected_view_candidate(status, clear, sender, Some(wrong_write), None);
        assert_eq!(result["status"], "conflict");
        assert_eq!(result["blockers"], json!([wrong_write[1]]));

        let reached = Depth::Reached {
            included_at,
            successors: 1,
        };
        assert_eq!(
            short_send_depth(1, reached),
            json!({
                "minimum_successors":1,
                "observation":{"status":"threshold_reached", "included_at":momentum(included_at), "successors":1},
                "action_permission":"none",
            })
        );
        assert_eq!(
            selected_view_candidate(status, clear, sender, Some(entry), Some(reached))["status"],
            "checks_passed_in_selected_view"
        );
        for (depth, reason) in [
            (Depth::Unobserved, "short_send_depth_unobserved"),
            (
                Depth::Below {
                    included_at,
                    successors: 0,
                },
                "short_send_below_required_successors",
            ),
        ] {
            let result = selected_view_candidate(status, clear, sender, Some(entry), Some(depth));
            assert_eq!(result["status"], "incomplete");
            assert_eq!(result["blockers"], json!([check(Missing, reason)]));
        }
        for timing in [
            EarlyLongWindow::ShortSendExpired,
            EarlyLongWindow::Confirmed {
                short_block_hash: [5; 32],
                short_included_at: included_at,
                short_send_timestamp: 100,
                long_confirmation: funding::ConfirmationWindow {
                    bound: 110,
                    expires_at: 110,
                },
            },
        ] {
            let mut expired = clear;
            expired[1] = long_timing_check(timing);
            let result =
                selected_view_candidate(status, expired, sender, Some(entry), Some(reached));
            assert_eq!(result["status"], "conflict");
            assert_eq!(result["blockers"], json!([expired[1]]));
        }
    }

    #[test]
    fn account_progress_reports_a_higher_height_without_claiming_send_inclusion() {
        let included_at = MomentumId {
            height: 4,
            hash: [4; 32],
        };
        let header = AccountHeader {
            address: [5; 20],
            height: 7,
            hash: [6; 32],
        };
        let progress = SenderProgress {
            membership: AccountMembership::Unobserved,
            highest_observed: Some((included_at, header)),
        };
        let result = long_sender_progress(progress, 6);
        assert_eq!(result["status"], "sender_observed_beyond_retained_position");
        assert_eq!(
            result["membership"],
            membership_status(AccountMembership::Unobserved)
        );
        assert_eq!(
            result["highest_observed"],
            json!({
                "height":7,"block_hash":hex(&header.hash),"included_at":momentum(included_at),
            })
        );

        let matched = SenderProgress {
            membership: AccountMembership::Included {
                momentum: included_at,
            },
            ..progress
        };
        assert_eq!(
            long_sender_progress(matched, 6)["status"],
            "retained_send_in_view"
        );
        let other = SenderProgress {
            membership: AccountMembership::DifferentBlock {
                momentum: included_at,
                block_hash: [8; 32],
            },
            ..progress
        };
        assert_eq!(
            long_sender_progress(other, 6)["status"],
            "different_send_at_retained_position"
        );
    }

    #[test]
    fn handoff_sender_position_uses_only_selected_view_evidence() {
        let momentum = MomentumId {
            height: 4,
            hash: [4; 32],
        };
        let long = AccountHeader {
            address: [5; 20],
            height: 6,
            hash: [6; 32],
        };
        let short = AccountHeader {
            address: [7; 20],
            ..long
        };
        let outside = SenderProgress {
            membership: AccountMembership::Unobserved,
            highest_observed: None,
        };
        let progress = HandoffAccountProgress {
            short,
            short_membership: MembershipChange {
                relation: ptlc_swap_engine::view::Relation::Fork,
                before: AccountMembership::Unobserved,
                after: AccountMembership::Unobserved,
            },
            long,
            long_before: SenderProgress {
                membership: AccountMembership::Included { momentum },
                highest_observed: Some((momentum, long)),
            },
            long_after: outside,
        };
        let checked = |long_after| {
            handoff_sender_position(HandoffAccountProgress {
                long_after,
                ..progress
            })
        };
        let higher = AccountHeader {
            height: 7,
            hash: [9; 32],
            ..long
        };
        let evaluated = checked(SenderProgress {
            highest_observed: Some((momentum, higher)),
            ..outside
        });
        assert_eq!(evaluated["status"], "conflict");
        assert_eq!(
            evaluated["reason"],
            "long_sender_observed_beyond_retained_position"
        );
        assert_eq!(evaluated["retained_height"], 6);
        assert_eq!(
            evaluated["selected_view"]["membership"],
            membership_status(AccountMembership::Unobserved)
        );
        assert_eq!(
            evaluated["selected_view"]["highest_observed"],
            json!({
                "height":7,"block_hash":hex(&higher.hash),"included_at":super::momentum(momentum),
            })
        );
        let lower = AccountHeader { height: 5, ..long };
        for selected in [
            outside,
            SenderProgress {
                highest_observed: Some((momentum, lower)),
                ..outside
            },
        ] {
            let evaluated = checked(selected);
            assert_eq!(evaluated["status"], "unknown");
            assert_eq!(evaluated["reason"], "account_pool_frontier_unestablished");
        }
        for (membership, reason) in [
            (
                AccountMembership::Included { momentum },
                "long_send_already_in_view",
            ),
            (
                AccountMembership::DifferentBlock {
                    momentum,
                    block_hash: [8; 32],
                },
                "different_long_send_at_position",
            ),
        ] {
            let evaluated = checked(SenderProgress {
                membership,
                ..outside
            });
            assert_eq!(evaluated["status"], "conflict");
            assert_eq!(evaluated["reason"], reason);
        }
    }

    #[test]
    fn entry_handoff_links_the_exact_funding_receive_and_distinguishes_storage_authority() {
        let receive = MomentumId {
            height: 20,
            hash: [2; 32],
        };
        let other = MomentumId {
            hash: [3; 32],
            ..receive
        };
        let written = Fact::Known {
            basis: Basis::SignedPatch,
            momentum: receive,
            value_sha256: Some([4; 32]),
        };
        let deleted = Fact::Known {
            basis: Basis::SignedPatch,
            momentum: other,
            value_sha256: None,
        };
        let snapshot = Fact::Known {
            basis: Basis::AnchorSnapshot,
            momentum: receive,
            value_sha256: Some([4; 32]),
        };
        assert_eq!(current_entry_check(written, false).check.status, Observed);
        assert_eq!(
            current_entry_check(written, true).check.reason,
            "long_entry_present_after_observed_resolution"
        );
        assert_eq!(
            current_entry_check(deleted, false).check.reason,
            "long_entry_deleted_in_view"
        );
        assert_eq!(current_entry_check(snapshot, false).check.status, Unknown);
        assert_eq!(
            current_entry_check(Fact::Unobserved, false).check.reason,
            "long_entry_unobserved"
        );

        assert_eq!(
            json!(funding_write_check(written, Some(receive), [4; 32])),
            json!({
                "status":"observed", "reason":"long_entry_written_at_create_receive", "create_receive":momentum(receive),
            })
        );
        assert_eq!(
            funding_write_check(written, Some(receive), [7; 32])
                .check
                .reason,
            "long_entry_write_terms_mismatch"
        );
        assert_eq!(
            funding_write_check(written, Some(other), [4; 32])
                .check
                .reason,
            "long_entry_write_at_different_momentum"
        );
        assert_eq!(
            funding_write_check(written, None, [4; 32]).check.status,
            Unknown
        );
        assert_eq!(
            funding_write_check(snapshot, Some(receive), [4; 32])
                .check
                .reason,
            "long_entry_write_unobserved"
        );
        assert_eq!(
            funding_write_check(deleted, Some(other), [4; 32])
                .check
                .status,
            Unknown
        );
        assert_eq!(
            reclaim_policy_check(written, None, None).check.reason,
            "unexpected_long_reclaim_lock_in_view"
        );
        assert_eq!(
            reclaim_policy_check(deleted, None, None).check.status,
            Observed
        );
        assert_eq!(
            reclaim_policy_check(snapshot, None, None).check.status,
            Unknown
        );

        let profile = Some(ReclaimLockProfile::Rc3PlainCreate);
        let reason =
            |fact, profile, accepted| reclaim_policy_check(fact, profile, accepted).check.reason;
        assert_eq!(
            reason(Fact::Unobserved, None, Some(receive)),
            "long_reclaim_lock_unobserved"
        );
        assert_eq!(
            reason(Fact::Unobserved, profile, None),
            "long_reclaim_lock_unobserved"
        );
        let known = reclaim_policy_check(Fact::Unobserved, profile, Some(receive));
        assert_eq!(known.check.status, Observed);
        assert_eq!(
            known.check.reason,
            "long_reclaim_lock_absent_by_rc3_plain_create_rule"
        );
        assert_eq!(known.context["evidence"], json!({"status":"unobserved"}));
        assert_eq!(known.context["plain_create_receive"], momentum(receive));
        assert_eq!(
            reason(written, profile, Some(receive)),
            "unexpected_long_reclaim_lock_in_view"
        );
        assert_eq!(
            reason(deleted, profile, Some(receive)),
            "long_reclaim_lock_absent_in_signed_view"
        );
        assert_eq!(
            reason(snapshot, profile, Some(receive)),
            "long_reclaim_lock_snapshot_authority_unverified"
        );
    }

    #[test]
    fn entry_handoff_deadline_requires_the_full_budget_strictly_before_expiry() {
        let check = |tip, reference, budget| {
            entry_deadline(110, tip, reference, NonZeroU64::new(budget).unwrap())
        };
        assert_eq!(check(100, 105, 4).check.status, Observed);
        assert_eq!(
            check(100, 105, 5).check.reason,
            "long_confirmation_budget_reaches_expiry"
        );
        assert_eq!(
            check(100, 105, u64::MAX).check.reason,
            "long_confirmation_budget_reaches_expiry"
        );
        assert_eq!(
            check(109, 110, 1).check.reason,
            "long_entry_expired_at_reference_time"
        );
        assert_eq!(
            check(110, 111, 1).check.reason,
            "long_entry_expired_at_selected_tip"
        );
        assert_eq!(check(110, 111, 1).context["remaining_seconds"], 0);
    }
}
