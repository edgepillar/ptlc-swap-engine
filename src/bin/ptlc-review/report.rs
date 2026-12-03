use std::num::NonZeroU64;

use ptlc_swap_engine::{LongOriginalReview, exchange::{CaptureError, resolution::{FundingSequence, FundingSequenceRelation, LegResolution,
    Reconciliation, Resolution, review::{self, AfterShortClaim, Depth, LegDepth, Review}}},
    funding, view::{LongSendContext, MembershipChange}, view_history::Checkpoint};
use serde_json::{Value, json};

use super::{config::hex, observation_report::{journal_phase, membership_status, momentum, relation}};

fn checkpoint(value: Checkpoint) -> Value {
    json!({"digest": hex(&value.digest), "tip": momentum(value.tip)})
}

fn depth(value: Depth) -> Value {
    match value {
        Depth::Unobserved => json!({"status":"unobserved"}),
        Depth::Below { included_at, successors } => json!({"status":"below_threshold", "included_at":momentum(included_at), "successors":successors}),
        Depth::Reached { included_at, successors } => json!({"status":"threshold_reached", "included_at":momentum(included_at), "successors":successors}),
    }
}

fn resolution(leg: LegResolution) -> &'static str {
    match leg.resolution {
        Resolution::Unresolved => "unresolved",
        Resolution::Claimed(_) => "claimed",
        Resolution::Reclaimed(_) => "reclaimed",
    }
}

fn leg(old: Option<LegResolution>, current: Option<LegResolution>, depths: Option<LegDepth>) -> Value {
    let (Some(current), Some(depths)) = (current, depths) else { return Value::Null; };
    let funding = match current.unlock.funding {
        funding::Observation::SendOutsideView(_) => "send_outside_view",
        funding::Observation::AwaitingReceive { .. } => "awaiting_receive",
        funding::Observation::ReceiveOutsideView { .. } => "receive_outside_view",
        funding::Observation::AcceptedInView { .. } => "accepted_in_view",
    };
    json!({"funding":funding, "previous_resolution":old.map(resolution), "resolution":resolution(current),
        "payout_depth":depth(depths.payout), "credit_depth":depth(depths.credit)})
}

pub fn review(value: &Review) -> Value {
    let replay = &value.reconciliation;
    json!({"schema":"ptlc-nom-resolution-report-v1", "baseline":checkpoint(replay.baseline), "head":checkpoint(replay.head),
        "relation":relation(replay.relation), "tip_timestamp":value.tip_timestamp, "reference_time":value.policy.reference_time,
        "age_seconds":value.age_seconds, "maximum_age_seconds":value.policy.maximum_age_seconds,
        "minimum_successors":value.policy.minimum_successors, "producer_selection":hex(&value.policy.producer_selection),
        "short":leg(replay.previous.short, replay.current.short, value.short),
        "long":leg(replay.previous.long, replay.current.long, value.long)})
}

pub(super) fn long_original(original: LongOriginalReview, membership: MembershipChange) -> Value {
    json!({
        "journal_checkpoint":hex(&original.checkpoint), "journal_phase":journal_phase(original.status),
        "original_sha256":hex(&original.original_digest), "block_hash":hex(&original.block_hash),
        "before":membership_status(membership.before), "after":membership_status(membership.after),
        "action_permission":"none",
    })
}

pub(super) fn long_account_context(context: LongSendContext) -> Value {
    let predecessor = context.predecessor.map(|(header, change)| json!({
        "height":header.height, "hash":hex(&header.hash),
        "before":membership_status(change.before), "after":membership_status(change.after),
    }));
    json!({
        "predecessor":predecessor,
        "acknowledgment":{"momentum":momentum(context.acknowledgment),
            "before":context.acknowledgment_before,"after":context.acknowledgment_after},
    })
}

fn window(value: funding::ConfirmationWindow) -> Value {
    json!({
        "confirmation_bound":value.bound, "expires_at":value.expires_at, "fits":value.fits(),
    })
}

pub(super) fn disclosure_timing(budget: funding::DisclosureBudget, timing: funding::DisclosureTiming) -> Value {
    json!({
        "short_confirmation_seconds":budget.short_confirmation_seconds,
        "short_execution_observation_seconds":budget.short_execution_observation_seconds,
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

pub(super) fn funding_sequence(replay: &Reconciliation) -> Value {
    let describe = |sequence: Option<FundingSequence>| {
        let Some(sequence) = sequence else {
            return json!({"status":"unobserved"});
        };
        let status = match sequence.relation {
            FundingSequenceRelation::AcknowledgmentOutsideView => "acknowledgment_outside_view",
            FundingSequenceRelation::EarlierAcknowledgment => "earlier_acknowledgment",
            FundingSequenceRelation::AcknowledgmentCoversLongReceive => "acknowledgment_covers_long_receive",
        };
        json!({"status":status, "short_acknowledgment":momentum(sequence.short_acknowledgment),
            "long_receive_included_at":momentum(sequence.long_receive_included_at)})
    };
    json!({"previous":describe(replay.previous.funding_sequence), "current":describe(replay.current.funding_sequence),
        "action_permission":"none"})
}

pub fn error(error: CaptureError) -> &'static str {
    match error {
        CaptureError::Manifest | CaptureError::Digest | CaptureError::SnapshotSelection => "capture_manifest",
        CaptureError::Agreement => "agreement",
        CaptureError::CandidateSelection => "candidate_selection",
        CaptureError::AccountRead(_) => "rpc_archive",
        CaptureError::ResolutionReview(review::Error::Policy) => "policy",
        CaptureError::ResolutionReview(review::Error::HeadMismatch { .. }) => "head_mismatch",
        CaptureError::ResolutionReview(review::Error::ProducerSelection) => "producer_selection",
        CaptureError::ResolutionReview(review::Error::FutureTip { .. }) => "future_tip",
        CaptureError::ResolutionReview(review::Error::StaleTip { .. }) => "stale_tip",
        _ => "archive_review",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ptlc_swap_engine::view::MomentumId;

    #[test]
    fn report_keeps_a_late_short_receive_and_the_long_bound_distinct() {
        let observed = AfterShortClaim {
            short_receive_hash: [8; 32],
            short_included_at: MomentumId { height: 4, hash: [9; 32] },
            short_timestamp: 110,
            long_confirmation: funding::ConfirmationWindow { bound: 112, expires_at: 110 },
        };
        let result = after_short_claim(NonZeroU64::new(2).unwrap(), Some(observed));
        let claim = &result["observed_short_claim"];
        assert_eq!(claim["short_receive_hash"], hex(&[8; 32]));
        assert_eq!(claim["short_included_at"], momentum(observed.short_included_at));
        assert_eq!(claim["short_received_before_long_expiry"], false);
        assert_eq!(claim["long"], json!({"confirmation_bound":112,"expires_at":110,"fits":false}));
        assert_eq!(result["action_permission"], "none");
    }
}
