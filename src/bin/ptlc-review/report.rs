use ptlc_swap_engine::{exchange::{CaptureError, resolution::{FundingSequence, FundingSequenceRelation, LegResolution,
    Reconciliation, Resolution, review::{self, Depth, LegDepth, Review}}},
    funding, view::{MomentumId, Relation}, view_history::Checkpoint};
use serde_json::{Value, json};

use super::config::hex;

pub(super) fn momentum(id: MomentumId) -> Value {
    json!({"height": id.height, "hash": hex(&id.hash)})
}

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

pub(super) fn relation(value: Relation) -> &'static str {
    match value {
        Relation::Same => "same",
        Relation::Extension => "extension",
        Relation::ShorterPrefix => "shorter_prefix",
        Relation::Fork => "fork",
    }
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

pub(super) fn disclosure_timing(budget: funding::DisclosureBudget, timing: funding::DisclosureTiming) -> Value {
    let window = |value: funding::ConfirmationWindow| json!({
        "confirmation_bound":value.bound, "expires_at":value.expires_at, "fits":value.fits(),
    });
    json!({
        "short_confirmation_seconds":budget.short_confirmation_seconds,
        "short_execution_observation_seconds":budget.short_execution_observation_seconds,
        "long_confirmation_seconds":budget.long_confirmation_seconds,
        "short":window(timing.short), "long":window(timing.long),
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
