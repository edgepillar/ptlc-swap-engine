use ptlc_swap_engine::{
    Status,
    view::{AccountMembership, MomentumId, Relation},
};
use serde_json::{Value, json};

use super::config::hex;

pub(super) fn journal_phase(status: Status) -> &'static str {
    match status {
        Status::Empty => "empty",
        Status::RecoveryOutcomeUnknown => "recovery_outcome_unknown",
        Status::LongCompletionRetained => "long_completion_retained",
        Status::LongOriginalRetained => "long_original_retained",
        Status::HandoffOutcomeUnknown => "handoff_outcome_unknown",
    }
}

pub(super) fn momentum(id: MomentumId) -> Value {
    json!({"height":id.height,"hash":hex(&id.hash)})
}

pub(super) fn membership_status(value: AccountMembership) -> Value {
    match value {
        AccountMembership::Unobserved => json!({"status":"outside_selected_view"}),
        AccountMembership::Included { momentum: id } => {
            json!({"status":"in_selected_view","momentum":momentum(id)})
        }
        AccountMembership::DifferentBlock {
            momentum: id,
            block_hash,
        } => {
            json!({"status":"different_block_at_position","momentum":momentum(id),"block_hash":hex(&block_hash)})
        }
    }
}

pub(super) fn relation(value: Relation) -> &'static str {
    match value {
        Relation::Same => "same",
        Relation::Extension => "extension",
        Relation::ShorterPrefix => "shorter_prefix",
        Relation::Fork => "fork",
    }
}
