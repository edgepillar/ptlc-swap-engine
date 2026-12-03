//! Combine already checked Bitcoin claim and NoM payout observations.

use ptlc_swap_engine::{
    bitcoin::{nom_point_lock::unlock::{Progress, SelectedReview}, refund_context::Window},
    payout::Observation,
    view_history::Checkpoint,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{bitcoin_funding::{CompletionPlacement, CrossChainTerms}, config::hex, observation_report::momentum};

#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Policy {
    minimum_bitcoin_successors: u32,
    minimum_nom_successors: u64,
}

pub(super) struct BitcoinEvidence<'a> {
    pub window: Window,
    pub archive_sha256: [u8; 32],
    pub placement: &'a CompletionPlacement,
}

pub(super) struct NomEvidence<'a> {
    pub checkpoint: Checkpoint,
    pub unlock: &'a SelectedReview,
    pub terms: CrossChainTerms,
    pub adaptor_point: [u8; 33],
}

pub(super) fn report(policy: Policy, bitcoin: BitcoinEvidence<'_>, nom: NomEvidence<'_>) -> Value {
    let bitcoin_successors = bitcoin.placement.spend.and_then(|spend| bitcoin.window.tip.height.checked_sub(spend.height));
    let bitcoin_depth_met = bitcoin_successors.is_some_and(|depth| depth >= policy.minimum_bitcoin_successors);
    let claim = bitcoin.placement.spend.map(|spend| json!({
        "block_hash":spend.block.to_string(),"height":spend.height,"txid":spend.txid.to_string(),"wtxid":spend.wtxid.to_string(),
    }));

    let (nom_status, nom_receive, nom_successors) = match nom.unlock.progress {
        Progress::InView { before_expiry: true, payout: Observation::RecipientInView { payout, receipt, included_at }, .. } => {
            let observed = json!({"payout_hash":hex(&payout.child.hash),"recipient_receive_hash":hex(&receipt.hash),
                "included_at":momentum(included_at)});
            ("recipient_receive_in_view", Some(observed), nom.checkpoint.tip.height.checked_sub(included_at.height))
        }
        Progress::FundingNotEstablished => ("funding_not_established", None, None),
        Progress::SendOutsideView => ("unlock_outside_view", None, None),
        Progress::InView { before_expiry: false, .. } => ("unlock_not_before_expiry", None, None),
        Progress::InView { payout: Observation::MethodErrorInView { .. }, .. } => ("method_error_in_view", None, None),
        Progress::InView { payout: Observation::PayoutInView(_) | Observation::RecipientOutsideView { .. }, .. } =>
            ("recipient_receive_not_established", None, None),
        Progress::InView { .. } => ("contract_receive_not_established", None, None),
    };
    let nom_depth_met = nom_successors.is_some_and(|depth| depth >= policy.minimum_nom_successors);
    let status = if bitcoin_depth_met && nom_depth_met { "conditions_met_in_selected_views" } else { "conditions_not_met" };
    json!({
        "scope":"caller_selected_bitcoin_regtest_and_nom_views","status":status,
        "binding":{"nom_chain_id":nom.terms.nom_chain_id,"nom_entry_id":hex(&nom.terms.nom_entry_id),
            "nom_create_sha256":hex(&nom.terms.nom_capture_sha256),"claim_template_sha256":hex(&nom.terms.claim_template_sha256),
            "alice_pre_signature_sha256":hex(&nom.terms.alice_pre_signature_sha256),"adaptor_point":hex(&nom.adaptor_point)},
        "bitcoin":{"status":bitcoin.placement.status,"claim":claim,"archive_sha256":hex(&bitcoin.archive_sha256),
            "headers_sha256":hex(&bitcoin.window.header_bytes_sha256),"successors":bitcoin_successors,
            "minimum_successors":policy.minimum_bitcoin_successors,"minimum_met":bitcoin_depth_met},
        "nom":{"status":nom_status,"receive":nom_receive,"checkpoint":hex(&nom.checkpoint.digest),
            "snapshot":hex(&nom.checkpoint.snapshot),"tip":momentum(nom.checkpoint.tip),"successors":nom_successors,
            "minimum_successors":policy.minimum_nom_successors,"minimum_met":nom_depth_met},
        "cross_chain_clock_binding":"not_established","canonicality":"not_established","finality":"not_established",
        "action_permission":"none",
    })
}

#[cfg(test)]
mod tests;
