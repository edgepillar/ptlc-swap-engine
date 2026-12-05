//! Summarize the checked refund placements of a selected Bitcoin and NoM pair.

use ptlc_swap_engine::{
    bitcoin::{funding_spends::Spend, nom_point_lock::reclaim::SelectedReview, refund_context::{RefundClock, Window}},
    payout::Observation,
    reclaim::Progress,
    view_history::AnchorPin,
};
use serde_json::{Value, json};

use super::{
    bitcoin_funding::{CrossChainTerms, inclusion_clock_report},
    bitcoin_settlement::{NomView, Policy},
    config::hex,
    observation_report::momentum,
};

pub(super) struct BitcoinEvidence {
    pub window: Window,
    pub archive_sha256: [u8; 32],
    pub status: &'static str,
    pub refund: Option<(Spend, RefundClock)>,
}

pub(super) struct NomEvidence<'a> {
    pub anchor: AnchorPin,
    pub view: NomView,
    pub reclaim: Option<&'a SelectedReview>,
    pub terms: CrossChainTerms,
    pub adaptor_point: [u8; 33],
}

pub(super) fn report(policy: Policy, bitcoin: BitcoinEvidence, nom: NomEvidence<'_>) -> Value {
    let bitcoin_successors = bitcoin.refund.and_then(|(spend, _)| bitcoin.window.tip.height.checked_sub(spend.height));
    let bitcoin_met = bitcoin_successors.is_some_and(|depth| depth >= policy.minimum_bitcoin_successors);
    let refund = bitcoin.refund.map(|(spend, clock)| json!({
        "block_hash":spend.block.to_string(),"height":spend.height,"txid":spend.txid.to_string(),"wtxid":spend.wtxid.to_string(),
        "transaction_index":spend.transaction_index,"input_index":spend.input_index,"inclusion_clock":inclusion_clock_report(clock),
    }));

    let (nom_status, receive, nom_successors) = match nom.reclaim.map(|reclaim| reclaim.progress) {
        Some(Progress::InView { refund: Observation::RecipientInView { payout, receipt, included_at }, .. }) => {
            let receive = json!({"refund_send_hash":hex(&payout.child.hash),"funder_receive_hash":hex(&receipt.hash),
                "included_at":momentum(included_at)});
            ("funder_receive_in_view", Some(receive), nom.view.tip().height.checked_sub(included_at.height))
        }
        None => ("reclaim_evidence_not_supplied", None, None),
        Some(Progress::AwaitingFundingAcceptance) => ("funding_not_established", None, None),
        Some(Progress::AwaitingReclaimSend) => ("reclaim_not_established", None, None),
        Some(Progress::SendOutsideView(_)) => ("reclaim_outside_view", None, None),
        Some(Progress::InView { refund: Observation::MethodErrorInView { .. }, .. }) => ("method_error_in_view", None, None),
        Some(Progress::InView { refund: Observation::PayoutInView(_) | Observation::RecipientOutsideView { .. }, .. }) =>
            ("funder_receive_not_established", None, None),
        Some(Progress::InView { .. }) => ("contract_receive_not_established", None, None),
    };
    let nom_met = nom_successors.is_some_and(|depth| depth >= policy.minimum_nom_successors);
    let status = match (bitcoin_met, nom_met) {
        (true, true) => "refund_conditions_met_on_both_sides",
        (true, false) => "refund_conditions_met_only_on_bitcoin",
        (false, true) => "refund_conditions_met_only_on_nom",
        (false, false) => "refund_conditions_not_met",
    };
    let mut nom_report = json!({"status":nom_status,"receive":receive,"tip":momentum(nom.view.tip()),
        "source_id":hex(&nom.anchor.source_id),"anchor":momentum(nom.anchor.anchor),
        "successors":nom_successors,"minimum_successors":policy.minimum_nom_successors,"minimum_met":nom_met});
    match nom.view {
        NomView::History { checkpoint, producer_selection } => {
            nom_report["checkpoint"] = json!(hex(&checkpoint.digest));
            nom_report["snapshot"] = json!(hex(&checkpoint.snapshot));
            nom_report["producer_selection"] = json!(hex(&producer_selection));
        }
        NomView::Archive { manifest_sha256, .. } => {
            nom_report["archive_manifest_sha256"] = json!(hex(&manifest_sha256));
        }
    }
    json!({
        "scope":"caller_selected_bitcoin_regtest_and_nom_views","status":status,
        "binding":nom.terms.binding_report(&nom.adaptor_point),
        "bitcoin":{"status":bitcoin.status,"refund":refund,"archive_sha256":hex(&bitcoin.archive_sha256),
            "headers_sha256":hex(&bitcoin.window.header_bytes_sha256),"successors":bitcoin_successors,
            "minimum_successors":policy.minimum_bitcoin_successors,"minimum_met":bitcoin_met},
        "nom":nom_report,
        "cross_chain_clock_binding":"not_established","canonicality":"not_established","finality":"not_established",
        "action_permission":"none",
    })
}

#[cfg(test)]
mod tests;
