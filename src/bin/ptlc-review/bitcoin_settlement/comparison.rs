use serde_json::{Value, json};

use super::{NomView, ReceivePlacement, Review};
use crate::{bitcoin_comparison::completion_placement_relation, config::hex, observation_report::momentum};

pub(crate) fn compare(left: &Review, right: &Review) -> Result<Value, &'static str> {
    if left.terms != right.terms || left.adaptor_point != right.adaptor_point {
        return Err("bitcoin_compare_settlement_binding");
    }
    let same_policy = left.policy == right.policy;
    let same_nom_selection = left.nom.anchor == right.nom.anchor && match (left.nom.view, right.nom.view) {
        (NomView::History { producer_selection: a, .. }, NomView::History { producer_selection: b, .. }) => a == b,
        (NomView::Archive { manifest_sha256: a, .. }, NomView::Archive { manifest_sha256: b, .. }) => a == b,
        _ => false,
    };
    let (status, condition_relation) = match (same_policy, same_nom_selection) {
        (false, _) => ("policy_changed", None),
        (true, false) => ("nom_selection_changed", None),
        (true, true) => ("compared", Some(condition_relation(left.conditions_met(), right.conditions_met()))),
    };
    let nom_checkpoint_relation = match (same_nom_selection, left.nom.view, right.nom.view) {
        (false, _, _) => "different_selection",
        (true, NomView::History { checkpoint: a, .. }, NomView::History { checkpoint: b, .. }) =>
            if a.digest == b.digest { "same_checkpoint" } else { "different_checkpoints" },
        (true, _, _) => "same_archive_manifest",
    };
    Ok(json!({
        "scope":"caller_selected_bitcoin_regtest_and_nom_view_pairs","status":status,
        "binding":left.binding(),"successor_minima_match":same_policy,
        "condition_relation":condition_relation,
        "bitcoin_placement_relation":completion_placement_relation(left.bitcoin.claim, right.bitcoin.claim),
        "nom_checkpoint_relation":nom_checkpoint_relation,
        "nom_receive_placement_relation":same_nom_selection.then(|| receive_relation(left.nom.receive, right.nom.receive)),
        "left":side(left),"right":side(right),
        "cross_chain_clock_binding":"not_established","canonicality":"not_established","finality":"not_established",
        "action_permission":"none",
    }))
}

fn condition_relation(left_met: bool, right_met: bool) -> &'static str {
    match (left_met, right_met) {
        (true, true) => "met_in_both",
        (true, false) => "met_only_in_left",
        (false, true) => "met_only_in_right",
        (false, false) => "met_in_neither",
    }
}

fn receive_relation(left: Option<ReceivePlacement>, right: Option<ReceivePlacement>) -> &'static str {
    match (left, right) {
        (Some(a), Some(b)) if a == b => "same_position",
        (Some(a), Some(b)) if a.receipt_hash == b.receipt_hash && a.payout_hash == b.payout_hash => "same_receive_different_position",
        (Some(_), Some(_)) => "different_receives_in_selected_views",
        (Some(_), None) => "verified_receive_only_in_left",
        (None, Some(_)) => "verified_receive_only_in_right",
        (None, None) => "no_verified_receive",
    }
}

fn side(review: &Review) -> Value {
    let nom = &review.nom;
    let mut report = json!({
        "conditions_met":review.conditions_met(),"bitcoin":review.bitcoin_side(),"nom":review.nom_side(),
        "nom_source_id":hex(&nom.anchor.source_id),"nom_anchor":momentum(nom.anchor.anchor),
    });
    if let NomView::History { producer_selection, .. } = nom.view {
        report["nom_producer_selection"] = json!(hex(&producer_selection));
    }
    report
}
