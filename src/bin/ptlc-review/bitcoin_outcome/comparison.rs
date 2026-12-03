use serde_json::{Value, json};

use super::{AnchorPin, Checkpoint, CrossChainTerms, NomReceive, Outcome, Policy, Spend, hex, momentum};
use crate::bitcoin_comparison::completion_placement_relation;

pub(crate) struct Selection {
    pub(super) policy: Policy,
    pub(super) terms: CrossChainTerms,
    pub(super) adaptor_point: [u8; 33],
    pub(super) pattern: &'static str,
    pub(super) bitcoin: Option<(Outcome, Spend)>,
    pub(super) bitcoin_archive: [u8; 32],
    pub(super) bitcoin_depth: Option<u32>,
    pub(super) bitcoin_met: bool,
    pub(super) nom: Option<(Outcome, NomReceive)>,
    pub(super) nom_anchor: AnchorPin,
    pub(super) nom_checkpoint: Checkpoint,
    pub(super) nom_producer_selection: [u8; 32],
    pub(super) nom_depth: Option<u64>,
    pub(super) nom_met: bool,
}

pub(crate) fn compare(left: &Selection, right: &Selection) -> Result<Value, &'static str> {
    if left.terms != right.terms || left.adaptor_point != right.adaptor_point {
        return Err("bitcoin_compare_outcome_binding");
    }
    let bitcoin_minimum_matches = left.policy.minimum_bitcoin_successors == right.policy.minimum_bitcoin_successors;
    let nom_minimum_matches = left.policy.minimum_nom_successors == right.policy.minimum_nom_successors;
    let same_nom_selection = left.nom_anchor == right.nom_anchor && left.nom_producer_selection == right.nom_producer_selection;
    let comparable = bitcoin_minimum_matches && nom_minimum_matches && same_nom_selection;
    let nom_checkpoint_relation = match (same_nom_selection, left.nom_checkpoint.digest == right.nom_checkpoint.digest) {
        (false, _) => "different_selection",
        (true, true) => "same_checkpoint",
        (true, false) => "different_checkpoints",
    };
    Ok(json!({
        "scope":"caller_selected_bitcoin_regtest_and_nom_view_pairs",
        "status":if comparable { "compared" } else { "partially_compared" },
        "binding":left.terms.binding_report(&left.adaptor_point),
        "bitcoin_minimum_matches":bitcoin_minimum_matches,"nom_minimum_matches":nom_minimum_matches,
        "bitcoin_placement_relation":bitcoin_relation(left.bitcoin, right.bitcoin),
        "nom_checkpoint_relation":nom_checkpoint_relation,
        "nom_placement_relation":same_nom_selection.then(|| nom_relation(left.nom, right.nom)),
        "bitcoin_depth_relation":bitcoin_minimum_matches.then(|| depth_relation(left.bitcoin_met, right.bitcoin_met)),
        "nom_depth_relation":(nom_minimum_matches && same_nom_selection).then(|| depth_relation(left.nom_met, right.nom_met)),
        "paired_depth_relation":comparable.then(|| depth_relation(left.bitcoin_met && left.nom_met, right.bitcoin_met && right.nom_met)),
        "left":side(left),"right":side(right),
        "cross_chain_clock_binding":"not_established","canonicality":"not_established","finality":"not_established",
        "action_permission":"none",
    }))
}

fn bitcoin_relation(left: Option<(Outcome, Spend)>, right: Option<(Outcome, Spend)>) -> &'static str {
    if matches!((left, right), (Some((a, _)), Some((b, _))) if a != b) {
        return "different_verified_outcomes";
    }
    completion_placement_relation(left.map(|(_, spend)| spend), right.map(|(_, spend)| spend))
}

fn nom_relation(left: Option<(Outcome, NomReceive)>, right: Option<(Outcome, NomReceive)>) -> &'static str {
    match (left, right) {
        (Some((a, _)), Some((b, _))) if a != b => "different_verified_outcomes",
        (Some((_, a)), Some((_, b))) if a == b => "same_position",
        (Some((_, a)), Some((_, b))) if a.send == b.send && a.receive == b.receive => "same_receive_different_position",
        (Some(_), Some(_)) => "different_receives_in_selected_views",
        (Some(_), None) => "verified_position_only_in_left",
        (None, Some(_)) => "verified_position_only_in_right",
        (None, None) => "no_verified_position",
    }
}

fn depth_relation(left: bool, right: bool) -> &'static str {
    match (left, right) {
        (true, true) => "met_in_both",
        (true, false) => "met_only_in_left",
        (false, true) => "met_only_in_right",
        (false, false) => "met_in_neither",
    }
}

fn side(view: &Selection) -> Value {
    let bitcoin = view.bitcoin.map(|(outcome, spend)| json!({
        "outcome":outcome.name(),"txid":spend.txid.to_string(),"wtxid":spend.wtxid.to_string(),
        "block_hash":spend.block.to_string(),"height":spend.height,
        "transaction_index":spend.transaction_index,"input_index":spend.input_index,
    }));
    let nom = view.nom.map(|(outcome, receive)| json!({
        "outcome":outcome.name(),"send_hash":hex(&receive.send),"receive_hash":hex(&receive.receive),
        "included_at":momentum(receive.included_at),
    }));
    json!({
        "observed_pattern":view.pattern,"paired_depth_met":view.bitcoin_met && view.nom_met,
        "bitcoin":{"placement":bitcoin,"archive_sha256":hex(&view.bitcoin_archive),"successors":view.bitcoin_depth,
            "minimum_successors":view.policy.minimum_bitcoin_successors,"minimum_met":view.bitcoin_met},
        "nom":{"placement":nom,"checkpoint":hex(&view.nom_checkpoint.digest),"snapshot":hex(&view.nom_checkpoint.snapshot),
            "source_id":hex(&view.nom_anchor.source_id),"anchor":momentum(view.nom_anchor.anchor),
            "producer_selection":hex(&view.nom_producer_selection),"successors":view.nom_depth,
            "minimum_successors":view.policy.minimum_nom_successors,"minimum_met":view.nom_met},
    })
}
