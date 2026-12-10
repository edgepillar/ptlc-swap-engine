use std::{cmp::Ordering, path::Path};

use ptlc_swap_engine::{
    bitcoin::{
        claim_witness::Completion, funding_proof, funding_spends::Spend, refund_context::Anchor,
        view_comparison,
    },
    view::{self, PinnedBranch},
};
use serde_json::{Value, json};

use super::{
    bitcoin_funding::{
        CompletionObservation, CrossChainFundingReview, ProofEvaluation, ProofView, evaluate_proof,
    },
    bitcoin_outcome, bitcoin_settlement,
    config::hex,
    observation_report::momentum,
};

pub(super) fn compare(left: &Path, right: &Path) -> Result<Value, &'static str> {
    let left = evaluate_proof(left)?;
    let right = evaluate_proof(right)?;
    compare_evaluated(&left, &right)
}

pub(super) fn compare_evaluated(
    left: &ProofEvaluation,
    right: &ProofEvaluation,
) -> Result<Value, &'static str> {
    if left.funding.outpoint != right.funding.outpoint
        || left.funding.output_sha256 != right.funding.output_sha256
    {
        return Err("bitcoin_compare_funding_identity");
    }
    if left.funding.transaction_sha256 != right.funding.transaction_sha256 {
        return Err("bitcoin_compare_funding_capture");
    }
    let (Some(a), Some(b)) = (&left.view, &right.view) else {
        return Err("bitcoin_compare_header_windows_required");
    };
    let branches = view_comparison::compare_branches(
        &a.selected.window,
        &a.headers,
        &b.selected.window,
        &b.headers,
    )
    .ok_or("bitcoin_compare_window_binding")?;
    let relation = match branches.relation {
        view_comparison::Relation::SameTip => "same_tip",
        view_comparison::Relation::LeftTipIsAncestor => "left_tip_is_ancestor",
        view_comparison::Relation::RightTipIsAncestor => "right_tip_is_ancestor",
        view_comparison::Relation::Diverged => "diverged",
        view_comparison::Relation::NoSharedHeader => "no_shared_header",
        view_comparison::Relation::NoHeightOverlap => "no_height_overlap",
    };
    let work_order = match a
        .selected
        .window
        .regtest_work
        .zip(b.selected.window.regtest_work)
    {
        Some((left, right)) => match left.cmp(&right) {
            Ordering::Equal => "equal_observed_work",
            Ordering::Less => "right_more_observed_work",
            Ordering::Greater => "left_more_observed_work",
        },
        None => "not_established",
    };
    let spends = match a.archive.as_ref().zip(b.archive.as_ref()) {
        Some((left, right)) => {
            let changed = view_comparison::compare_spends(&left.spends, &right.spends);
            json!({
                "status":"compared_complete_archives",
                "retained":spend_list(&changed.retained), "reincluded":spend_pairs(&changed.reincluded),
                "different_witness":spend_pairs(&changed.different_witness),
                "left_only":spend_list(&changed.left_only), "right_only":spend_list(&changed.right_only),
            })
        }
        None => json!({"status":"complete_archives_required"}),
    };
    let outpoint = left.funding.outpoint;
    let mut report = json!({
        "schema":"ptlc-bitcoin-view-comparison-v1","scope":"caller_selected_header_windows",
        "outpoint":{"txid":outpoint.txid.to_string(),"vout":outpoint.vout},
        "funding_capture_sha256":hex(&left.funding.transaction_sha256),
        "relation":relation,"last_common":branches.last_common.map(header),
        "header_work_order":work_order,"left":side(left,a),"right":side(right,b),"spend_comparison":spends,
        "canonicality":"not_established","finality":"not_established","action_permission":"none",
    });
    match (&left.cross_chain_funding, &right.cross_chain_funding) {
        (Some(left), Some(right)) => {
            report["cross_chain_funding"] = compare_cross_chain_funding(left, right)?
        }
        (None, None) => (),
        (left, right) => {
            report["cross_chain_funding"] = json!({
                "status":"both_funding_reviews_required","left_reviewed":left.is_some(),"right_reviewed":right.is_some(),
                "action_permission":"none",
            })
        }
    }
    match (&left.adaptor_completion, &right.adaptor_completion) {
        (Some(left), Some(right)) => {
            report["adaptor_completion"] = compare_completion(left, right)?
        }
        (None, None) => (),
        _ => {
            report["adaptor_completion"] = json!({"status":"both_completion_observations_required"})
        }
    }
    match (&left.cross_chain_settlement, &right.cross_chain_settlement) {
        (Some(left), Some(right)) => {
            report["cross_chain_settlement"] = bitcoin_settlement::compare(left, right)?
        }
        (None, None) => (),
        (left, right) => {
            report["cross_chain_settlement"] = json!({
                "status":"both_settlement_reviews_required","left_reviewed":left.is_some(),"right_reviewed":right.is_some(),
                "action_permission":"none",
            })
        }
    }
    match (&left.cross_chain_outcome, &right.cross_chain_outcome) {
        (Some(left), Some(right)) => {
            report["cross_chain_outcome"] = bitcoin_outcome::compare(left, right)?
        }
        (None, None) => (),
        (left, right) => {
            report["cross_chain_outcome"] = json!({
                "status":"both_outcome_comparisons_required","left_requested":left.is_some(),"right_requested":right.is_some(),
                "action_permission":"none",
            })
        }
    }
    Ok(report)
}

fn compare_completion(
    left: &CompletionObservation,
    right: &CompletionObservation,
) -> Result<Value, &'static str> {
    if left.binding != right.binding {
        return Err("bitcoin_compare_completion_binding");
    }
    let placement_relation =
        completion_placement_relation(left.placement.spend, right.placement.spend);
    let binding = left.binding;
    Ok(json!({
        "status":"compared","placement_relation":placement_relation,
        "claim_template_sha256":hex(&binding.template_sha256),
        "alice_pre_signature_sha256":hex(&binding.pre_signature_sha256),"adaptor_point":hex(&binding.adaptor_point),
        "linked_completion_verified_in_inputs":left.check == Completion::Matched || right.check == Completion::Matched,
        "left":completion_side(left),"right":completion_side(right),
        "public_disclosure_time":"not_established","canonicality":"not_established","finality":"not_established",
        "action_permission":"none",
    }))
}

pub(super) fn completion_placement_relation(
    left: Option<Spend>,
    right: Option<Spend>,
) -> &'static str {
    match (left, right) {
        (Some(a), Some(b)) if a == b => "same_position",
        (Some(a), Some(b)) if a.txid == b.txid && a.wtxid == b.wtxid => {
            "same_witness_different_position"
        }
        (Some(_), Some(_)) => "different_witnesses_in_selected_archives",
        (Some(_), None) => "verified_position_only_in_left",
        (None, Some(_)) => "verified_position_only_in_right",
        (None, None) => "no_verified_position",
    }
}

fn completion_side(observation: &CompletionObservation) -> Value {
    json!({
        "capture":{"txid":observation.capture.txid.to_string(),"wtxid":observation.capture.wtxid.to_string()},
        "linked_completion_verified":observation.check == Completion::Matched,
        "archive_sha256":hex(&observation.archive_sha256),"placement_status":observation.placement.status,
        "position":observation.placement.spend.as_ref().map(spend),
    })
}

fn compare_cross_chain_funding(
    left: &CrossChainFundingReview,
    right: &CrossChainFundingReview,
) -> Result<Value, &'static str> {
    if left.terms != right.terms {
        return Err("bitcoin_compare_cross_chain_terms");
    }
    let minima_match = left.policy.same_minima(&right.policy);
    let clock_assumptions_match = left.assumptions == right.assumptions;
    let policy_matches = minima_match && clock_assumptions_match;
    let same_nom_selection = left.nom_anchor == right.nom_anchor
        && left.nom_producer_selection == right.nom_producer_selection;
    let nom_relation = match (
        same_nom_selection,
        left.nom_checkpoint.digest == right.nom_checkpoint.digest,
    ) {
        (false, _) => "different_selection",
        (true, true) => "same_checkpoint",
        (true, false) => "different_checkpoints",
    };
    let differences = policy_matches.then(|| {
        let mut left_only = Vec::new();
        let mut right_only = Vec::new();
        for ((condition, left_met), (_, right_met)) in left.conditions.iter().zip(&right.conditions)
        {
            match (*left_met, *right_met) {
                (true, false) => left_only.push(*condition),
                (false, true) => right_only.push(*condition),
                _ => (),
            }
        }
        json!({"met_only_in_left":left_only,"met_only_in_right":right_only})
    });
    let terms = left.terms;
    let mut report = json!({
        "status":if policy_matches { "compared_same_policy" } else { "policy_changed" },
        "terms":{"nom_chain_id":terms.nom_chain_id,"nom_entry_id":hex(&terms.nom_entry_id),
            "nom_create_sha256":hex(&terms.nom_capture_sha256),"claim_template_sha256":hex(&terms.claim_template_sha256),
            "alice_pre_signature_sha256":hex(&terms.alice_pre_signature_sha256)},
        "successor_minima_match":minima_match,"clock_assumptions_match":clock_assumptions_match,
        "nom_checkpoint_relation":nom_relation,"condition_differences":differences,
        "left":funding_side(left),"right":funding_side(right),
        "cross_chain_clock_binding":"not_established","canonicality":"not_established","finality":"not_established",
        "action_permission":"none",
    });
    match (&left.nom_branch, &right.nom_branch) {
        (Some(left), Some(right)) => report["nom_branch"] = nom_branch_report(left, right)?,
        (None, None) => (),
        _ => report["nom_branch"] = json!({"status":"both_branch_selections_required"}),
    }
    Ok(report)
}

fn nom_branch_report(left: &PinnedBranch, right: &PinnedBranch) -> Result<Value, &'static str> {
    let branch = match left.compare(right) {
        Ok(branch) => branch,
        Err(view::Error::DifferentAnchor) => return Ok(json!({"status":"different_anchor"})),
        Err(view::Error::SourceMismatch) => return Ok(json!({"status":"different_source"})),
        Err(view::Error::ProducerPins) => {
            return Ok(json!({"status":"different_producer_selection"}));
        }
        Err(_) => return Err("bitcoin_compare_nom_branch"),
    };
    let relation = match branch.relation {
        view::Relation::Same => "same_tip",
        view::Relation::Extension => "right_tip_is_ancestor",
        view::Relation::ShorterPrefix => "left_tip_is_ancestor",
        view::Relation::Fork => "diverged",
    };
    Ok(json!({
        "status":"compared","scope":"producer_pinned_selected_momentum_sequences",
        "relation":relation,"last_common":momentum(branch.common_tip),
    }))
}

fn funding_side(review: &CrossChainFundingReview) -> Value {
    json!({"nom_source_id":hex(&review.nom_anchor.source_id),"nom_anchor":momentum(review.nom_anchor.anchor),
        "nom_checkpoint":hex(&review.nom_checkpoint.digest),"nom_tip":momentum(review.nom_checkpoint.tip),
        "nom_producer_selection":hex(&review.nom_producer_selection),"conditions_met":review.conditions_met()})
}

fn header(header: Anchor) -> Value {
    json!({"hash":header.block_hash.to_string(),"height":header.height})
}

fn side(proof: &ProofEvaluation, view: &ProofView) -> Value {
    let window = view.selected.window;
    let funding = proof.funding.inclusion.map(|proof: funding_proof::Inclusion| json!({
        "hash":proof.block_hash.to_string(),"height":window.funding_height,"proof_index":proof.proof_index,
    }));
    let mut side = json!({
        "anchor":header(window.anchor), "tip":header(window.tip),
        "headers_sha256":hex(&window.header_bytes_sha256), "funding":funding,
        "archive_sha256":view.archive.as_ref().map(|archive| hex(&archive.archive_sha256)),
        "chainwork_hex":window.regtest_work.map(|work| hex(&work.to_be_bytes())),
        "spend_resolution":proof.report.get("spend_resolution").and_then(|report| report.get("status")),
    });
    if let Some(observation) = proof.report.get("retained_regtest") {
        side["retained_regtest"] = observation.clone();
    }
    side
}

fn spend(spend: &Spend) -> Value {
    json!({
        "txid":spend.txid.to_string(),"wtxid":spend.wtxid.to_string(),
        "block_hash":spend.block.to_string(),"height":spend.height,
        "transaction_index":spend.transaction_index,"input_index":spend.input_index,"before_funding":spend.before_funding,
    })
}

fn spend_list(spends: &[Spend]) -> Vec<Value> {
    spends.iter().map(spend).collect()
}

fn spend_pairs(pairs: &[(Spend, Spend)]) -> Vec<Value> {
    pairs
        .iter()
        .map(|(left, right)| json!({"left":spend(left),"right":spend(right)}))
        .collect()
}
