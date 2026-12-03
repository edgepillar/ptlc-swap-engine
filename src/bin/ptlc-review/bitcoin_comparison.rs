use std::{cmp::Ordering, path::Path};

use ptlc_swap_engine::bitcoin::{funding_proof, funding_spends::Spend, refund_context::Anchor, view_comparison};
use serde_json::{Value, json};

use super::{bitcoin_funding::{ProofEvaluation, ProofView, evaluate_proof}, config::hex};

pub(super) fn compare(left: &Path, right: &Path) -> Result<Value, &'static str> {
    let left = evaluate_proof(left)?;
    let right = evaluate_proof(right)?;
    compare_evaluated(&left, &right)
}

pub(super) fn compare_evaluated(left: &ProofEvaluation, right: &ProofEvaluation) -> Result<Value, &'static str> {
    if left.funding.outpoint != right.funding.outpoint || left.funding.output_sha256 != right.funding.output_sha256 {
        return Err("bitcoin_compare_funding_identity");
    }
    if left.funding.transaction_sha256 != right.funding.transaction_sha256 {
        return Err("bitcoin_compare_funding_capture");
    }
    let (Some(a), Some(b)) = (&left.view, &right.view) else { return Err("bitcoin_compare_header_windows_required") };
    let branches = view_comparison::compare_branches(&a.selected.window, &a.headers, &b.selected.window, &b.headers)
        .ok_or("bitcoin_compare_window_binding")?;
    let relation = match branches.relation {
        view_comparison::Relation::SameTip => "same_tip",
        view_comparison::Relation::LeftTipIsAncestor => "left_tip_is_ancestor",
        view_comparison::Relation::RightTipIsAncestor => "right_tip_is_ancestor",
        view_comparison::Relation::Diverged => "diverged",
        view_comparison::Relation::NoSharedHeader => "no_shared_header",
        view_comparison::Relation::NoHeightOverlap => "no_height_overlap",
    };
    let work_order = match a.selected.window.regtest_work.zip(b.selected.window.regtest_work) {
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
    Ok(json!({
        "schema":"ptlc-bitcoin-view-comparison-v1","scope":"caller_selected_header_windows",
        "outpoint":{"txid":outpoint.txid.to_string(),"vout":outpoint.vout},
        "funding_capture_sha256":hex(&left.funding.transaction_sha256),
        "relation":relation,"last_common":branches.last_common.map(header),
        "header_work_order":work_order,"left":side(left,a),"right":side(right,b),"spend_comparison":spends,
        "canonicality":"not_established","finality":"not_established","action_permission":"none",
    }))
}

fn header(header: Anchor) -> Value {
    json!({"hash":header.block_hash.to_string(),"height":header.height})
}

fn side(proof: &ProofEvaluation, view: &ProofView) -> Value {
    let window = view.selected.window;
    let funding = proof.funding.inclusion.map(|proof: funding_proof::Inclusion| json!({
        "hash":proof.block_hash.to_string(),"height":window.funding_height,"proof_index":proof.proof_index,
    }));
    json!({
        "anchor":header(window.anchor), "tip":header(window.tip),
        "headers_sha256":hex(&window.header_bytes_sha256), "funding":funding,
        "archive_sha256":view.archive.as_ref().map(|archive| hex(&archive.archive_sha256)),
        "chainwork_hex":window.regtest_work.map(|work| hex(&work.to_be_bytes())),
        "spend_resolution":proof.report.get("spend_resolution").and_then(|report| report.get("status")),
    })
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
    pairs.iter().map(|(left, right)| json!({"left":spend(left),"right":spend(right)})).collect()
}
