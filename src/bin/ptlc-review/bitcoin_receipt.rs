//! Replayable receipts for Bitcoin proofs and comparisons.

use std::path::Path;

use serde_json::{Value, json};

use super::{
    bitcoin_comparison::compare_evaluated,
    bitcoin_funding::evaluate_proof,
    config::hex,
    receipt::{self, BITCOIN_COMPARISON, BITCOIN_PROOF, Receipt},
};

pub(super) fn proof(path: &Path) -> Result<Value, &'static str> {
    Ok(build_proof(evaluate_proof(path)?.report)?.document)
}

pub(super) fn verify_proof(path: &Path, receipt_path: &Path) -> Result<Value, &'static str> {
    let recorded = BITCOIN_PROOF.read(receipt_path)?;
    let replay = build_proof(evaluate_proof(path)?.report)?;
    receipt::verify(&recorded, &replay)
}

pub(super) fn comparison(left: &Path, right: &Path) -> Result<Value, &'static str> {
    Ok(build_comparison(left, right)?.document)
}

pub(super) fn verify_comparison(left: &Path, right: &Path, receipt_path: &Path) -> Result<Value, &'static str> {
    let recorded = BITCOIN_COMPARISON.read(receipt_path)?;
    let replay = build_comparison(left, right)?;
    receipt::verify(&recorded, &replay)
}

fn build_proof(report: Value) -> Result<Receipt, &'static str> {
    BITCOIN_PROOF.issue_bounded(json!({"report":report}))
}

fn build_comparison(left: &Path, right: &Path) -> Result<Receipt, &'static str> {
    let left = evaluate_proof(left)?;
    let right = evaluate_proof(right)?;
    let comparison = compare_evaluated(&left, &right)?;
    let left = build_proof(left.report)?;
    let right = build_proof(right.report)?;
    BITCOIN_COMPARISON.issue_bounded(json!({
        "report":comparison,
        "left_proof_receipt_digest":hex(&left.digest),
        "right_proof_receipt_digest":hex(&right.digest),
    }))
}
