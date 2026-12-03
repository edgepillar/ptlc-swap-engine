//! Offline retention of replayed Bitcoin review and comparison receipts.

use std::{ffi::OsStr, io, path::{Path, PathBuf}};

use ptlc_swap_engine::bitcoin::evidence_history::{self, Checkpoint, History, Review, Transition};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    bitcoin_funding::evaluate_proof,
    bitcoin_receipt::{build_proof, replay_transition},
    config::{Hex, hex, read_config_bytes},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppendInput {
    schema: String,
    expected_head: Hex<32>,
    previous_proof: PathBuf,
    next_proof: PathBuf,
}

pub(super) fn create(directory: &Path, proof: &Path) -> Result<Value, &'static str> {
    let initial = evaluate_proof(proof)?;
    if initial.view.is_none() {
        return Err("bitcoin_history_header_window_required");
    }
    let receipt = build_proof(initial.report)?;
    let history = History::create(directory, &receipt.bytes()).map_err(history_error)?;
    Ok(report("initialized", history.summary().map_err(history_error)?))
}

pub(super) fn append(directory: &Path, inputs: &Path) -> Result<Value, &'static str> {
    let raw = read_config_bytes(inputs)?;
    let input: AppendInput = serde_json::from_slice(&raw).map_err(|_| "bitcoin_history_config_format")?;
    if input.schema != "ptlc-bitcoin-history-append-v1" {
        return Err("bitcoin_history_config_schema");
    }
    let mut history = History::open(directory).map_err(history_error)?;
    let receipts = replay_transition(&input.previous_proof, &input.next_proof)?;
    let appended = history.append(input.expected_head.0, Transition {
        previous_proof: &receipts.previous.bytes(),
        next_proof: &receipts.next.bytes(),
        comparison: &receipts.comparison.bytes(),
    }).map_err(history_error)?;
    let status = if appended.already_recorded { "already_recorded" } else { "appended" };
    Ok(report(status, history.summary().map_err(history_error)?))
}

pub(super) fn inspect(directory: &Path, selected: &OsStr) -> Result<Value, &'static str> {
    let selected = selected.to_str().ok_or("bitcoin_history_checkpoint_format")?;
    let selected: Hex<32> = serde_json::from_value(Value::String(selected.into()))
        .map_err(|_| "bitcoin_history_checkpoint_format")?;
    let (history, selected) = History::inspect(directory, selected.0).map_err(history_error)?;
    let is_head = history.head.digest == selected.digest;
    let mut reviewed = report("checked", history);
    reviewed["selected_checkpoint"] = checkpoint(selected);
    reviewed["selected_checkpoint_is_head"] = json!(is_head);
    Ok(reviewed)
}

fn report(status: &'static str, history: Review) -> Value {
    json!({
        "schema":"ptlc-bitcoin-evidence-history-report-v1","status":status,
        "initial":checkpoint(history.initial),"head":checkpoint(history.head),"transitions":history.transitions,
        "receipt_integrity":"matched_stored_bytes","canonicality":"not_established","finality":"not_established",
        "action_permission":"none",
    })
}

fn checkpoint(value: Checkpoint) -> Value {
    json!({
        "checkpoint":hex(&value.digest),"proof_receipt_sha256":hex(&value.proof_sha256),
        "comparison_receipt_sha256":value.comparison_sha256.map(|digest| hex(&digest)),
    })
}

fn history_error(error: evidence_history::Error) -> &'static str {
    use evidence_history::Error;
    match error {
        Error::InvalidHistory => "bitcoin_history_invalid",
        Error::InvalidReceipt => "bitcoin_history_receipt_digest",
        Error::ReceiptSize => "bitcoin_history_receipt_size",
        Error::MissingCheckpoint => "bitcoin_history_checkpoint_missing",
        Error::HeadMismatch => "bitcoin_history_head_mismatch",
        Error::PriorReceiptMismatch => "bitcoin_history_prior_receipt_mismatch",
        Error::Capacity => "bitcoin_history_capacity",
        Error::WriteOutcomeUnknown => "bitcoin_history_write_outcome_unknown",
        Error::Storage(error) if error.kind() == io::ErrorKind::WouldBlock => "bitcoin_history_busy",
        Error::Storage(_) => "bitcoin_history_storage",
    }
}
