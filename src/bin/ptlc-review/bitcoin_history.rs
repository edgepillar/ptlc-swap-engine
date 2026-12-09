//! Offline retention of replayed Bitcoin review and comparison receipts.

use std::{
    ffi::OsStr,
    io,
    path::{Path, PathBuf},
};

use ptlc_swap_engine::bitcoin::evidence_history::{
    self, Checkpoint, History, Relation, Review, Transition,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    bitcoin_comparison::compare_evaluated,
    bitcoin_funding::evaluate_proof,
    bitcoin_receipt::{build_comparison, build_proof, replay_transition},
    bitcoin_witness_history,
    config::{Hex, hex, read_config_bytes},
    receipt::{self, BITCOIN_HISTORY_REPLAY, Receipt},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppendInput {
    schema: String,
    expected_head: Hex<32>,
    previous_proof: PathBuf,
    next_proof: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplayInput {
    schema: String,
    required_head: Hex<32>,
    proofs: Vec<PathBuf>,
    witness_binding: Option<bitcoin_witness_history::Input>,
}

pub(super) fn create(directory: &Path, proof: &Path) -> Result<Value, &'static str> {
    let initial = evaluate_proof(proof)?;
    if initial.view.is_none() {
        return Err("bitcoin_history_header_window_required");
    }
    let receipt = build_proof(&initial.report)?;
    let history = History::create(directory, &receipt.bytes()).map_err(history_error)?;
    Ok(report(
        "initialized",
        history.summary().map_err(history_error)?,
    ))
}

pub(super) fn append(directory: &Path, inputs: &Path) -> Result<Value, &'static str> {
    let raw = read_config_bytes(inputs)?;
    let input: AppendInput =
        serde_json::from_slice(&raw).map_err(|_| "bitcoin_history_config_format")?;
    if input.schema != "ptlc-bitcoin-history-append-v1" {
        return Err("bitcoin_history_config_schema");
    }
    let mut history = History::open(directory).map_err(history_error)?;
    let receipts = replay_transition(&input.previous_proof, &input.next_proof)?;
    let appended = history
        .append(
            input.expected_head.0,
            Transition {
                previous_proof: &receipts.previous.bytes(),
                next_proof: &receipts.next.bytes(),
                comparison: &receipts.comparison.bytes(),
            },
        )
        .map_err(history_error)?;
    let status = if appended.already_recorded {
        "already_recorded"
    } else {
        "appended"
    };
    Ok(report(status, history.summary().map_err(history_error)?))
}

pub(super) fn inspect(directory: &Path, selected: &OsStr) -> Result<Value, &'static str> {
    let (history, selected) =
        History::inspect(directory, parse_checkpoint(selected)?).map_err(history_error)?;
    let is_head = history.head.digest == selected.digest;
    let mut reviewed = report("checked", history);
    reviewed["selected_checkpoint"] = checkpoint(selected);
    reviewed["selected_checkpoint_is_head"] = json!(is_head);
    Ok(reviewed)
}

pub(super) fn replay(directory: &Path, inputs: &Path) -> Result<Value, &'static str> {
    Ok(evaluate_replay(directory, inputs)?.report)
}

pub(super) fn replay_receipt(directory: &Path, inputs: &Path) -> Result<Value, &'static str> {
    Ok(build_replay_receipt(directory, inputs)?.document)
}

pub(super) fn verify_replay_receipt(
    directory: &Path,
    inputs: &Path,
    recorded: &Path,
) -> Result<Value, &'static str> {
    let recorded = BITCOIN_HISTORY_REPLAY.read(recorded)?;
    let replayed = build_replay_receipt(directory, inputs)?;
    receipt::verify(&recorded, &replayed)
}

fn build_replay_receipt(directory: &Path, inputs: &Path) -> Result<Receipt, &'static str> {
    let replayed = evaluate_replay(directory, inputs)?;
    BITCOIN_HISTORY_REPLAY.issue_bounded(json!({
        "log_sha256":hex(&replayed.log_sha256),"report":replayed.report,
    }))
}

struct VerifiedReplay {
    log_sha256: [u8; 32],
    report: Value,
}

fn evaluate_replay(directory: &Path, inputs: &Path) -> Result<VerifiedReplay, &'static str> {
    let raw = read_config_bytes(inputs)?;
    let input: ReplayInput =
        serde_json::from_slice(&raw).map_err(|_| "bitcoin_history_config_format")?;
    if input.schema != "ptlc-bitcoin-history-replay-v1" {
        return Err("bitcoin_history_config_schema");
    }
    let history =
        History::open_for_replay(directory, input.required_head.0).map_err(history_error)?;
    let initial_summary = history.summary().map_err(history_error)?;
    let (initial, subsequent) = input
        .proofs
        .split_first()
        .ok_or("bitcoin_history_replay_count")?;
    if subsequent.len() != initial_summary.transitions {
        return Err("bitcoin_history_replay_count");
    }

    let mut previous = evaluate_proof(initial)?;
    if previous.view.is_none() {
        return Err("bitcoin_history_header_window_required");
    }
    let mut previous_receipt = build_proof(&previous.report)?;
    history
        .verify_receipts(0, &previous_receipt.bytes(), None)
        .map_err(history_error)?;
    let mut witness_trace = input
        .witness_binding
        .map(bitcoin_witness_history::Trace::new);
    if let Some(trace) = &mut witness_trace {
        trace.record(0, previous_receipt.digest, previous.witnesses.as_ref());
    }
    for (index, proof) in subsequent.iter().enumerate() {
        let next = evaluate_proof(proof)?;
        let comparison = compare_evaluated(&previous, &next)?;
        let next_receipt = build_proof(&next.report)?;
        let comparison = build_comparison(comparison, &previous_receipt, &next_receipt)?;
        history
            .verify_receipts(index + 1, &next_receipt.bytes(), Some(&comparison.bytes()))
            .map_err(history_error)?;
        if let Some(trace) = &mut witness_trace {
            trace.record(index + 1, next_receipt.digest, next.witnesses.as_ref());
        }
        previous = next;
        previous_receipt = next_receipt;
    }

    let reviewed = history.summary().map_err(history_error)?;
    let mut report = json!({
        "schema":"ptlc-bitcoin-evidence-history-replay-v1","status":"replayed",
        "head":checkpoint(reviewed.head),"replayed_proofs":input.proofs.len(),"replayed_comparisons":reviewed.transitions,
        "receipt_integrity":"replayed_exact_stored_bytes","canonicality":"not_established","finality":"not_established",
        "action_permission":"none",
    });
    if let Some(trace) = witness_trace {
        report["witness_history"] = trace.report();
    }
    Ok(VerifiedReplay {
        log_sha256: history.log_sha256(),
        report,
    })
}

pub(super) fn inspect_tail(
    directory: &Path,
    required: &OsStr,
    expected_digest: Option<&OsStr>,
) -> Result<Value, &'static str> {
    let required = parse_checkpoint(required)?;
    let expected = expected_digest
        .map(|value| parse_hash(value, "bitcoin_history_log_digest_format"))
        .transpose()?;
    let inspected = History::inspect_tail(directory, required).map_err(history_error)?;
    if expected.is_some_and(|digest| digest != inspected.log_sha256) {
        return Err("bitcoin_history_log_digest_mismatch");
    }
    Ok(json!({
        "schema":"ptlc-bitcoin-evidence-history-tail-inspection-v1",
        "status":if inspected.trailing_bytes == 0 { "complete" } else { "incomplete_tail" },
        "log_sha256":hex(&inspected.log_sha256),"required_checkpoint":checkpoint(inspected.required),
        "verified_prefix":{"head":checkpoint(inspected.verified_head),"bytes":inspected.verified_bytes,
            "transitions":inspected.verified_transitions},
        "trailing_bytes":inspected.trailing_bytes,"receipt_integrity":"matched_verified_prefix_bytes",
        "canonicality":"not_established","finality":"not_established","action_permission":"none",
    }))
}

pub(super) fn recover_copy(
    source: &Path,
    destination: &Path,
    required: &OsStr,
    expected_log: &OsStr,
) -> Result<Value, &'static str> {
    let required = parse_checkpoint(required)?;
    let expected_log = parse_hash(expected_log, "bitcoin_history_log_digest_format")?;
    let copy = History::recover_copy(source, destination, required, expected_log)
        .map_err(history_error)?;
    Ok(json!({
        "schema":"ptlc-bitcoin-evidence-history-recovered-copy-v1","status":"copied",
        "source_log_sha256":hex(&copy.source_log_sha256),"copy_log_sha256":hex(&copy.copy_log_sha256),
        "head":checkpoint(copy.head),"copied_bytes":copy.copied_bytes,"transitions":copy.transitions,
        "source_trailing_bytes":copy.source_trailing_bytes,"receipt_integrity":"matched_stored_bytes",
        "canonicality":"not_established","finality":"not_established","action_permission":"none",
    }))
}

pub(super) fn compare(left: &Path, right: &Path, required: &OsStr) -> Result<Value, &'static str> {
    let compared =
        History::compare(left, right, parse_checkpoint(required)?).map_err(history_error)?;
    let relation = match compared.relation {
        Relation::Same => "same",
        Relation::LeftIsPrefix => "left_is_prefix",
        Relation::RightIsPrefix => "right_is_prefix",
        Relation::Diverged => "diverged",
    };
    Ok(json!({
        "schema":"ptlc-bitcoin-evidence-history-comparison-v1","relation":relation,
        "required_checkpoint":checkpoint(compared.required),"common_checkpoint":checkpoint(compared.common),
        "left":{"head":checkpoint(compared.left.head),"transitions":compared.left.transitions},
        "right":{"head":checkpoint(compared.right.head),"transitions":compared.right.transitions},
        "receipt_integrity":"matched_stored_bytes","canonicality":"not_established","finality":"not_established",
        "action_permission":"none",
    }))
}

fn parse_checkpoint(value: &OsStr) -> Result<[u8; 32], &'static str> {
    parse_hash(value, "bitcoin_history_checkpoint_format")
}

fn parse_hash(value: &OsStr, error: &'static str) -> Result<[u8; 32], &'static str> {
    let raw = value.to_str().ok_or(error)?;
    let parsed: Hex<32> = serde_json::from_value(Value::String(raw.into())).map_err(|_| error)?;
    Ok(parsed.0)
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
        Error::ReceiptReplayMismatch => "bitcoin_history_replay_mismatch",
        Error::ReceiptSize => "bitcoin_history_receipt_size",
        Error::MissingCheckpoint => "bitcoin_history_checkpoint_missing",
        Error::HeadMismatch => "bitcoin_history_head_mismatch",
        Error::PriorReceiptMismatch => "bitcoin_history_prior_receipt_mismatch",
        Error::Capacity => "bitcoin_history_capacity",
        Error::WriteOutcomeUnknown => "bitcoin_history_write_outcome_unknown",
        Error::SourceLogDigestMismatch => "bitcoin_history_log_digest_mismatch",
        Error::NoIncompleteTail => "bitcoin_history_no_incomplete_tail",
        Error::InvalidRecoveryDestination => "bitcoin_history_recovery_destination",
        Error::RecoveryDestinationExists => "bitcoin_history_recovery_destination_exists",
        Error::RecoveryCopyIncomplete => "bitcoin_history_recovery_copy_incomplete",
        Error::Storage(error) if error.kind() == io::ErrorKind::WouldBlock => {
            "bitcoin_history_busy"
        }
        Error::Storage(_) => "bitcoin_history_storage",
    }
}
