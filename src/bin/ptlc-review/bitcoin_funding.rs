use std::path::{Path, PathBuf};

use bitcoin::OutPoint;
use ptlc_swap_engine::bitcoin::{Contract, Error, RefundLocktime, funding_proof};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::config::{Hex, InputError, hex, read_bounded, read_config_bytes};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    schema: String,
    alice_xonly: Hex<32>,
    bob_xonly: Hex<32>,
    refund_locktime: u32,
    amount_sat: u64,
    output_hex: Hex<43>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofInput {
    schema: String,
    alice_xonly: Hex<32>,
    bob_xonly: Hex<32>,
    refund_locktime: u32,
    amount_sat: u64,
    txid: Hex<32>,
    vout: u32,
    raw_transaction: PathBuf,
    inclusion: Option<InclusionInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InclusionInput {
    block_hash: Hex<32>,
    merkle_block: PathBuf,
}

pub(super) fn review(path: &Path) -> Result<Value, &'static str> {
    let raw = read_config_bytes(path)?;
    let input: Input = serde_json::from_slice(&raw).map_err(|_| "bitcoin_config_format")?;
    if input.schema != "ptlc-bitcoin-funding-review-v1" {
        return Err("bitcoin_config_schema");
    }
    let contract = Contract::new(input.alice_xonly.0, input.bob_xonly.0, input.refund_locktime, input.amount_sat)
        .map_err(error)?;
    contract.verify_funding_output(&input.output_hex.0).map_err(error)?;
    let locktime = match contract.refund_locktime() {
        RefundLocktime::BlockHeight(height) => json!({"kind":"block_height","value":height}),
        RefundLocktime::UnixTime(time) => json!({"kind":"unix_time","value":time}),
    };
    let commitment = contract.commitment();
    let [claim, refund] = commitment.leaf_hashes();
    Ok(json!({
        "schema":"ptlc-bitcoin-funding-report-v1", "status":"matched_output",
        "output_sha256":hex(&Sha256::digest(input.output_hex.0)),
        "amount_sat":input.amount_sat, "script_pubkey":hex(&commitment.script_pubkey()),
        "refund_locktime":locktime, "claim_leaf":hex(&claim), "refund_leaf":hex(&refund),
        "transaction_inclusion":"not_established", "unspent_status":"not_established", "action_permission":"none",
    }))
}

pub(super) fn review_proof(path: &Path) -> Result<Value, &'static str> {
    let config = read_config_bytes(path)?;
    let input: ProofInput = serde_json::from_slice(&config).map_err(|_| "bitcoin_config_format")?;
    if input.schema != "ptlc-bitcoin-funding-proof-v1" {
        return Err("bitcoin_config_schema");
    }
    let contract = Contract::new(input.alice_xonly.0, input.bob_xonly.0, input.refund_locktime, input.amount_sat)
        .map_err(error)?;
    let txid = hex(&input.txid.0).parse().map_err(|_| "bitcoin_transaction_id")?;
    let outpoint = OutPoint::new(txid, input.vout);
    let transaction = read_bounded(&input.raw_transaction, funding_proof::MAX_TRANSACTION_BYTES)
        .map_err(|failure| match failure {
            InputError::Read => "bitcoin_transaction_read",
            InputError::Size => "bitcoin_transaction_size",
        })?;
    let proof = input.inclusion.map(|pin| -> Result<_, &'static str> {
        let block_hash = hex(&pin.block_hash.0).parse().map_err(|_| "bitcoin_block_hash")?;
        let bytes = read_bounded(&pin.merkle_block, funding_proof::MAX_PROOF_BYTES)
            .map_err(|failure| match failure {
                InputError::Read => "bitcoin_proof_read",
                InputError::Size => "bitcoin_proof_size",
            })?;
        Ok((block_hash, bytes))
    }).transpose()?;
    let report = funding_proof::review(&contract, outpoint, &transaction, proof.as_ref().map(|(block_hash, bytes)| {
        funding_proof::Proof { block_hash: *block_hash, bytes }
    })).map_err(proof_error)?;
    let inclusion = report.inclusion.map(|checked| json!({
        "block_hash":checked.block_hash.to_string(), "proof_index":checked.proof_index,
        "proof_sha256":hex(&checked.proof_sha256),
    }));
    Ok(json!({
        "schema":"ptlc-bitcoin-funding-proof-report-v1", "status":"matched_outpoint",
        "txid":report.outpoint.txid.to_string(), "vout":report.outpoint.vout,
        "amount_sat":input.amount_sat, "script_pubkey":hex(&contract.commitment().script_pubkey()),
        "raw_transaction_sha256":hex(&report.transaction_sha256), "output_sha256":hex(&report.output_sha256),
        "transaction_inclusion":if inclusion.is_some() { "matched_selected_header" } else { "not_established" },
        "inclusion":inclusion,
        "canonicality":"not_established", "finality":"not_established", "unspent_status":"not_established",
        "witness_validity":"not_established", "action_permission":"none",
    }))
}

fn proof_error(failure: funding_proof::Error) -> &'static str {
    use funding_proof::Error as ProofError;

    match failure {
        ProofError::TransactionSize => "bitcoin_transaction_size",
        ProofError::TransactionEncoding => "bitcoin_transaction_encoding",
        ProofError::TransactionId => "bitcoin_transaction_id",
        ProofError::OutputIndex => "bitcoin_output_index",
        ProofError::Output(failure) => error(failure),
        ProofError::ProofSize => "bitcoin_proof_size",
        ProofError::ProofEncoding => "bitcoin_proof_encoding",
        ProofError::BlockHash => "bitcoin_block_hash",
        ProofError::MerkleTree => "bitcoin_merkle_tree",
        ProofError::TransactionMatch => "bitcoin_merkle_transaction_match",
    }
}

fn error(error: Error) -> &'static str {
    match error {
        Error::Key => "bitcoin_key",
        Error::DuplicateKeys => "bitcoin_duplicate_keys",
        Error::RefundLocktime => "bitcoin_refund_locktime",
        Error::FundingAmount => "bitcoin_funding_amount",
        Error::Commitment => "bitcoin_commitment",
        Error::OutputEncoding => "bitcoin_output_encoding",
        Error::OutputAmount => "bitcoin_output_amount",
        Error::OutputScript => "bitcoin_output_script",
        Error::ScriptPath => "bitcoin_script_path",
    }
}
