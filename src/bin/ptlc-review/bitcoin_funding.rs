use std::path::Path;

use ptlc_swap_engine::bitcoin::{Contract, Error, RefundLocktime};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::config::{Hex, hex, read_config_bytes};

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
