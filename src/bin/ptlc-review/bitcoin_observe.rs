use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};

use bitcoin::OutPoint;
use ptlc_swap_engine::bitcoin::{
    Contract, funding_proof,
    observe::{self, CapturePin, Error, ReplayedCapture, Selection},
    refund_context::Anchor,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::config::{Hex, InputError, hex, read_bounded, read_config_bytes};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    schema: String,
    endpoint: SocketAddr,
    curl: PathBuf,
    operator_source: Hex<32>,
    capture_directory: PathBuf,
    rpc_cookie: Option<PathBuf>,
    tip: BlockPin,
    funding_block: BlockPin,
    alice_xonly: Hex<32>,
    bob_xonly: Hex<32>,
    refund_locktime: u32,
    amount_sat: u64,
    txid: Hex<32>,
    vout: u32,
    raw_transaction: PathBuf,
}

impl Config {
    fn read(path: &Path) -> Result<Self, &'static str> {
        let config: Self = serde_json::from_slice(&read_config_bytes(path)?)
            .map_err(|_| "bitcoin_observation_config")?;
        if config.schema != "ptlc-bitcoin-regtest-observation-v1" {
            return Err("bitcoin_observation_schema");
        }
        Ok(config)
    }

    fn contract(&self) -> Result<Contract, &'static str> {
        Contract::new(
            self.alice_xonly.0,
            self.bob_xonly.0,
            self.refund_locktime,
            self.amount_sat,
        )
        .map_err(|_| "bitcoin_observation_contract")
    }

    fn outpoint(&self) -> Result<OutPoint, &'static str> {
        let txid = hex(&self.txid.0)
            .parse()
            .map_err(|_| "bitcoin_observation_txid")?;
        Ok(OutPoint::new(txid, self.vout))
    }

    fn raw_funding(&self) -> Result<Vec<u8>, &'static str> {
        read_bounded(&self.raw_transaction, funding_proof::MAX_TRANSACTION_BYTES).map_err(|error| {
            match error {
                InputError::Read => "bitcoin_observation_transaction_read",
                InputError::Size => "bitcoin_observation_transaction_size",
            }
        })
    }

    fn selection(&self) -> Result<Selection, &'static str> {
        Ok(Selection {
            endpoint: self.endpoint,
            operator_source: self.operator_source.0,
            tip: self.tip.anchor()?,
            funding: self.funding_block.anchor()?,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BlockPin {
    height: u32,
    hash: Hex<32>,
}

impl BlockPin {
    fn anchor(&self) -> Result<Anchor, &'static str> {
        let block_hash = hex(&self.hash.0)
            .parse()
            .map_err(|_| "bitcoin_observation_block_hash")?;
        Ok(Anchor {
            height: self.height,
            block_hash,
        })
    }
}

pub(super) fn capture(path: &Path) -> Result<Value, &'static str> {
    run(path, false)
}

pub(super) fn replay(path: &Path) -> Result<Value, &'static str> {
    run(path, true)
}

pub(super) fn pinned_capture(
    path: &Path,
    contract: &Contract,
    outpoint: OutPoint,
    pin: CapturePin,
) -> Result<ReplayedCapture, &'static str> {
    let config = Config::read(path)?;
    if &config.contract()? != contract || config.outpoint()? != outpoint {
        return Err("bitcoin_observation_contract_binding");
    }
    observe::replay_capture(
        &config.capture_directory,
        config.selection()?,
        contract,
        outpoint,
        &config.raw_funding()?,
        config.rpc_cookie.is_some(),
        Some(pin),
    )
    .map_err(capture_error)
}

fn run(path: &Path, replay: bool) -> Result<Value, &'static str> {
    let config = Config::read(path)?;
    let contract = config.contract()?;
    let outpoint = config.outpoint()?;
    let raw = config.raw_funding()?;
    let selection = config.selection()?;
    let captured = match (replay, &config.rpc_cookie) {
        (true, cookie) => observe::replay(
            &config.capture_directory,
            selection,
            &contract,
            outpoint,
            &raw,
            cookie.is_some(),
        ),
        (false, Some(cookie)) => observe::capture_with_cookie(
            &config.curl,
            &config.capture_directory,
            selection,
            &contract,
            outpoint,
            &raw,
            cookie,
        ),
        (false, None) => observe::capture(
            &config.curl,
            &config.capture_directory,
            selection,
            &contract,
            outpoint,
            &raw,
        ),
    }
    .map_err(capture_error)?;
    let file = |digest: &[u8; 32]| format!("{}.bitcoin", hex(digest));
    let archive: Vec<_> = captured.blocks.iter().map(|block| json!({
        "height":block.height,"block_hash":block.hash.to_string(),"sha256":hex(&block.sha256),"raw_block":file(&block.sha256),
    })).collect();
    let window = captured.window;
    let mut report = json!({
        "schema":"ptlc-bitcoin-regtest-observation-report-v1",
        "status":if replay { "replayed_selected_archive" } else { "verified_selected_archive" },
        "selection_id":hex(&captured.selection_id),"manifest_sha256":hex(&captured.manifest_sha256),
        "source_id":hex(&captured.source_id),"tip":{"height":window.tip.height,"hash":window.tip.block_hash.to_string()},
        "funding_height":window.funding_height,"archive_sha256":hex(&captured.archive.archive_sha256),
        "archive_blocks":captured.archive.block_count,"spend_references":captured.archive.spends.len(),
        "headers_sha256":hex(&window.header_bytes_sha256),"funding_proof_sha256":hex(&captured.proof_sha256),
        "proof_config":{
            "schema":"ptlc-bitcoin-funding-proof-v1",
            "alice_xonly":hex(&config.alice_xonly.0),"bob_xonly":hex(&config.bob_xonly.0),
            "refund_locktime":config.refund_locktime,"amount_sat":config.amount_sat,
            "txid":outpoint.txid.to_string(),"vout":outpoint.vout,
            "raw_transaction":file(&captured.funding.transaction_sha256),
            "inclusion":{"block_hash":hex(&config.funding_block.hash.0),"merkle_block":file(&captured.proof_sha256)},
            "header_window":{"anchor_height":0,"anchor_hash":window.anchor.block_hash.to_string(),"tip_hash":window.tip.block_hash.to_string(),
                "headers":file(&window.header_bytes_sha256),"validation":"bitcoin_core_regtest","block_archive":archive},
        },
        "source_authentication":"not_established","canonicality":"not_established","finality":"not_established",
        "action_permission":"none",
    });
    if !replay && config.rpc_cookie.is_some() {
        report["rpc_client_authentication"] = json!("bitcoin_core_cookie_sent");
    }
    Ok(report)
}

fn capture_error(error: Error) -> &'static str {
    match error {
        Error::Source => "bitcoin_observation_source",
        Error::Selection => "bitcoin_observation_selection",
        Error::Credentials => "bitcoin_observation_credentials",
        Error::Timeout => "bitcoin_observation_timeout",
        Error::Transfer => "bitcoin_observation_transfer",
        Error::Reply => "bitcoin_observation_reply",
        Error::Network => "bitcoin_observation_network",
        Error::UnexpectedTip => "bitcoin_observation_unexpected_tip",
        Error::ChangedTip => "bitcoin_observation_changed_tip",
        Error::Header => "bitcoin_observation_header",
        Error::Funding => "bitcoin_observation_funding",
        Error::Window => "bitcoin_observation_window",
        Error::Archive => "bitcoin_observation_archive",
        Error::Retention => "bitcoin_observation_retention",
        Error::MissingManifest => "bitcoin_observation_manifest_missing",
        Error::InvalidManifest => "bitcoin_observation_manifest_invalid",
        Error::ManifestPin => "bitcoin_observation_manifest_pin",
        Error::RetainedObject => "bitcoin_observation_retained_object",
    }
}
