use std::path::{Path, PathBuf};

use ptlc_swap_engine::{scan::{MAX_REPLY_BYTES, MAX_REQUEST_BYTES, ScanError},
    view::{self, AccountHeader, MomentumId, Selection}};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{config::{self, Hex, History, Momentum, hex}, observation_report::{membership_status, momentum}};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    schema: String,
    chain_id: u64,
    history: History,
    producer_selection: Hex<32>,
    request_id: u64,
    request: PathBuf,
    reply: PathBuf,
    earlier: Momentum,
    end: Momentum,
    headers: Vec<Header>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    address: Hex<20>,
    height: u64,
    hash: Hex<32>,
}

pub(super) fn review(path: &Path) -> Result<Value, &'static str> {
    let inputs: Config = serde_json::from_slice(&config::read_config_bytes(path)?).map_err(|_| "config_format")?;
    if inputs.schema != "ptlc-nom-momentum-archive-v1" {
        return Err("config_schema");
    }
    let earlier: MomentumId = inputs.earlier.into();
    let end: MomentumId = inputs.end.into();
    if earlier.height >= end.height || inputs.headers.is_empty() {
        return Err("archive_selection");
    }
    let (anchor, pins) = inputs.history.selection(inputs.chain_id);
    let producers = config::computed_producer_pins(anchor, &pins)?;
    if producers.digest() != inputs.producer_selection.0 {
        return Err("producer_selection");
    }
    let selection = Selection { source_id: anchor.source_id, chain_id: anchor.chain_id,
        anchor: anchor.anchor, first_request_id: inputs.request_id };
    let request = config::read_bounded(&inputs.request, MAX_REQUEST_BYTES).map_err(|_| "archive_request_read")?;
    let reply = config::read_bounded(&inputs.reply, MAX_REPLY_BYTES).map_err(|_| "archive_reply_read")?;
    let archive = view::verify_pinned_archive_exchange(selection, end, &request, &reply, &producers)
        .map_err(|error| match error {
            view::Error::Rpc(ScanError::ReplyBinding) => "archive_exchange_binding",
            _ => "archive_window",
        })?;
    let membership = inputs.headers.into_iter().map(|item| {
        let header = AccountHeader { address: item.address.0, height: item.height, hash: item.hash.0 };
        let at = |tip| archive.membership_through(tip, &header)
            .map(membership_status).map_err(|_| "archive_membership");
        Ok(json!({"address":hex(&header.address), "height":header.height, "hash":hex(&header.hash),
            "through_earlier":at(earlier)?, "through_end":at(end)?}))
    }).collect::<Result<Vec<_>, &'static str>>()?;
    Ok(json!({
        "schema":"ptlc-nom-momentum-archive-report-v1", "scope":"signed_historical_membership",
        "chain_id":selection.chain_id, "source_id":hex(&selection.source_id),
        "producer_selection":hex(&producers.digest()), "request_id":selection.first_request_id,
        "request_sha256":hex(&Sha256::digest(&request)), "reply_sha256":hex(&Sha256::digest(&reply)),
        "anchor":momentum(selection.anchor), "earlier":momentum(earlier), "end":momentum(end),
        "membership":membership, "canonicality":"not_established",
        "finality":"not_established", "action_permission":"none",
    }))
}
