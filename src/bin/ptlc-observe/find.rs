use std::path::Path;

use ptlc_swap_engine::{PreparedTerms, RecoveryJournal, archive::ExchangeArchive, local_http::LoopbackHttpSource,
    scan::{Inspection, ScanError, Window, inspect_attempts}, view_history::{self, ViewHistory}};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Digest, Failure, Transport, config};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Limits {
    producer_selection: Digest,
    required_checkpoint: Option<Digest>,
    transport: Transport,
    first_request_id: u64,
    known_hashes: Vec<Digest>,
    sender: config::Hex<20>,
    first_account_height: u64,
}

pub(super) fn run(path: &Path) -> Result<Value, Failure> {
    let inputs = config::read::<Limits, Option<Digest>>(path, "ptlc-nom-short-observation-v1")?;
    if inputs.capture_manifest.is_some() {
        return Err("config_format".into());
    }
    let limits = &inputs.policy;
    let transport = &limits.transport;
    let source_id = LoopbackHttpSource::source_identifier(transport.endpoint, transport.operator_source.0)
        .map_err(|_| "rpc_transport")?;
    if source_id != inputs.anchor.source_id {
        return Err("source_selection".into());
    }
    let producers = inputs.producer_pins(limits.producer_selection.0)?;
    let terms = PreparedTerms::new(&inputs.terms).map_err(|_| "terms")?;
    let required = limits.required_checkpoint.map(|selected| selected.0);
    let paths = inputs.directories;
    let journal = RecoveryJournal::open_for_review(&paths.journal, &terms).map_err(|_| "recovery_journal")?;
    let _history = ViewHistory::open_pinned_for_review(&paths.view_history, inputs.anchor, producers, required)
        .map_err(|error| if matches!(error, view_history::Error::MissingCheckpoint) { "required_checkpoint" } else { "view_history" })?;
    let rpc = ExchangeArchive::open(&paths.rpc).map_err(|_| "rpc_archive")?;
    let mut source = LoopbackHttpSource::new(&transport.curl, transport.endpoint, transport.operator_source.0, rpc)
        .map_err(|_| "rpc_transport")?;
    let known_hashes: Vec<_> = limits.known_hashes.iter().map(|hash| hash.0).collect();
    let window = Window { source_id, first_request_id: limits.first_request_id, known_hashes: &known_hashes,
        sender: limits.sender.0, first_account_height: limits.first_account_height };
    let inspected = inspect_attempts(&journal, &mut source, window).map_err(error_code)?;
    Ok(match inspected {
        Inspection::Matched(receipt) => json!({
            "schema":"ptlc-nom-short-observation-result-v1", "status":"matched",
            "source_id":config::hex(&source_id),"receipt":config::hex(&receipt.digest()),
            "block_hash":config::hex(&receipt.block_hash),
        }),
        Inspection::NoWitnessInReplies { queries, skipped_objects, pool_limit_reached } => json!({
            "schema":"ptlc-nom-short-observation-result-v1", "status":"no_witness_in_replies",
            "source_id":config::hex(&source_id),"queries":queries,
            "skipped_objects":skipped_objects,"pool_limit_reached":pool_limit_reached,
        }),
    })
}

fn error_code(error: ScanError) -> &'static str {
    match error {
        ScanError::Window => "scan_window",
        ScanError::SourceMismatch => "source_selection",
        ScanError::Read(_) => "rpc_read",
        ScanError::ReplySize | ScanError::ReplyShape | ScanError::ReplyBinding => "rpc_reply",
        ScanError::Retention(_) => "rpc_archive",
        ScanError::Journal(_) => "recovery_journal",
    }
}
