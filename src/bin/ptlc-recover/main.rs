use std::{env, io::{self, Write}, path::Path, process::ExitCode};

use ptlc_swap_engine::{PreparedTerms, RecoveryJournal, archive::ExchangeArchive,
    exchange::{CaptureArchive, CaptureError, Collection, CollectionError}, view_history::{self, ViewHistory}};
use serde::Deserialize;
use serde_json::{Value, json};

#[path = "../common/config.rs"]
mod config;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Limits {
    producer_selection: config::Hex<32>,
    required_checkpoint: Option<config::Hex<32>>,
    snapshot: Option<config::Hex<32>>,
}

fn recovery_error(error: CollectionError) -> &'static str {
    match error {
        CollectionError::HistoryAfterManifest { .. } => "checkpoint_write_outcome_unknown",
        CollectionError::History(view_history::Error::Storage(_)) => "snapshot_storage",
        CollectionError::History(_) => "snapshot_or_history",
        CollectionError::Evidence(CaptureError::SnapshotSelection) => "snapshot_selection",
        CollectionError::Evidence(CaptureError::History(view_history::Error::MissingCheckpoint)) => "checkpoint_mismatch",
        CollectionError::Evidence(CaptureError::AccountRead(_)) => "rpc_archive",
        CollectionError::Evidence(CaptureError::CandidateSelection) => "candidate_selection",
        CollectionError::Evidence(CaptureError::Resolution(_)) => "resolution_evidence",
        _ => "capture_manifest",
    }
}

fn run(path: &Path) -> Result<Value, &'static str> {
    let inputs = config::read::<Limits>(path, "ptlc-nom-collection-recovery-v1")?;
    let terms = PreparedTerms::new(&inputs.terms).map_err(|_| "terms")?;
    let producers = inputs.producer_pins(inputs.policy.producer_selection.0)?;
    let required = inputs.policy.required_checkpoint.map(|value| value.0);
    let paths = inputs.directories;
    let journal = RecoveryJournal::open_for_review(&paths.journal, &terms).map_err(|_| "recovery_journal")?;
    let mut history = ViewHistory::open_pinned(&paths.view_history, inputs.anchor, producers, required)
        .map_err(|error| if matches!(error, view_history::Error::MissingCheckpoint) { "required_checkpoint" } else { "view_history" })?;
    let captures = CaptureArchive::open(&paths.captures).map_err(|_| "capture_archive")?;
    let rpc = ExchangeArchive::open(&paths.rpc).map_err(|_| "rpc_archive")?;
    let mut collection = Collection::with_read_only_journal(&journal, &mut history, &rpc, &captures);
    let manifest = &inputs.capture_manifest;
    let retained = match inputs.policy.snapshot {
        Some(snapshot) => collection.finish_retained(&snapshot.0, manifest, &inputs.funding, &inputs.assets),
        None => collection.finish_manifest(manifest, &inputs.funding, &inputs.assets),
    }.map_err(recovery_error)?;
    let checkpoint = retained.checkpoint;
    Ok(json!({
        "schema": "ptlc-nom-collection-recovery-result-v1",
        "capture_manifest": config::hex(&retained.digest),
        "checkpoint": config::hex(&checkpoint.digest),
        "snapshot": config::hex(&checkpoint.snapshot),
        "tip": {"height": checkpoint.tip.height, "hash": config::hex(&checkpoint.tip.hash)},
    }))
}

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let outcome = match (args.next(), args.next(), args.next()) {
        (Some(flag), None, None) if flag == "--help" => {
            let _ = writeln!(io::stdout().lock(), "Usage: ptlc-recover --finish RECOVERY_CONFIG.json");
            return ExitCode::SUCCESS;
        }
        (Some(flag), Some(path), None) if flag == "--finish" => run(Path::new(&path)),
        _ => Err("usage"),
    };
    match outcome {
        Ok(result) if writeln!(io::stdout().lock(), "{result}").is_ok() => ExitCode::SUCCESS,
        Ok(_) => ExitCode::FAILURE,
        Err(code) => {
            let _ = writeln!(io::stderr().lock(), "{}", json!({"schema": "ptlc-nom-collection-recovery-error-v1", "code":code}));
            if code == "usage" { ExitCode::from(2) } else { ExitCode::FAILURE }
        }
    }
}
