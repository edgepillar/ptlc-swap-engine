use std::{env, io::{self, Write}, path::Path, process::ExitCode};

use ptlc_swap_engine::{PreparedTerms, archive::ExchangeArchive,
    exchange::{CaptureArchive, CaptureError, Collection, CollectionError, RetainedResolution}, view_history::{self, ViewHistory}};
use serde::Deserialize;
use serde_json::{Value, json};

#[path = "../common/config.rs"]
mod config;
#[path = "../common/collection_config.rs"]
mod collection_config;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Limits {
    producer_selection: config::Hex<32>,
    required_checkpoint: Option<config::Hex<32>>,
    snapshot: Option<config::Hex<32>>,
}

enum Action {
    Check,
    Finish,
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
        CollectionError::Evidence(CaptureError::CollectionSelection) => "collection_attempt_account_selection",
        CollectionError::Evidence(CaptureError::Resolution(_)) => "resolution_evidence",
        CollectionError::Attempt(error) => collection_config::attempt_error(error),
        _ => "capture_manifest",
    }
}

fn history_error(error: view_history::Error) -> &'static str {
    if matches!(error, view_history::Error::MissingCheckpoint) { "required_checkpoint" } else { "view_history" }
}

fn result(schema: &str, retained: &RetainedResolution) -> Value {
    let checkpoint = retained.checkpoint;
    json!({
        "schema": schema,
        "capture_manifest": config::hex(&retained.digest),
        "checkpoint": config::hex(&checkpoint.digest),
        "snapshot": config::hex(&checkpoint.snapshot),
        "tip": {"height": checkpoint.tip.height, "hash": config::hex(&checkpoint.tip.hash)},
    })
}

fn run(action: Action, path: &Path) -> Result<Value, &'static str> {
    let inputs = config::read::<Limits, config::Hex<32>>(path, "ptlc-nom-collection-recovery-v1")?;
    let terms = PreparedTerms::new(&inputs.terms).map_err(|_| "terms")?;
    let producers = inputs.producer_pins(inputs.policy.producer_selection.0)?;
    let required = inputs.policy.required_checkpoint.map(|value| value.0);
    let journal = inputs.open_journal(&terms).map_err(config::journal_error)?;
    let paths = inputs.directories;
    let captures = CaptureArchive::open(&paths.captures).map_err(|_| "capture_archive")?;
    let rpc = ExchangeArchive::open(&paths.rpc).map_err(|_| "rpc_archive")?;
    let manifest = &inputs.capture_manifest.0;
    let snapshot = inputs.policy.snapshot.as_ref().map(|selected| &selected.0);
    match action {
        Action::Check => {
            let history = ViewHistory::open_pinned_for_review(&paths.view_history, inputs.anchor, producers, required)
                .map_err(history_error)?;
            let preview = captures.preview_collection(&rpc, &journal, &history, manifest, snapshot,
                &inputs.funding, &inputs.assets).map_err(recovery_error)?;
            let mut reported = result("ptlc-nom-collection-recovery-check-v1", &preview.retained);
            reported["current_head"] = json!(preview.current_head.map(|head| config::hex(&head)));
            reported["action"] = json!(if preview.already_recorded { "already_recorded" } else { "append_checkpoint" });
            Ok(reported)
        }
        Action::Finish => {
            let mut history = ViewHistory::open_pinned(&paths.view_history, inputs.anchor, producers, required)
                .map_err(history_error)?;
            let mut collection = Collection::with_read_only_journal(&journal, &mut history, &rpc, &captures);
            let retained = match snapshot {
                Some(snapshot) => collection.finish_retained(snapshot, manifest, &inputs.funding, &inputs.assets),
                None => collection.finish_manifest(manifest, &inputs.funding, &inputs.assets),
            }.map_err(recovery_error)?;
            Ok(result("ptlc-nom-collection-recovery-result-v1", &retained))
        }
    }
}

fn finish_attempt(path: &Path) -> Result<Value, &'static str> {
    let inputs = collection_config::parse(&config::read_config_bytes(path)?)?;
    let attempt = inputs.policy.collection_attempt.ok_or("collection_attempt_required")?.0;
    if inputs.policy.transport.source_id()? != inputs.anchor.source_id {
        return Err("source_selection");
    }
    let terms = PreparedTerms::new(&inputs.terms).map_err(|_| "terms")?;
    let producers = inputs.producer_pins(inputs.policy.producer_selection.0)?;
    let required = inputs.policy.required_checkpoint.map(|value| value.0);
    let journal = inputs.open_journal(&terms).map_err(config::journal_error)?;
    let paths = inputs.directories;
    let captures = CaptureArchive::open(&paths.captures).map_err(|_| "capture_archive")?;
    let rpc = ExchangeArchive::open(&paths.rpc).map_err(|_| "rpc_archive")?;
    let mut history = ViewHistory::open_pinned(&paths.view_history, inputs.anchor, producers, required).map_err(history_error)?;
    let mut collection = Collection::with_read_only_journal(&journal, &mut history, &rpc, &captures);
    let (retained, already_recorded) = collection.finish_attempt(attempt, &inputs.policy.plan(), &inputs.funding, &inputs.assets)
        .map_err(recovery_error)?;
    let mut reported = result("ptlc-nom-collection-attempt-recovery-result-v1", &retained);
    reported["collection_attempt"] = json!(config::hex(&attempt));
    reported["action"] = json!(if already_recorded { "already_recorded" } else { "appended_checkpoint" });
    reported["action_permission"] = json!("none");
    Ok(reported)
}

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let outcome = match (args.next(), args.next(), args.next()) {
        (Some(flag), None, None) if flag == "--help" => {
            let _ = writeln!(io::stdout().lock(), "Usage: ptlc-recover --check RECOVERY_CONFIG.json\n       ptlc-recover --finish RECOVERY_CONFIG.json\n       ptlc-recover --finish-attempt OBSERVATION_CONFIG.json");
            return ExitCode::SUCCESS;
        }
        (Some(flag), Some(path), None) if flag == "--check" => run(Action::Check, Path::new(&path)),
        (Some(flag), Some(path), None) if flag == "--finish" => run(Action::Finish, Path::new(&path)),
        (Some(flag), Some(path), None) if flag == "--finish-attempt" => finish_attempt(Path::new(&path)),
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
