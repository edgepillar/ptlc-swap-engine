use std::{
    env,
    io::{self, Write},
    path::Path,
    process::ExitCode,
};

use ptlc_swap_engine::{
    PreparedTerms,
    archive::ExchangeArchive,
    exchange::{CaptureArchive, CaptureError, Collection, CollectionError, RetainedResolution},
    view_history::{
        self, Checkpoint, HistoryRecovery, RecoveryTarget, TailInspection, ViewHistory,
    },
};
use serde::Deserialize;
use serde_json::{Value, json};

#[path = "../common/collection_config.rs"]
#[expect(
    dead_code,
    reason = "recovery parses the shared observation config offline; only ptlc-observe runs its curl transport \
    and reads the archived transcript pin"
)]
mod collection_config;
#[path = "../common/config.rs"]
mod config;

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
        CollectionError::Evidence(CaptureError::History(
            view_history::Error::MissingCheckpoint,
        )) => "checkpoint_mismatch",
        CollectionError::Evidence(CaptureError::AccountRead(_)) => "rpc_archive",
        CollectionError::Evidence(CaptureError::CandidateSelection) => "candidate_selection",
        CollectionError::Evidence(CaptureError::JournalSelection) => "capture_journal_checkpoint",
        CollectionError::Evidence(CaptureError::CollectionSelection) => {
            "collection_attempt_account_selection"
        }
        CollectionError::Evidence(CaptureError::Resolution(_)) => "resolution_evidence",
        CollectionError::Attempt(error) => collection_config::attempt_error(error),
        _ => "capture_manifest",
    }
}

fn copy_error(error: view_history::Error) -> &'static str {
    match error {
        view_history::Error::RecoveryLogDigest => "history_log_digest_mismatch",
        view_history::Error::RecoveryTail => "history_prefix_or_attempt_mismatch",
        view_history::Error::NoIncompleteRecord => "history_no_incomplete_record",
        view_history::Error::RecoveryDestination => "history_recovery_destination",
        view_history::Error::RecoveryDestinationExists => "history_recovery_destination_exists",
        error => history_error(error),
    }
}

fn history_error(error: view_history::Error) -> &'static str {
    if matches!(error, view_history::Error::MissingCheckpoint) {
        "required_checkpoint"
    } else {
        "view_history"
    }
}

fn result(schema: &str, retained: &RetainedResolution) -> Value {
    let checkpoint = retained.checkpoint;
    let mut report = json!({
        "schema": schema,
        "capture_manifest": config::hex(&retained.digest),
        "checkpoint": config::hex(&checkpoint.digest),
        "snapshot": config::hex(&checkpoint.snapshot),
        "tip": {"height": checkpoint.tip.height, "hash": config::hex(&checkpoint.tip.hash)},
    });
    if let Some(checkpoint) = retained.capture_journal_checkpoint {
        report["capture_journal_checkpoint"] = json!(config::hex(&checkpoint));
    }
    report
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
            let history = ViewHistory::open_pinned_for_review(
                &paths.view_history,
                inputs.anchor,
                producers,
                required,
            )
            .map_err(history_error)?;
            let preview = captures
                .preview_collection(
                    &rpc,
                    &journal,
                    &history,
                    manifest,
                    snapshot,
                    &inputs.funding,
                    &inputs.assets,
                )
                .map_err(recovery_error)?;
            let mut reported = result("ptlc-nom-collection-recovery-check-v1", &preview.retained);
            reported["current_head"] = json!(preview.current_head.map(|head| config::hex(&head)));
            reported["action"] = json!(if preview.already_recorded {
                "already_recorded"
            } else {
                "append_checkpoint"
            });
            Ok(reported)
        }
        Action::Finish => {
            let mut history =
                ViewHistory::open_pinned(&paths.view_history, inputs.anchor, producers, required)
                    .map_err(history_error)?;
            let mut collection =
                Collection::with_read_only_journal(&journal, &mut history, &rpc, &captures);
            let retained = match snapshot {
                Some(snapshot) => {
                    collection.finish_retained(snapshot, manifest, &inputs.funding, &inputs.assets)
                }
                None => collection.finish_manifest(manifest, &inputs.funding, &inputs.assets),
            }
            .map_err(recovery_error)?;
            Ok(result("ptlc-nom-collection-recovery-result-v1", &retained))
        }
    }
}

fn finish_attempt(path: &Path) -> Result<Value, &'static str> {
    let inputs = collection_config::parse(&config::read_config_bytes(path)?)?;
    let attempt = inputs
        .policy
        .collection_attempt
        .ok_or("collection_attempt_required")?
        .0;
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
    let mut history =
        ViewHistory::open_pinned(&paths.view_history, inputs.anchor, producers, required)
            .map_err(history_error)?;
    let mut collection =
        Collection::with_read_only_journal(&journal, &mut history, &rpc, &captures);
    let (retained, already_recorded) = collection
        .finish_attempt(
            attempt,
            &inputs.policy.plan(),
            &inputs.funding,
            &inputs.assets,
        )
        .map_err(recovery_error)?;
    let mut reported = result("ptlc-nom-collection-attempt-recovery-result-v1", &retained);
    reported["collection_attempt"] = json!(config::hex(&attempt));
    reported["action"] = json!(if already_recorded {
        "already_recorded"
    } else {
        "appended_checkpoint"
    });
    reported["action_permission"] = json!("none");
    Ok(reported)
}

fn history_source(
    inputs: &config::Inputs<collection_config::Policy, Option<config::Hex<32>>>,
) -> Result<HistoryRecovery, &'static str> {
    if inputs.policy.transport.source_id()? != inputs.anchor.source_id {
        return Err("source_selection");
    }
    let producers = inputs.producer_pins(inputs.policy.producer_selection.0)?;
    let required = inputs.policy.required_checkpoint.map(|value| value.0);
    HistoryRecovery::open(
        &inputs.directories.view_history,
        inputs.anchor,
        producers,
        required,
    )
    .map_err(copy_error)
}

fn checkpoint_record(checkpoint: Checkpoint) -> Value {
    json!({
        "checkpoint":config::hex(&checkpoint.digest),"snapshot":config::hex(&checkpoint.snapshot),
        "tip":{"height":checkpoint.tip.height,"hash":config::hex(&checkpoint.tip.hash)},
    })
}

fn history_report(inspection: TailInspection) -> Value {
    json!({
        "schema":"ptlc-nom-history-inspection-v1",
        "status":if inspection.trailing_bytes == 0 { "complete" } else { "incomplete_tail" },
        "source_log_sha256":config::hex(&inspection.log_sha256),
        "verified_prefix":{"tail":config::hex(&inspection.verified_tail),"head":inspection.head.map(checkpoint_record),
            "records":inspection.records,"bytes":inspection.verified_bytes},
        "trailing_bytes":inspection.trailing_bytes,"action_permission":"none",
    })
}

fn inspect_history(path: &Path) -> Result<Value, &'static str> {
    let inputs = collection_config::parse(&config::read_config_bytes(path)?)?;
    Ok(history_report(history_source(&inputs)?.inspect()))
}

fn recover_history_copy(path: &Path, target: RecoveryTarget<'_>) -> Result<Value, &'static str> {
    let inputs = collection_config::parse(&config::read_config_bytes(path)?)?;
    let source = history_source(&inputs)?;
    let copied = if let Some(id) = inputs.policy.collection_attempt {
        let terms = PreparedTerms::new(&inputs.terms).map_err(|_| "terms")?;
        let journal = inputs.open_journal(&terms).map_err(config::journal_error)?;
        let captures =
            CaptureArchive::open(&inputs.directories.captures).map_err(|_| "capture_archive")?;
        let rpc = ExchangeArchive::open(&inputs.directories.rpc).map_err(|_| "rpc_archive")?;
        captures
            .recover_attempt_history(
                &rpc,
                &journal,
                &source,
                id.0,
                &inputs.policy.plan(),
                &inputs.funding,
                &inputs.assets,
                target,
            )
            .map_err(|error| match error {
                CollectionError::History(error) => copy_error(error),
                error => recovery_error(error),
            })?
    } else {
        source.recover_copy(target).map_err(copy_error)?
    };
    let mut result = history_report(copied.source);
    result["schema"] = json!("ptlc-nom-history-recovery-copy-v1");
    result["status"] = json!("copied");
    result["copy_log_sha256"] = json!(config::hex(&copied.copy_log_sha256));
    result["pending_checkpoint"] = json!(copied.pending.map(checkpoint_record));
    Ok(result)
}

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let outcome = match (
        args.next(),
        args.next(),
        args.next(),
        args.next(),
        args.next(),
    ) {
        (Some(flag), None, None, None, None) if flag == "--help" => {
            let _ = writeln!(
                io::stdout().lock(),
                concat!(
                    "Usage: ptlc-recover --check RECOVERY_CONFIG.json\n",
                    "       ptlc-recover --finish RECOVERY_CONFIG.json\n",
                    "       ptlc-recover --finish-attempt OBSERVATION_CONFIG.json\n",
                    "       ptlc-recover --inspect-history OBSERVATION_CONFIG.json\n",
                    "       ptlc-recover --recover-history-copy OBSERVATION_CONFIG.json NEW_DIR LOG_SHA256 EXPECTED_TAIL"
                )
            );
            return ExitCode::SUCCESS;
        }
        (Some(flag), Some(path), None, None, None) if flag == "--check" => {
            run(Action::Check, Path::new(&path))
        }
        (Some(flag), Some(path), None, None, None) if flag == "--finish" => {
            run(Action::Finish, Path::new(&path))
        }
        (Some(flag), Some(path), None, None, None) if flag == "--finish-attempt" => {
            finish_attempt(Path::new(&path))
        }
        (Some(flag), Some(path), None, None, None) if flag == "--inspect-history" => {
            inspect_history(Path::new(&path))
        }
        (Some(flag), Some(path), Some(destination), Some(log), Some(tail))
            if flag == "--recover-history-copy" && args.next().is_none() =>
        {
            match (
                log.to_str().and_then(config::Hex::<32>::parse),
                tail.to_str().and_then(config::Hex::<32>::parse),
            ) {
                (Some(log), Some(tail)) => recover_history_copy(
                    Path::new(&path),
                    RecoveryTarget {
                        directory: Path::new(&destination),
                        log_sha256: log.0,
                        expected_tail: tail.0,
                    },
                ),
                _ => Err("history_recovery_pins"),
            }
        }
        _ => Err("usage"),
    };
    match outcome {
        Ok(result) if writeln!(io::stdout().lock(), "{result}").is_ok() => ExitCode::SUCCESS,
        Ok(_) => ExitCode::FAILURE,
        Err(code) => {
            let _ = writeln!(
                io::stderr().lock(),
                "{}",
                json!({"schema": "ptlc-nom-collection-recovery-error-v1", "code":code})
            );
            if code == "usage" {
                ExitCode::from(2)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}
