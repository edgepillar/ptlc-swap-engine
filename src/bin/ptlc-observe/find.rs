use std::path::Path;

use ptlc_swap_engine::{PreparedTerms, Status, archive::ExchangeArchive, local_http::LoopbackHttpSource,
    scan::{Inspection, ScanError, ShortJournalMatch, Window, inspect_attempts,
        progress::AttemptState, trace::{RecordError, RecordedScan, ScanArchive}, verify_short_receipt},
    view::{AccountMembership, MomentumId, Relation}, view_history::{self, ViewHistory}};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Digest, Failure, Retained, Transport, config};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Limits {
    producer_selection: Digest,
    required_checkpoint: Option<Digest>,
    baseline_checkpoint: Option<Digest>,
    short_scan_transcript: Option<Digest>,
    short_scan_attempt: Option<Digest>,
    #[serde(default)]
    require_journal_match: bool,
    transport: Transport,
    first_request_id: u64,
    known_hashes: Vec<Digest>,
    sender: config::Hex<20>,
    first_account_height: u64,
}

pub(super) enum Action {
    Find,
    VerifyReceipt(Digest),
    RecordScan,
    VerifyScan(Digest),
    ScanProgress,
}

pub(super) fn run(path: &Path, action: Action) -> Result<Value, Failure> {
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
    let baseline = limits.baseline_checkpoint.map(|selected| selected.0);
    let verify_receipt = matches!(action, Action::VerifyReceipt(_));
    if baseline.is_some() && (!verify_receipt || required.is_none()) {
        return Err("baseline_checkpoint".into());
    }
    if limits.require_journal_match && !verify_receipt {
        return Err("journal_match_policy".into());
    }
    if limits.short_scan_transcript.is_some() && !verify_receipt {
        return Err("short_scan_policy".into());
    }
    let attempt = limits.short_scan_attempt;
    if attempt.is_some() && (matches!(action, Action::Find)
        || (verify_receipt && limits.short_scan_transcript.is_none()))
    {
        return Err("scan_attempt_policy".into());
    }
    let journal = inputs.open_journal(&terms)?;
    let paths = inputs.directories;
    let history = ViewHistory::open_pinned_for_review(&paths.view_history, inputs.anchor, producers, required)
        .map_err(|error| if matches!(error, view_history::Error::MissingCheckpoint) { "required_checkpoint" } else { "view_history" })?;
    let known_hashes: Vec<_> = limits.known_hashes.iter().map(|hash| hash.0).collect();
    let window = Window { source_id, first_request_id: limits.first_request_id, known_hashes: &known_hashes,
        sender: limits.sender.0, first_account_height: limits.first_account_height };
    if matches!(action, Action::ScanProgress) {
        let attempt = attempt.ok_or("scan_attempt_policy")?;
        let archive = ScanArchive::open(&paths.captures).map_err(|_| "scan_archive")?;
        let progress = archive.attempt_progress(&journal, &window, &attempt.0).map_err(scan_archive_error)?;
        let status = match progress.state {
            AttemptState::Unsealed => "unsealed",
            AttemptState::TornTail => "torn_tail",
            AttemptState::Complete => "complete",
            AttemptState::Incomplete => "incomplete",
        };
        return Ok(json!({"schema":"ptlc-nom-short-scan-progress-v1","attempt":config::hex(&attempt.0),
            "status":status,"responses":progress.responses,"transcript":progress.transcript.map(|digest| config::hex(&digest))}));
    }
    if let Action::VerifyScan(selected) = action {
        let archive = ScanArchive::open(&paths.captures).map_err(|_| "scan_archive")?;
        let checked = match attempt {
            Some(attempt) => archive.verify_attempt(&journal, window, &attempt.0, &selected.0),
            None => archive.verify(&journal, window, &selected.0),
        }.map_err(scan_archive_error)?;
        return Ok(scan_report(checked, source_id, attempt));
    }
    if let Action::VerifyReceipt(selected) = action {
        let verified = if let Some(transcript) = limits.short_scan_transcript {
            let archive = ScanArchive::open(&paths.captures).map_err(|_| "scan_archive")?;
            match attempt {
                Some(attempt) => archive.verify_attempt_witness(&journal, window, &attempt.0, &transcript.0, &selected.0),
                None => archive.verify_witness(&journal, window, &transcript.0, &selected.0),
            }.map_err(scan_archive_error)?
        } else {
            let rpc = ExchangeArchive::open(&paths.rpc).map_err(|_| "rpc_archive")?;
            verify_short_receipt(&journal, &rpc, window, &selected.0).map_err(error_code)?
        };
        if limits.require_journal_match && verified.journal_match != ShortJournalMatch::ExactCharge {
            return Err("short_journal_mismatch".into());
        }
        let reconciliation = match (baseline, required) {
            (Some(baseline), Some(selected)) => {
                let change = history.reconcile_header(&baseline, &selected, &verified.block).map_err(|error| match error {
                    view_history::Error::MissingCheckpoint => "baseline_checkpoint",
                    view_history::Error::CheckpointOrder => "checkpoint_order",
                    view_history::Error::View(_) => "view_membership",
                    _ => "view_history",
                })?;
                Some((baseline, selected, change))
            }
            _ => None,
        };
        let membership = if let Some(checkpoint) = required {
            let included = match reconciliation {
                Some((_, _, change)) => match change.after {
                    AccountMembership::Included { momentum } => Some(momentum),
                    _ => None,
                },
                None => {
                    let (_, view) = history.checked_view(&checkpoint).map_err(|_| "view_history")?;
                    view.membership(&verified.block).map_err(|_| "view_membership")?
                }
            };
            json!({"status":if included.is_some() { "in_selected_view" } else { "outside_selected_view" },
                "checkpoint":config::hex(&checkpoint),
                "momentum":included.map(momentum)})
        } else {
            json!({"status":"not_checked"})
        };
        let mut result = json!({
            "schema":"ptlc-nom-short-receipt-check-v1","source_id":config::hex(&source_id),
            "receipt":config::hex(&verified.receipt.digest()),"block_hash":config::hex(&verified.block.hash),
            "membership":membership,
            "journal":journal_status(verified.journal_status, verified.journal_match),
        });
        if let Some(required) = inputs.required_journal_checkpoint {
            let reviewed = journal.checkpoint().map_err(config::journal_error)?;
            result["journal_checkpoints"] = json!({"required":config::hex(&required),"reviewed":config::hex(&reviewed)});
        }
        if let Some(transcript) = limits.short_scan_transcript {
            result["transcript"] = json!(config::hex(&transcript.0));
        }
        if let Some(attempt) = attempt {
            result["attempt"] = json!(config::hex(&attempt.0));
        }
        if let Some((baseline, selected, change)) = reconciliation {
            let relation = match change.relation {
                Relation::Same => "same",
                Relation::Extension => "extension",
                Relation::ShorterPrefix => "shorter_prefix",
                Relation::Fork => "fork",
            };
            result["reconciliation"] = json!({"baseline_checkpoint":config::hex(&baseline),
                "selected_checkpoint":config::hex(&selected),"relation":relation,
                "before":membership_status(change.before),"after":membership_status(change.after)});
        }
        return Ok(result);
    }
    let rpc = ExchangeArchive::open(&paths.rpc).map_err(|_| "rpc_archive")?;
    let mut source = LoopbackHttpSource::new(&transport.curl, transport.endpoint, transport.operator_source.0, rpc)
        .map_err(|_| "rpc_transport")?;
    if matches!(action, Action::RecordScan) {
        let archive = ScanArchive::open(&paths.captures).map_err(|_| "scan_archive")?;
        let recorded = match attempt {
            Some(attempt) => archive.record_attempt(&journal, &mut source, window, &attempt.0),
            None => archive.record(&journal, &mut source, window),
        }.map_err(scan_record_error)?;
        return Ok(scan_report(recorded, source_id, attempt));
    }
    let inspected = inspect_attempts(&journal, &mut source, window).map_err(error_code)?;
    Ok(inspection_report(inspected, source_id))
}

fn scan_report(recorded: RecordedScan, source_id: [u8; 32], attempt: Option<Digest>) -> Value {
    let mut report = inspection_report(recorded.inspection, source_id);
    report["schema"] = json!("ptlc-nom-short-scan-v1");
    report["transcript"] = json!(config::hex(&recorded.digest));
    report["queries"] = json!(recorded.queries);
    if let Some(attempt) = attempt {
        report["attempt"] = json!(config::hex(&attempt.0));
    }
    report
}

fn inspection_report(inspected: Inspection, source_id: [u8; 32]) -> Value {
    match inspected {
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
    }
}

fn momentum(id: MomentumId) -> Value {
    json!({"height":id.height,"hash":config::hex(&id.hash)})
}

fn membership_status(value: AccountMembership) -> Value {
    match value {
        AccountMembership::Unobserved => json!({"status":"outside_selected_view"}),
        AccountMembership::Included { momentum: id } => json!({"status":"in_selected_view","momentum":momentum(id)}),
        AccountMembership::DifferentBlock { momentum: id, block_hash } => {
            json!({"status":"different_block_at_position","momentum":momentum(id),"block_hash":config::hex(&block_hash)})
        }
    }
}

fn journal_status(status: Status, relation: ShortJournalMatch) -> Value {
    let status = match status {
        Status::Empty => "empty",
        Status::RecoveryOutcomeUnknown => "recovery_outcome_unknown",
        Status::LongCompletionRetained => "long_completion_retained",
        Status::LongOriginalRetained => "long_original_retained",
        Status::HandoffOutcomeUnknown => "handoff_outcome_unknown",
    };
    let admission = match relation {
        ShortJournalMatch::Unrecorded => "unrecorded",
        ShortJournalMatch::ExactCharge => "exact_charge",
        ShortJournalMatch::DifferentCharge => "different_charge",
    };
    json!({"status":status,"admission":admission})
}

fn error_code(error: ScanError) -> &'static str {
    match error {
        ScanError::Window => "scan_window",
        ScanError::SourceMismatch => "source_selection",
        ScanError::Read(_) => "rpc_read",
        ScanError::ReplySize | ScanError::ReplyShape | ScanError::ReplyBinding => "rpc_reply",
        ScanError::Transcript => "scan_transcript",
        ScanError::IncompleteTranscript => "scan_incomplete",
        ScanError::ScanAttemptExists => "scan_attempt_exists",
        ScanError::TranscriptReceipt => "scan_receipt",
        ScanError::Retention(_) => "rpc_archive",
        ScanError::Journal(_) => "recovery_journal",
    }
}

fn scan_archive_error(error: ScanError) -> &'static str {
    match error {
        ScanError::Retention(_) => "scan_archive",
        error => error_code(error),
    }
}

fn scan_record_error(error: RecordError) -> Failure {
    match error {
        RecordError::Scan(error) => scan_archive_error(error).into(),
        RecordError::Incomplete { digest, responses, cause } => Failure {
            code: "scan_incomplete", retained: Some(Retained::IncompleteScan { digest, responses, cause: error_code(cause) }),
        },
    }
}
