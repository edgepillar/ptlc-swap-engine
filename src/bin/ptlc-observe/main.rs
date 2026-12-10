#![allow(
    clippy::result_large_err,
    reason = "Phase 1 code, frozen: the change would alter its public API"
)]

use std::{
    env,
    io::{self, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

use ptlc_swap_engine::{
    Error, JournalRelation, PreparedTerms, RecoveryJournal, ReviewJournal, Terms, account_rpc,
    archive::ExchangeArchive,
    exchange::{
        CaptureArchive, CaptureError, Collection, CollectionError, CollectionPlan,
        RetainedResolution,
    },
    funding,
    local_http::LoopbackHttpSource,
    payout,
    scan::{ObservationSource, ScanError},
    view,
    view_history::{self, ViewHistory},
};
use serde::Deserialize;
use serde_json::{Value, json};

#[path = "../common/collection_config.rs"]
mod collection_config;
#[path = "../common/config.rs"]
mod config;
#[path = "../common/observation_report.rs"]
mod observation_report;
use observation_report::journal_phase;
mod archived;
mod find;
mod setup;

type Digest = config::Hex<32>;
const JOURNAL_REVIEW_SCHEMA: &str = "ptlc-nom-journal-review-v1";

enum Action {
    SourceId,
    Pins,
    Initialize,
    Collect,
    CollectionProgress,
}

struct Failure {
    code: &'static str,
    retained: Option<Retained>,
}

enum Retained {
    Collection {
        checkpoint: view_history::Checkpoint,
        manifest: [u8; 32],
    },
    IncompleteScan {
        digest: [u8; 32],
        responses: usize,
        cause: &'static str,
    },
}

impl From<&'static str> for Failure {
    fn from(code: &'static str) -> Self {
        Self {
            code,
            retained: None,
        }
    }
}

fn observation_failure(error: CollectionError) -> Failure {
    let code = match error {
        CollectionError::Plan => "collection_plan",
        CollectionError::ProducerSelectionRequired => "producer_selection",
        CollectionError::UnexpectedTip(_) => "unexpected_tip",
        CollectionError::View(view::Error::ChangedFrontier) => "frontier_changed",
        CollectionError::View(view::Error::Rpc(ScanError::Read(error)))
        | CollectionError::Account {
            error: account_rpc::Error::Read(error),
            ..
        } if error.kind() == io::ErrorKind::UnexpectedEof => "rpc_reply_incomplete",
        CollectionError::View(_) => "rpc_view",
        CollectionError::MissingBlock(_) => "missing_block",
        CollectionError::Account { .. } => "rpc_account",
        CollectionError::Evidence(CaptureError::CollectionSelection) => {
            "collection_attempt_account_selection"
        }
        CollectionError::Evidence(CaptureError::JournalSelection) => "capture_journal_checkpoint",
        CollectionError::Evidence(_) => "archive_evidence",
        CollectionError::Attempt(error) => collection_config::attempt_error(error),
        CollectionError::AttemptReference(_) => "collection_attempt_write_outcome_unknown",
        CollectionError::History(_) => "view_history",
        CollectionError::HistoryAfterManifest {
            checkpoint,
            manifest,
            ..
        } => {
            return Failure {
                code: "checkpoint_write_outcome_unknown",
                retained: Some(Retained::Collection {
                    checkpoint,
                    manifest,
                }),
            };
        }
    };
    code.into()
}

fn journal_status_error(error: Error) -> &'static str {
    match error {
        Error::Busy => "journal_busy",
        Error::AgreementMismatch => "journal_agreement_mismatch",
        Error::InvalidJournal => "invalid_journal",
        Error::Storage(error) if error.kind() == io::ErrorKind::NotFound => "journal_unavailable",
        error => config::journal_error(error),
    }
}

#[derive(Deserialize)]
struct SchemaSelection {
    schema: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JournalConfig {
    #[serde(rename = "schema")]
    _schema: String,
    journal: PathBuf,
    agreement: config::Agreement,
    required_journal_checkpoint: Option<Digest>,
}

struct JournalInputs {
    path: PathBuf,
    terms: Terms,
    required_journal_checkpoint: Option<[u8; 32]>,
}

impl JournalInputs {
    fn read(path: &Path) -> Result<Self, Failure> {
        let payload = config::read_config_bytes(path)?;
        let selected: SchemaSelection =
            serde_json::from_slice(&payload).map_err(|_| "config_format")?;
        if selected.schema == JOURNAL_REVIEW_SCHEMA {
            let config: JournalConfig =
                serde_json::from_slice(&payload).map_err(|_| "config_format")?;
            let (terms, _, _) = config.agreement.terms_and_openings();
            return Ok(Self {
                path: config.journal,
                terms,
                required_journal_checkpoint: config.required_journal_checkpoint.map(|pin| pin.0),
            });
        }
        let inputs = collection_config::parse(&payload)?;
        Ok(Self {
            path: inputs.directories.journal,
            terms: inputs.terms,
            required_journal_checkpoint: inputs.required_journal_checkpoint,
        })
    }

    fn open<'a>(&self, terms: &'a PreparedTerms) -> Result<ReviewJournal<'a>, Error> {
        RecoveryJournal::open_for_review_with_checkpoint(
            &self.path,
            terms,
            self.required_journal_checkpoint,
        )
    }
}

fn compare_journals(left: &Path, right: &Path) -> Result<Value, Failure> {
    let left = JournalInputs::read(left)?;
    let right = JournalInputs::read(right)?;
    let left_terms = PreparedTerms::new(&left.terms).map_err(|_| "terms")?;
    let right_terms = PreparedTerms::new(&right.terms).map_err(|_| "terms")?;
    let left_journal = left.open(&left_terms).map_err(journal_status_error)?;
    let right_journal = right.open(&right_terms).map_err(journal_status_error)?;
    let result = left_journal
        .compare(&right_journal)
        .map_err(journal_status_error)?;
    let relation = match result.relation {
        JournalRelation::Same => "same",
        JournalRelation::LeftIsPrefix => "left_is_prefix",
        JournalRelation::RightIsPrefix => "right_is_prefix",
        JournalRelation::Diverged => "diverged",
    };
    Ok(json!({
        "schema":"ptlc-nom-journal-comparison-v1",
        "relation":relation,
        "common_checkpoint":config::hex(&result.common_checkpoint),
        "left":{"journal_checkpoint":config::hex(&result.left_checkpoint),"status":journal_phase(result.left_status),
            "required_journal_checkpoint":left.required_journal_checkpoint.map(|pin| config::hex(&pin))},
        "right":{"journal_checkpoint":config::hex(&result.right_checkpoint),"status":journal_phase(result.right_status),
            "required_journal_checkpoint":right.required_journal_checkpoint.map(|pin| config::hex(&pin))},
    }))
}

fn journal_report(path: &Path, report_status: bool) -> Result<Value, Failure> {
    let inputs = JournalInputs::read(path)?;
    let terms = PreparedTerms::new(&inputs.terms).map_err(|_| "terms")?;
    let map_error = if report_status {
        journal_status_error
    } else {
        config::journal_error
    };
    let journal = inputs.open(&terms).map_err(map_error)?;
    let checkpoint = journal.checkpoint().map_err(map_error)?;
    if report_status {
        let phase = journal_phase(journal.status().map_err(map_error)?);
        return Ok(json!({
            "schema":"ptlc-nom-journal-status-v1",
            "status":phase,
            "journal_checkpoint":config::hex(&checkpoint),
            "required_journal_checkpoint":inputs.required_journal_checkpoint.map(|required| config::hex(&required)),
        }));
    }
    Ok(
        json!({"schema":"ptlc-nom-journal-checkpoint-v1", "journal_checkpoint":config::hex(&checkpoint)}),
    )
}

fn review_long_original(path: &Path) -> Result<Value, Failure> {
    let inputs = JournalInputs::read(path)?;
    let terms = PreparedTerms::new(&inputs.terms).map_err(|_| "terms")?;
    let journal = inputs.open(&terms).map_err(journal_status_error)?;
    long_original_report(&journal, inputs.required_journal_checkpoint)
}

fn long_original_report(
    journal: &ReviewJournal<'_>,
    required: Option<[u8; 32]>,
) -> Result<Value, Failure> {
    let original = journal
        .review_long_original()
        .map_err(journal_status_error)?
        .ok_or("long_original_unavailable")?;
    Ok(json!({
        "schema":"ptlc-nom-journal-long-original-v1",
        "status":journal_phase(original.status),
        "journal_checkpoint":config::hex(&original.checkpoint),
        "original_sha256":config::hex(&original.original_digest),
        "block_hash":config::hex(&original.block_hash),
        "required_journal_checkpoint":required.map(|pin| config::hex(&pin)),
    }))
}

fn verify_long_view(path: &Path, baseline: Digest) -> Result<Value, Failure> {
    let inputs = collection_config::parse(&config::read_config_bytes(path)?)?;
    let selected = inputs
        .policy
        .required_checkpoint
        .ok_or("required_checkpoint")?
        .0;
    let terms = PreparedTerms::new(&inputs.terms).map_err(|_| "terms")?;
    let journal = inputs.open_journal(&terms).map_err(journal_status_error)?;
    let mut report = long_original_report(&journal, inputs.required_journal_checkpoint)?;
    let producer_selection = inputs.policy.producer_selection.0;
    let producers = inputs.producer_pins(producer_selection)?;
    let history = ViewHistory::open_pinned_for_review(
        &inputs.directories.view_history,
        inputs.anchor,
        producers,
        Some(selected),
    )
    .map_err(|error| {
        if matches!(error, view_history::Error::MissingCheckpoint) {
            "required_checkpoint"
        } else {
            "view_history"
        }
    })?;
    let change = history
        .reconcile_retained_send(&baseline.0, &selected, &journal, view::Leg::Long)
        .map_err(find::reconciliation_error)?;
    report["schema"] = json!("ptlc-nom-long-view-review-v1");
    report["source_id"] = json!(config::hex(&inputs.anchor.source_id));
    report["producer_selection"] = json!(config::hex(&producer_selection));
    report["reconciliation"] = find::reconciliation_report(&baseline.0, &selected, change);
    Ok(report)
}

fn inspect_journal(path: &Path, expected_digest: Option<Digest>) -> Result<Value, Failure> {
    let inputs = JournalInputs::read(path)?;
    let terms = PreparedTerms::new(&inputs.terms).map_err(|_| "terms")?;
    let inspection =
        RecoveryJournal::inspect(&inputs.path, &terms, inputs.required_journal_checkpoint)
            .map_err(journal_status_error)?;
    if expected_digest.is_some_and(|digest| digest.0 != inspection.journal_sha256) {
        return Err("journal_digest_mismatch".into());
    }
    Ok(json!({
        "schema":"ptlc-nom-journal-inspection-v1",
        "status":if inspection.trailing_bytes == 0 { "complete" } else { "incomplete_tail" },
        "journal_sha256":config::hex(&inspection.journal_sha256),
        "verified_prefix":{"checkpoint":config::hex(&inspection.verified_checkpoint),
            "phase":journal_phase(inspection.verified_phase),"bytes":inspection.verified_bytes},
        "trailing_bytes":inspection.trailing_bytes,
        "required_journal_checkpoint":inputs.required_journal_checkpoint.map(|pin| config::hex(&pin)),
    }))
}

fn run(action: Action, path: &Path) -> Result<Value, Failure> {
    let mut inputs = collection_config::parse(&config::read_config_bytes(path)?)?;
    let transport = &inputs.policy.transport;
    let source_id = transport.source_id()?;
    if matches!(action, Action::SourceId) {
        return Ok(
            json!({"schema":"ptlc-nom-observation-source-v1", "source_id":config::hex(&source_id)}),
        );
    }
    if matches!(action, Action::Pins) {
        inputs.anchor.source_id = source_id;
        let pins = inputs.computed_producer_pins()?;
        PreparedTerms::new(&inputs.terms).map_err(|_| "terms")?;
        return Ok(
            json!({"schema":"ptlc-nom-observation-pins-v1", "source_id":config::hex(&source_id),
            "producer_selection":config::hex(&pins.digest()), "agreement_digest":config::hex(&inputs.terms.agreement_digest)}),
        );
    }
    if source_id != inputs.anchor.source_id {
        return Err("source_selection".into());
    }
    let producers = inputs.producer_pins(inputs.policy.producer_selection.0)?;
    let terms = PreparedTerms::new(&inputs.terms).map_err(|_| "terms")?;
    let required = inputs.policy.required_checkpoint.map(|selected| selected.0);
    if matches!(action, Action::Initialize) {
        return Ok(setup::initialize(
            &inputs.directories,
            &terms,
            inputs.anchor,
            producers,
            required,
            inputs.required_journal_checkpoint,
        )?);
    }
    let journal = inputs.open_journal(&terms).map_err(config::journal_error)?;
    let paths = inputs.directories;
    let history_error = |error| {
        if matches!(error, view_history::Error::MissingCheckpoint) {
            "required_checkpoint"
        } else {
            "view_history"
        }
    };
    let captures = CaptureArchive::open(&paths.captures).map_err(|_| "capture_archive")?;
    let rpc = ExchangeArchive::open(&paths.rpc).map_err(|_| "rpc_archive")?;
    let plan = inputs.policy.plan();
    let attempt = inputs.policy.collection_attempt.map(|selected| selected.0);
    if matches!(action, Action::CollectionProgress) {
        let id = attempt.ok_or("collection_attempt_required")?;
        let history = ViewHistory::open_pinned_for_review(
            &paths.view_history,
            inputs.anchor,
            producers,
            required,
        )
        .map_err(history_error)?;
        let found = captures
            .preview_attempt(
                &rpc,
                &journal,
                &history,
                id,
                &plan,
                &inputs.funding,
                &inputs.assets,
            )
            .map_err(observation_failure)?;
        let mut report = json!({
            "schema":"ptlc-nom-collection-progress-v1",
            "collection_attempt":config::hex(&id),"status":"incomplete","action_permission":"none",
        });
        if let Some(preview) = found {
            let checkpoint = preview.retained.checkpoint;
            report["status"] = json!(if preview.already_recorded {
                "already_recorded"
            } else {
                "append_checkpoint"
            });
            report["capture_manifest"] = json!(config::hex(&preview.retained.digest));
            report["snapshot"] = json!(config::hex(&checkpoint.snapshot));
            report["checkpoint"] = json!(config::hex(&checkpoint.digest));
            report["current_head"] = json!(preview.current_head.map(|digest| config::hex(&digest)));
            if let Some(checkpoint) = preview.retained.capture_journal_checkpoint {
                report["capture_journal_checkpoint"] = json!(config::hex(&checkpoint));
            }
        }
        if inputs.policy.track_attempt_accounts {
            let accounts = captures
                .attempt_account_progress(&rpc, &journal, &history, id, &plan)
                .map_err(observation_failure)?;
            report["account_progress"] = json!(accounts.map(|accounts| json!({
                "receipts":accounts.receipts.into_iter().map(|receipt| json!({
                    "block_hash":config::hex(&receipt.block_hash),
                    "receipt_digest":config::hex(&receipt.digest()),
                    "request_sha256":config::hex(&receipt.request_digest),
                })).collect::<Vec<_>>(),
                "trailing_bytes":accounts.trailing_bytes,
            })));
        }
        return Ok(report);
    }
    let mut history =
        ViewHistory::open_pinned(&paths.view_history, inputs.anchor, producers, required)
            .map_err(history_error)?;
    let mut collection =
        Collection::with_read_only_journal(&journal, &mut history, &rpc, &captures);
    let retained = match transport {
        collection_config::Transport::Loopback(transport) => {
            let source_archive = ExchangeArchive::open(&paths.rpc).map_err(|_| "rpc_archive")?;
            let mut source = LoopbackHttpSource::new(
                &transport.curl,
                transport.endpoint,
                transport.operator_source.0,
                source_archive,
            )
            .map_err(|_| "rpc_transport")?;
            collect(
                &mut collection,
                &mut source,
                plan,
                attempt,
                inputs.policy.track_attempt_accounts,
                &inputs.funding,
                &inputs.assets,
            )
        }
        collection_config::Transport::Archive(transport) => {
            let closing_offset = if plan.expected_tip.height == inputs.anchor.anchor.height {
                1
            } else {
                2
            };
            let closing_id = plan
                .first_request_id
                .checked_add(closing_offset)
                .ok_or("collection_plan")?;
            let mut source = archived::Source::new(transport, &rpc, closing_id)?;
            collect(
                &mut collection,
                &mut source,
                plan,
                attempt,
                inputs.policy.track_attempt_accounts,
                &inputs.funding,
                &inputs.assets,
            )
        }
    }
    .map_err(observation_failure)?;
    let checkpoint = retained.checkpoint;
    let mut report = json!({
        "schema":"ptlc-nom-observation-result-v1",
        "source_id":config::hex(&source_id),
        "capture_manifest":config::hex(&retained.digest),
        "capture_journal_checkpoint":retained.capture_journal_checkpoint.map(|digest| config::hex(&digest)),
        "checkpoint":config::hex(&checkpoint.digest),
        "snapshot":config::hex(&checkpoint.snapshot),
        "tip":{"height":checkpoint.tip.height,"hash":config::hex(&checkpoint.tip.hash)},
    });
    if let collection_config::Transport::Archive(input) = transport {
        report["archived_transcript_sha256"] = json!(config::hex(&input.transcript.sha256.0));
        report["action_permission"] = json!("none");
    }
    Ok(report)
}

fn collect<S: ObservationSource>(
    collection: &mut Collection<'_, '_>,
    source: &mut S,
    plan: CollectionPlan,
    attempt: Option<[u8; 32]>,
    track_accounts: bool,
    funding: &funding::Opening,
    assets: &payout::Opening,
) -> Result<RetainedResolution, CollectionError> {
    match attempt {
        Some(id) if track_accounts => {
            collection.observe_attempt_tracking_accounts(source, id, plan, funding, assets)
        }
        Some(id) => collection.observe_attempt(source, id, plan, funding, assets),
        None => collection.observe(source, plan, funding, assets),
    }
}

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let outcome = match (args.next(), args.next(), args.next(), args.next()) {
        (Some(flag), None, None, None) if flag == "--help" => {
            let _ = writeln!(
                io::stdout().lock(),
                "Usage: ptlc-observe [--source-id|--pins|--initialize|--collect|--collection-progress] OBSERVATION_CONFIG.json\n       ptlc-observe [--journal-checkpoint|--journal-status|--journal-long-original] JOURNAL_OR_OBSERVATION_CONFIG.json\n       ptlc-observe --verify-long-view OBSERVATION_CONFIG.json BASELINE_CHECKPOINT\n       ptlc-observe --inspect-journal JOURNAL_OR_OBSERVATION_CONFIG.json [JOURNAL_SHA256]\n       ptlc-observe --compare-journals LEFT_CONFIG.json RIGHT_CONFIG.json\n       ptlc-observe [--find-short|--record-short-scan|--short-scan-progress] SCAN_CONFIG.json\n       ptlc-observe --verify-short SCAN_CONFIG.json RECEIPT_DIGEST\n       ptlc-observe --verify-short-scan SCAN_CONFIG.json TRANSCRIPT_DIGEST"
            );
            return ExitCode::SUCCESS;
        }
        (Some(flag), Some(path), None, None) if flag == "--source-id" => {
            run(Action::SourceId, Path::new(&path))
        }
        (Some(flag), Some(path), None, None) if flag == "--pins" => {
            run(Action::Pins, Path::new(&path))
        }
        (Some(flag), Some(path), None, None) if flag == "--journal-checkpoint" => {
            journal_report(Path::new(&path), false)
        }
        (Some(flag), Some(path), None, None) if flag == "--journal-status" => {
            journal_report(Path::new(&path), true)
        }
        (Some(flag), Some(path), None, None) if flag == "--journal-long-original" => {
            review_long_original(Path::new(&path))
        }
        (Some(flag), Some(path), Some(checkpoint), None) if flag == "--verify-long-view" => {
            checkpoint
                .to_str()
                .and_then(Digest::parse)
                .ok_or_else(|| Failure::from("baseline_checkpoint"))
                .and_then(|checkpoint| verify_long_view(Path::new(&path), checkpoint))
        }
        (Some(flag), Some(path), None, None) if flag == "--inspect-journal" => {
            inspect_journal(Path::new(&path), None)
        }
        (Some(flag), Some(path), Some(digest), None) if flag == "--inspect-journal" => digest
            .to_str()
            .and_then(Digest::parse)
            .ok_or_else(|| Failure::from("journal_digest"))
            .and_then(|digest| inspect_journal(Path::new(&path), Some(digest))),
        (Some(flag), Some(left), Some(right), None) if flag == "--compare-journals" => {
            compare_journals(Path::new(&left), Path::new(&right))
        }
        (Some(flag), Some(path), None, None) if flag == "--initialize" => {
            run(Action::Initialize, Path::new(&path))
        }
        (Some(flag), Some(path), None, None) if flag == "--collect" => {
            run(Action::Collect, Path::new(&path))
        }
        (Some(flag), Some(path), None, None) if flag == "--collection-progress" => {
            run(Action::CollectionProgress, Path::new(&path))
        }
        (Some(flag), Some(path), None, None) if flag == "--find-short" => {
            find::run(Path::new(&path), find::Action::Find)
        }
        (Some(flag), Some(path), None, None) if flag == "--record-short-scan" => {
            find::run(Path::new(&path), find::Action::RecordScan)
        }
        (Some(flag), Some(path), None, None) if flag == "--short-scan-progress" => {
            find::run(Path::new(&path), find::Action::ScanProgress)
        }
        (Some(flag), Some(path), Some(digest), None) if flag == "--verify-short" => digest
            .to_str()
            .and_then(Digest::parse)
            .ok_or_else(|| Failure::from("receipt_digest"))
            .and_then(|digest| find::run(Path::new(&path), find::Action::VerifyReceipt(digest))),
        (Some(flag), Some(path), Some(digest), None) if flag == "--verify-short-scan" => digest
            .to_str()
            .and_then(Digest::parse)
            .ok_or_else(|| Failure::from("transcript_digest"))
            .and_then(|digest| find::run(Path::new(&path), find::Action::VerifyScan(digest))),
        _ => Err("usage".into()),
    };
    match outcome {
        Ok(result) if writeln!(io::stdout().lock(), "{result}").is_ok() => ExitCode::SUCCESS,
        Ok(_) => ExitCode::FAILURE,
        Err(failure) => {
            let mut error = json!({"schema":"ptlc-nom-observation-error-v1","code":failure.code});
            match failure.retained {
                Some(Retained::Collection {
                    checkpoint,
                    manifest,
                }) => {
                    error["checkpoint"] = json!(config::hex(&checkpoint.digest));
                    error["snapshot"] = json!(config::hex(&checkpoint.snapshot));
                    error["capture_manifest"] = json!(config::hex(&manifest));
                }
                Some(Retained::IncompleteScan {
                    digest,
                    responses,
                    cause,
                }) => {
                    error["transcript"] = json!(config::hex(&digest));
                    error["responses"] = json!(responses);
                    error["cause"] = json!(cause);
                }
                None => (),
            }
            let _ = writeln!(io::stderr().lock(), "{error}");
            if failure.code == "usage" {
                ExitCode::from(2)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}
