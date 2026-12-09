use std::{
    env,
    io::{self, Write},
    num::NonZeroU64,
    path::{Path, PathBuf},
    process::ExitCode,
};

use ptlc_swap_engine::{
    HandoffSelection, LongOriginalReview, PreparedTerms, ReviewJournal,
    archive::ExchangeArchive,
    exchange::CaptureArchive,
    exchange::resolution::review::Policy,
    funding::{self, entry},
    payout,
    view::{self, View},
    view_history::ViewHistory,
};
use serde::Deserialize;
use serde_json::{Value, json};

mod bitcoin_comparison;
mod bitcoin_funding;
mod bitcoin_history;
mod bitcoin_observe;
mod bitcoin_outcome;
mod bitcoin_receipt;
mod bitcoin_refund_pair;
mod bitcoin_settlement;
mod bitcoin_witness_history;
#[path = "../common/config.rs"]
mod config;
mod entry_patch;
mod handoff_preflight;
mod nom_capture_comparison;
mod nom_momentum_archive;
#[path = "../common/observation_report.rs"]
mod observation_report;
mod receipt;
mod report;

struct Evaluation {
    report: Value,
    agreement: [u8; 32],
    evidence: [u8; 32],
    chain_id: u64,
    source: [u8; 32],
    terms_binding: [u8; 32],
    comparison_view: Option<View>,
    entry_storage: Option<entry_patch::StorageReview>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Limits {
    expected_head: config::Hex<32>,
    producer_selection: config::Hex<32>,
    reference_time: u64,
    maximum_age_seconds: u64,
    minimum_successors: u64,
    disclosure_budget: Option<funding::DisclosureBudget>,
    send_confirmed_disclosure_budget: Option<funding::SendConfirmedDisclosureBudget>,
    long_confirmation_after_short_seconds: Option<NonZeroU64>,
    minimum_short_send_successors: Option<u64>,
    #[serde(default)]
    include_short_send_confirmation: bool,
    retained_short_rejection: Option<config::Hex<32>>,
    retained_long_original: Option<LongOriginalPins>,
    #[serde(default)]
    include_funding_sequence: bool,
    #[serde(default)]
    include_credit_evidence: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LongOriginalPins {
    journal_checkpoint: config::Hex<32>,
    original_sha256: config::Hex<32>,
    block_hash: config::Hex<32>,
    #[serde(default)]
    include_account_context: bool,
    #[serde(default)]
    include_account_progress: bool,
    #[serde(default)]
    include_handoff_checks: bool,
    #[serde(default)]
    include_handoff_sender_check: bool,
    #[serde(default)]
    include_handoff_candidate: bool,
    #[serde(default)]
    include_handoff_outcome: bool,
    #[serde(default)]
    include_entry_handoff_checks: bool,
    frontier_entry_capture: Option<EntryCaptureFiles>,
    entry_patch_window: Option<Vec<entry_patch::FilePin>>,
    entry_patch_snapshot: Option<entry_patch::SnapshotPin>,
    #[serde(default)]
    include_reclaim_lock: bool,
    reclaim_lock_profile: Option<report::ReclaimLockProfile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EntryCaptureFiles {
    request: PathBuf,
    request_sha256: config::Hex<32>,
    reply: PathBuf,
    reply_sha256: config::Hex<32>,
}

impl EntryCaptureFiles {
    fn review(
        &self,
        terms: &PreparedTerms,
        funding: &funding::Opening,
        assets: &payout::Opening,
    ) -> Result<Value, &'static str> {
        let read = |path: &Path| {
            config::read_bounded(path, entry::MAX_BYTES).map_err(|error| match error {
                config::InputError::Read => "entry_capture_read",
                config::InputError::Size => "entry_capture_size",
            })
        };
        let request = read(&self.request)?;
        let reply = read(&self.reply)?;
        let capture = entry::Capture {
            request: &request,
            request_sha256: self.request_sha256.0,
            reply: &reply,
            reply_sha256: self.reply_sha256.0,
        };
        let result =
            entry::match_long(capture, terms, funding, assets).map_err(|error| match error {
                entry::Error::Size => "entry_capture_size",
                entry::Error::Digest => "entry_capture_digest",
                entry::Error::Request => "entry_capture_request",
                entry::Error::Reply => "entry_capture_reply",
                entry::Error::Agreement => "entry_capture_agreement",
                entry::Error::TermsMismatch => "entry_capture_terms",
            })?;
        let status = match result {
            entry::Observation::MatchedTerms => "matched_terms",
            entry::Observation::Unobserved => "unobserved",
        };
        Ok(json!({
            "status":status, "scope":"node_account_pool_frontier", "chain_binding":"not_established",
            "request_sha256":config::hex(&self.request_sha256.0), "reply_sha256":config::hex(&self.reply_sha256.0),
            "action_permission":"none",
        }))
    }
}

impl LongOriginalPins {
    fn select(&self, journal: &ReviewJournal<'_>) -> Result<LongOriginalReview, &'static str> {
        if self.reclaim_lock_profile.is_some()
            && !(self.include_entry_handoff_checks || self.include_handoff_candidate)
        {
            return Err("reclaim_lock_profile_requires_entry_handoff_checks");
        }
        if self.entry_patch_window.is_none()
            && (self.entry_patch_snapshot.is_some()
                || self.include_reclaim_lock
                || self.include_entry_handoff_checks
                || self.reclaim_lock_profile.is_some())
        {
            return Err("entry_patch_window_required");
        }
        let original = journal
            .review_long_original()
            .map_err(config::journal_error)?
            .ok_or("long_original_unavailable")?;
        if original.checkpoint != self.journal_checkpoint.0 {
            return Err("long_journal_checkpoint_mismatch");
        }
        if original.original_digest != self.original_sha256.0
            || original.block_hash != self.block_hash.0
        {
            return Err("long_original_identity_mismatch");
        }
        Ok(original)
    }
}

fn run(path: &Path, include_view: bool) -> Result<Evaluation, &'static str> {
    let inputs = config::read::<Limits, config::Hex<32>>(path, "ptlc-nom-resolution-review-v1")?;
    let terms = PreparedTerms::new(&inputs.terms).map_err(|_| "terms")?;
    evaluate(&inputs, &terms, None, include_view)
}

fn evaluate<'terms>(
    inputs: &config::Inputs<Limits, config::Hex<32>>,
    terms: &'terms PreparedTerms,
    historical_journal: Option<ReviewJournal<'terms>>,
    include_view: bool,
) -> Result<Evaluation, &'static str> {
    let anchor = inputs.anchor;
    let producers = inputs.producer_pins(inputs.policy.producer_selection.0)?;
    let historical_head = historical_journal
        .as_ref()
        .map(|_| inputs.policy.expected_head.0);
    let journal = match historical_journal {
        Some(journal) => journal,
        None => inputs.open_journal(terms).map_err(config::journal_error)?,
    };
    let limits = &inputs.policy;
    if (limits.retained_long_original.is_some()
        || limits.retained_short_rejection.is_some()
        || limits.include_short_send_confirmation
        || limits.minimum_short_send_successors.is_some())
        && limits.long_confirmation_after_short_seconds.is_none()
    {
        return Err("long_confirmation_budget_required");
    }
    let long_original = limits
        .retained_long_original
        .as_ref()
        .map(|pins| pins.select(&journal).map(|original| (original, pins)))
        .transpose()?;
    let policy = Policy {
        expected_head: limits.expected_head.0,
        producer_selection: limits.producer_selection.0,
        reference_time: limits.reference_time,
        maximum_age_seconds: limits.maximum_age_seconds,
        minimum_successors: limits.minimum_successors,
    };
    let directories = &inputs.directories;
    let history =
        ViewHistory::open_pinned_for_review(&directories.view_history, anchor, producers, None)
            .map_err(|_| "view_history")?;
    let history = match historical_head {
        Some(head) => history.at_checkpoint(&head).map_err(|_| "view_history")?,
        None => history,
    };
    let captures = CaptureArchive::open(&directories.captures).map_err(|_| "capture_archive")?;
    let rpc = ExchangeArchive::open(&directories.rpc).map_err(|_| "rpc_archive")?;
    let evaluated = if let Some(rejection) = &limits.retained_short_rejection {
        captures.review_read_only_with_rejection(
            &rpc,
            &journal,
            &history,
            &inputs.capture_manifest.0,
            &rejection.0,
            policy,
            &inputs.funding,
            &inputs.assets,
        )
    } else {
        captures.review_read_only(
            &rpc,
            &journal,
            &history,
            &inputs.capture_manifest.0,
            policy,
            &inputs.funding,
            &inputs.assets,
        )
    }
    .map_err(report::error)?;
    let needs_patches = long_original
        .as_ref()
        .is_some_and(|(_, pins)| pins.entry_patch_window.is_some());
    let selected_view = if include_view || needs_patches {
        let (_, view) = history
            .checked_view(&evaluated.reconciliation.head.digest)
            .map_err(|_| "view_history")?;
        Some(view)
    } else {
        None
    };
    let mut report = report::review(&evaluated);
    if limits.include_credit_evidence {
        let replay = &evaluated.reconciliation;
        report["credit_evidence"] = report::credit_evidence(&replay.previous, &replay.current);
    }
    let timing_error = |error| match error {
        funding::TimingError::Agreement => "timing_agreement",
        funding::TimingError::Policy => "timing_policy",
        funding::TimingError::Overflow => "timing_overflow",
    };
    if let Some(budget) = limits.disclosure_budget {
        let timing = inputs
            .funding
            .disclosure_timing(terms, &inputs.assets, policy.reference_time, budget)
            .map_err(timing_error)?;
        report["disclosure_timing"] = report::disclosure_timing(budget, timing);
    }
    if let Some(budget) = limits.send_confirmed_disclosure_budget {
        let timing = inputs
            .funding
            .send_confirmed_disclosure_timing(terms, &inputs.assets, policy.reference_time, budget)
            .map_err(timing_error)?;
        report["send_confirmed_disclosure_timing"] =
            report::send_confirmed_disclosure_timing(budget, timing);
    }
    if limits.include_funding_sequence {
        report["funding_sequence"] = report::funding_sequence(&evaluated.reconciliation);
    }
    let post_claim = limits
        .long_confirmation_after_short_seconds
        .map(|budget| {
            evaluated
                .after_short_claim(budget)
                .map(|timing| (budget, timing))
        })
        .transpose()
        .map_err(|_| "timing_overflow")?;
    if let Some((budget, timing)) = post_claim {
        report["long_confirmation_after_short"] = report::after_short_claim(budget, timing);
    }
    let early = limits
        .long_confirmation_after_short_seconds
        .map(|budget| {
            evaluated
                .early_long_window(budget)
                .map(|timing| (budget, timing))
        })
        .transpose()
        .map_err(|_| "timing_overflow")?;
    let short_depth = limits
        .minimum_short_send_successors
        .map(|minimum| (minimum, evaluated.short_send_depth(minimum)));
    if let Some((budget, timing)) = early {
        report["long_confirmation_after_verified_send"] = report::after_short_send(budget, timing);
        if limits.include_short_send_confirmation
            || short_depth.is_some()
            || long_original
                .as_ref()
                .is_some_and(|(_, pins)| pins.include_handoff_candidate)
        {
            report["long_confirmation_after_verified_send"]["short_confirmation"] =
                report::short_send_confirmation(evaluated.short_send_confirmation());
        }
        if let Some((minimum, depth)) = short_depth {
            report["long_confirmation_after_verified_send"]["short_confirmation_depth"] =
                report::short_send_depth(minimum, depth);
        }
    }
    let mut entry_storage = None;
    if let Some((original, pins)) = long_original {
        let baseline = &evaluated.reconciliation.baseline.digest;
        let head = &evaluated.reconciliation.head.digest;
        let include_sender = pins.include_handoff_sender_check || pins.include_handoff_candidate;
        let include_handoff =
            pins.include_handoff_checks || pins.include_entry_handoff_checks || include_sender;
        let context = (pins.include_account_context || include_handoff)
            .then(|| {
                history
                    .reconcile_long_send_context(baseline, head, &journal)
                    .map_err(|_| "long_membership")
            })
            .transpose()?;
        let progress = (pins.include_account_progress || include_sender)
            .then(|| {
                history
                    .reconcile_handoff_account_progress(baseline, head, &journal)
                    .map_err(|_| "handoff_account_progress")
            })
            .transpose()?;
        let membership = match context {
            Some(context) => context.send,
            None => history
                .reconcile_retained_send(baseline, head, &journal, view::Leg::Long)
                .map_err(|_| "long_membership")?,
        };
        let mut long_report = report::long_original(original, membership);
        if let Some(context) = context {
            long_report["account_context"] = report::long_account_context(context);
        }
        if let Some(selection) = journal.selected_handoff().map_err(config::journal_error)? {
            long_report["selected_handoff"] = json!({
                "reviewed_checkpoint":config::hex(&selection.reviewed_checkpoint),
                "review_receipt_digest":config::hex(&selection.review_receipt_digest),
            });
            if pins.include_handoff_outcome {
                long_report["handoff_outcome"] = report::handoff_outcome(
                    &evaluated.reconciliation,
                    original.block_hash,
                    membership,
                )?;
            }
        } else if pins.include_handoff_outcome {
            return Err("handoff_selection_unavailable");
        }
        if let Some(progress) = progress.filter(|_| pins.include_account_progress) {
            long_report["account_progress"] = report::handoff_account_progress(progress);
        }
        if let Some(capture) = &pins.frontier_entry_capture {
            long_report["frontier_entry_capture"] =
                capture.review(terms, &inputs.funding, &inputs.assets)?;
        }
        let mut entry_checks = None;
        if let Some(patches) = &pins.entry_patch_window {
            let view = selected_view.as_ref().ok_or("view_history")?;
            let reviewed = entry_patch::review(
                patches,
                pins.entry_patch_snapshot.as_ref(),
                pins.include_reclaim_lock,
                view,
                terms,
                &inputs.funding,
                &inputs.assets,
            )?;
            if pins.include_entry_handoff_checks || pins.include_handoff_candidate {
                let budget = limits
                    .long_confirmation_after_short_seconds
                    .ok_or("long_confirmation_budget_required")?;
                entry_checks = Some(report::entry_handoff_checks(
                    &evaluated,
                    &reviewed.storage,
                    inputs.funding.long.expires_at,
                    budget,
                    pins.reclaim_lock_profile,
                )?);
            }
            long_report["entry_patch_window"] = reviewed.report;
            entry_storage = Some(reviewed.storage);
        }
        if let Some(context) = context.filter(|_| include_handoff) {
            let candidate = progress
                .filter(|_| pins.include_handoff_candidate)
                .map(|progress| report::HandoffCandidateEvidence {
                    progress,
                    short_depth: short_depth.map(|(_, depth)| depth),
                });
            let mut checks = report::long_handoff_checks(
                &evaluated,
                original.status,
                context,
                early.ok_or("long_confirmation_budget_required")?.1,
                candidate,
                entry_checks,
            );
            if let Some(progress) = progress.filter(|_| include_sender) {
                checks["sender_position"] = report::handoff_sender_position(progress);
            }
            long_report["handoff_checks"] = checks;
        }
        report["retained_long_original"] = long_report;
    }
    if let Some(required) = inputs.required_journal_checkpoint {
        let reviewed = journal.checkpoint().map_err(config::journal_error)?;
        report["journal_checkpoints"] =
            json!({"required":config::hex(&required),"reviewed":config::hex(&reviewed)});
    }
    Ok(Evaluation {
        report,
        agreement: inputs.terms.agreement_digest,
        evidence: inputs.capture_manifest.0,
        chain_id: inputs.terms.chain_id,
        source: anchor.source_id,
        terms_binding: terms.binding_digest(),
        comparison_view: selected_view,
        entry_storage,
    })
}

fn compare(left: &Path, right: &Path) -> Result<Value, &'static str> {
    let left = run(left, true)?;
    let right = run(right, true)?;
    if left.terms_binding != right.terms_binding || left.chain_id != right.chain_id {
        return Err("comparison_terms");
    }
    let left_view = left.comparison_view.as_ref().ok_or("view_history")?;
    let right_view = right.comparison_view.as_ref().ok_or("view_history")?;
    let branch = left_view
        .compare_sources(right_view)
        .map_err(|error| match error {
            view::Error::SameSource => "comparison_source",
            view::Error::DifferentAnchor => "comparison_anchor",
            view::Error::ProducerPins => "producer_selection",
            _ => "view_history",
        })?;
    let entry_storage = entry_patch::compare_at(
        left.entry_storage.as_ref(),
        right.entry_storage.as_ref(),
        branch.common_tip,
    )?;
    let mut comparison = json!({
        "schema":"ptlc-nom-source-comparison-v1",
        "chain_id":left.chain_id,
        "agreement_digest":config::hex(&left.agreement),
        "terms_binding":config::hex(&left.terms_binding),
        "left_relation_to_right":observation_report::relation(branch.relation),
        "common_tip":observation_report::momentum(branch.common_tip),
        "left":{"source_id":config::hex(&left.source), "capture_manifest":config::hex(&left.evidence), "review":left.report},
        "right":{"source_id":config::hex(&right.source), "capture_manifest":config::hex(&right.evidence), "review":right.report},
    });
    if let Some(entry_storage) = entry_storage {
        comparison["entry_storage"] = entry_storage;
    }
    Ok(comparison)
}

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let first = args.next();
    let schema = match first.as_deref() {
        Some(arg) if arg == "--compare-captures" => "ptlc-nom-capture-comparison-error-v1",
        Some(arg) if arg == "--capture-comparison-inventory" => {
            "ptlc-nom-capture-comparison-inventory-error-v1"
        }
        Some(arg) if arg == "--nom-momentum-archive" => "ptlc-nom-momentum-archive-error-v1",
        Some(arg)
            if arg == "--nom-momentum-archive-receipt"
                || arg == "--verify-nom-momentum-archive-receipt" =>
        {
            "ptlc-nom-momentum-archive-receipt-error-v1"
        }
        Some(arg)
            if arg == "--capture-comparison-receipt"
                || arg == "--verify-capture-comparison-receipt" =>
        {
            "ptlc-nom-capture-comparison-receipt-error-v1"
        }
        Some(arg) if arg == "--check-handoff-receipt" => "ptlc-nom-handoff-receipt-link-error-v1",
        Some(arg) if arg == "--replay-handoff-receipt" => {
            "ptlc-nom-handoff-receipt-replay-error-v1"
        }
        Some(arg) if arg == "--preflight-handoff" => "ptlc-nom-handoff-preflight-error-v1",
        Some(arg) if arg == "--record-handoff-selection" => {
            "ptlc-nom-handoff-selection-record-error-v1"
        }
        Some(arg) if arg == "--inspect-handoff-selection" => {
            "ptlc-nom-handoff-selection-inspection-error-v1"
        }
        Some(arg) if arg == "--check-handoff-submission" => {
            "ptlc-nom-handoff-submission-check-error-v1"
        }
        Some(arg) if arg == "--check-handoff-inclusion" => {
            "ptlc-nom-handoff-inclusion-check-error-v1"
        }
        Some(arg) if arg == "--check-handoff-settlement" => {
            "ptlc-nom-handoff-settlement-check-error-v1"
        }
        Some(arg) if arg == "--bitcoin-funding" => "ptlc-bitcoin-funding-error-v1",
        Some(arg) if arg == "--bitcoin-funding-proof" => "ptlc-bitcoin-funding-proof-error-v1",
        Some(arg) if arg == "--bitcoin-regtest-observe" || arg == "--bitcoin-regtest-replay" => {
            "ptlc-bitcoin-regtest-observation-error-v1"
        }
        Some(arg) if arg == "--bitcoin-compare" => "ptlc-bitcoin-view-comparison-error-v1",
        Some(arg) if arg == "--bitcoin-receipt" || arg == "--verify-bitcoin-receipt" => {
            "ptlc-bitcoin-funding-proof-receipt-error-v1"
        }
        Some(arg)
            if arg == "--bitcoin-comparison-receipt"
                || arg == "--verify-bitcoin-comparison-receipt" =>
        {
            "ptlc-bitcoin-view-comparison-receipt-error-v1"
        }
        Some(arg)
            if arg == "--bitcoin-history-init"
                || arg == "--bitcoin-history-append"
                || arg == "--bitcoin-history-inspect"
                || arg == "--bitcoin-history-compare"
                || arg == "--bitcoin-history-inspect-tail"
                || arg == "--bitcoin-history-recover-copy"
                || arg == "--bitcoin-history-replay"
                || arg == "--bitcoin-history-replay-receipt"
                || arg == "--verify-bitcoin-history-replay-receipt" =>
        {
            "ptlc-bitcoin-evidence-history-error-v1"
        }
        _ => "ptlc-nom-resolution-error-v1",
    };
    let outcome = match (first, args.next(), args.next(), args.next(), args.next()) {
        (Some(arg), None, None, None, None) if arg == "--help" => {
            let _ = writeln!(
                io::stdout().lock(),
                concat!(
                    "Usage: ptlc-review REVIEW_CONFIG.json\n",
                    "       ptlc-review --receipt REVIEW_CONFIG.json\n",
                    "       ptlc-review --verify-receipt REVIEW_CONFIG.json RECEIPT.json\n",
                    "       ptlc-review --check-handoff-receipt REVIEW_CONFIG.json RECEIPT.json CURRENT_JOURNAL_CHECKPOINT\n",
                    "       ptlc-review --replay-handoff-receipt REVIEW_CONFIG.json RECEIPT.json CURRENT_JOURNAL_CHECKPOINT\n",
                    "       ptlc-review --preflight-handoff REVIEW_CONFIG.json RECEIPT.json PREFLIGHT_PINS.json\n",
                    "       ptlc-review --record-handoff-selection REVIEW_CONFIG.json RECEIPT.json PREFLIGHT_PINS.json\n",
                    "       ptlc-review --inspect-handoff-selection REVIEW_CONFIG.json RECEIPT.json PREFLIGHT_PINS.json\n",
                    "       ptlc-review --check-handoff-submission REVIEW_CONFIG.json RECEIPT.json PREFLIGHT_PINS.json EXCHANGE.json\n",
                    "       ptlc-review --check-handoff-inclusion REVIEW_CONFIG.json RECEIPT.json PREFLIGHT_PINS.json ARCHIVE_CONFIG.json\n",
                    "       ptlc-review --check-handoff-settlement REVIEW_CONFIG.json RECEIPT.json PREFLIGHT_PINS.json ARCHIVE_CONFIG.json\n",
                    "       ptlc-review --compare LEFT_CONFIG.json RIGHT_CONFIG.json\n",
                    "       ptlc-review --compare-captures CAPTURE_COMPARISON_CONFIG.json\n",
                    "       ptlc-review --nom-momentum-archive ARCHIVE_CONFIG.json\n",
                    "       ptlc-review --nom-momentum-archive-receipt ARCHIVE_CONFIG.json\n",
                    "       ptlc-review --verify-nom-momentum-archive-receipt ARCHIVE_CONFIG.json RECEIPT.json\n",
                    "       ptlc-review --capture-comparison-inventory CAPTURE_COMPARISON_CONFIG.json\n",
                    "       ptlc-review --capture-comparison-receipt CAPTURE_COMPARISON_CONFIG.json\n",
                    "       ptlc-review --verify-capture-comparison-receipt CAPTURE_COMPARISON_CONFIG.json RECEIPT.json\n",
                    "       ptlc-review --bitcoin-funding BITCOIN_CONFIG.json\n",
                    "       ptlc-review --bitcoin-funding-proof PROOF_CONFIG.json\n",
                    "       ptlc-review --bitcoin-regtest-observe OBSERVATION_CONFIG.json\n",
                    "       ptlc-review --bitcoin-regtest-replay OBSERVATION_CONFIG.json\n",
                    "       ptlc-review --bitcoin-compare LEFT_PROOF.json RIGHT_PROOF.json\n",
                    "       ptlc-review --bitcoin-receipt PROOF_CONFIG.json\n",
                    "       ptlc-review --verify-bitcoin-receipt PROOF_CONFIG.json RECEIPT.json\n",
                    "       ptlc-review --bitcoin-comparison-receipt LEFT_PROOF.json RIGHT_PROOF.json\n",
                    "       ptlc-review --verify-bitcoin-comparison-receipt LEFT_PROOF.json RIGHT_PROOF.json RECEIPT.json\n",
                    "       ptlc-review --bitcoin-history-init PRIVATE_DIR INITIAL_PROOF.json\n",
                    "       ptlc-review --bitcoin-history-append PRIVATE_DIR APPEND_CONFIG.json\n",
                    "       ptlc-review --bitcoin-history-inspect PRIVATE_DIR SELECTED_CHECKPOINT\n",
                    "       ptlc-review --bitcoin-history-compare LEFT_DIR RIGHT_DIR REQUIRED_CHECKPOINT\n",
                    "       ptlc-review --bitcoin-history-inspect-tail PRIVATE_DIR REQUIRED_CHECKPOINT [EXPECTED_LOG_SHA256]\n",
                    "       ptlc-review --bitcoin-history-recover-copy SOURCE_DIR NEW_DIR REQUIRED_HEAD EXPECTED_LOG_SHA256\n",
                    "       ptlc-review --bitcoin-history-replay PRIVATE_DIR REPLAY_CONFIG.json\n",
                    "       ptlc-review --bitcoin-history-replay-receipt PRIVATE_DIR REPLAY_CONFIG.json\n",
                    "       ptlc-review --verify-bitcoin-history-replay-receipt PRIVATE_DIR REPLAY_CONFIG.json RECEIPT.json",
                )
            );
            return ExitCode::SUCCESS;
        }
        (Some(flag), Some(path), None, None, None) if flag == "--receipt" => {
            run(Path::new(&path), false).map(|evaluation| receipt::build(evaluation).document)
        }
        (Some(flag), Some(path), Some(receipt), None, None) if flag == "--verify-receipt" => {
            verify_receipt(Path::new(&path), Path::new(&receipt))
        }
        (Some(flag), Some(path), Some(receipt), Some(checkpoint), None)
            if flag == "--check-handoff-receipt" || flag == "--replay-handoff-receipt" =>
        {
            checkpoint
                .to_str()
                .and_then(config::Hex::<32>::parse)
                .ok_or("journal_checkpoint_format")
                .and_then(|checkpoint| {
                    check_handoff_receipt(
                        Path::new(&path),
                        Path::new(&receipt),
                        checkpoint.0,
                        flag == "--replay-handoff-receipt",
                    )
                })
        }
        (Some(flag), Some(path), Some(receipt), Some(pins), None)
            if flag == "--preflight-handoff"
                || flag == "--record-handoff-selection"
                || flag == "--inspect-handoff-selection" =>
        {
            let mode = if flag == "--record-handoff-selection" {
                handoff_preflight::Mode::Record
            } else if flag == "--inspect-handoff-selection" {
                handoff_preflight::Mode::Inspect
            } else {
                handoff_preflight::Mode::Check
            };
            handoff_preflight::run(
                Path::new(&path),
                Path::new(&receipt),
                Path::new(&pins),
                mode,
            )
        }
        (Some(flag), Some(path), Some(receipt), Some(pins), Some(evidence))
            if matches!(
                flag.to_str(),
                Some(
                    "--check-handoff-submission"
                        | "--check-handoff-inclusion"
                        | "--check-handoff-settlement"
                )
            ) && args.next().is_none() =>
        {
            let evidence = Path::new(&evidence);
            let mode = match flag.to_str() {
                Some("--check-handoff-submission") => handoff_preflight::Mode::Submission(evidence),
                Some("--check-handoff-inclusion") => handoff_preflight::Mode::Inclusion(evidence),
                _ => handoff_preflight::Mode::Settlement(evidence),
            };
            handoff_preflight::run(
                Path::new(&path),
                Path::new(&receipt),
                Path::new(&pins),
                mode,
            )
        }
        (Some(flag), Some(left), Some(right), None, None) if flag == "--compare" => {
            compare(Path::new(&left), Path::new(&right))
        }
        (Some(flag), Some(path), None, None, None) if flag == "--compare-captures" => {
            nom_capture_comparison::compare(Path::new(&path))
        }
        (Some(flag), Some(path), None, None, None)
            if flag == "--nom-momentum-archive" && args.next().is_none() =>
        {
            nom_momentum_archive::review(Path::new(&path))
        }
        (Some(flag), Some(path), None, None, None) if flag == "--nom-momentum-archive-receipt" => {
            nom_momentum_archive::issue_receipt(Path::new(&path))
        }
        (Some(flag), Some(path), Some(saved), None, None)
            if flag == "--verify-nom-momentum-archive-receipt" =>
        {
            nom_momentum_archive::verify_receipt(Path::new(&path), Path::new(&saved))
        }
        (Some(flag), Some(path), None, None, None) if flag == "--capture-comparison-inventory" => {
            nom_capture_comparison::inventory(Path::new(&path))
        }
        (Some(flag), Some(path), None, None, None) if flag == "--capture-comparison-receipt" => {
            nom_capture_comparison::issue_receipt(Path::new(&path))
        }
        (Some(flag), Some(path), Some(receipt_path), None, None)
            if flag == "--verify-capture-comparison-receipt" =>
        {
            nom_capture_comparison::verify_receipt(Path::new(&path), Path::new(&receipt_path))
        }
        (Some(flag), Some(path), None, None, None) if flag == "--bitcoin-funding" => {
            bitcoin_funding::review(Path::new(&path))
        }
        (Some(flag), Some(path), None, None, None) if flag == "--bitcoin-funding-proof" => {
            bitcoin_funding::review_proof(Path::new(&path))
        }
        (Some(flag), Some(path), None, None, None) if flag == "--bitcoin-regtest-observe" => {
            bitcoin_observe::capture(Path::new(&path))
        }
        (Some(flag), Some(path), None, None, None) if flag == "--bitcoin-regtest-replay" => {
            bitcoin_observe::replay(Path::new(&path))
        }
        (Some(flag), Some(left), Some(right), None, None) if flag == "--bitcoin-compare" => {
            bitcoin_comparison::compare(Path::new(&left), Path::new(&right))
        }
        (Some(flag), Some(path), None, None, None) if flag == "--bitcoin-receipt" => {
            bitcoin_receipt::proof(Path::new(&path))
        }
        (Some(flag), Some(path), Some(receipt), None, None)
            if flag == "--verify-bitcoin-receipt" =>
        {
            bitcoin_receipt::verify_proof(Path::new(&path), Path::new(&receipt))
        }
        (Some(flag), Some(left), Some(right), None, None)
            if flag == "--bitcoin-comparison-receipt" =>
        {
            bitcoin_receipt::comparison(Path::new(&left), Path::new(&right))
        }
        (Some(flag), Some(left), Some(right), Some(receipt), None)
            if flag == "--verify-bitcoin-comparison-receipt" =>
        {
            bitcoin_receipt::verify_comparison(
                Path::new(&left),
                Path::new(&right),
                Path::new(&receipt),
            )
        }
        (Some(flag), Some(directory), Some(proof), None, None)
            if flag == "--bitcoin-history-init" =>
        {
            bitcoin_history::create(Path::new(&directory), Path::new(&proof))
        }
        (Some(flag), Some(directory), Some(config), None, None)
            if flag == "--bitcoin-history-append" =>
        {
            bitcoin_history::append(Path::new(&directory), Path::new(&config))
        }
        (Some(flag), Some(directory), Some(config), None, None)
            if flag == "--bitcoin-history-replay" =>
        {
            bitcoin_history::replay(Path::new(&directory), Path::new(&config))
        }
        (Some(flag), Some(directory), Some(config), None, None)
            if flag == "--bitcoin-history-replay-receipt" =>
        {
            bitcoin_history::replay_receipt(Path::new(&directory), Path::new(&config))
        }
        (Some(flag), Some(directory), Some(config), Some(receipt), None)
            if flag == "--verify-bitcoin-history-replay-receipt" =>
        {
            bitcoin_history::verify_replay_receipt(
                Path::new(&directory),
                Path::new(&config),
                Path::new(&receipt),
            )
        }
        (Some(flag), Some(directory), Some(checkpoint), None, None)
            if flag == "--bitcoin-history-inspect" =>
        {
            bitcoin_history::inspect(Path::new(&directory), &checkpoint)
        }
        (Some(flag), Some(left), Some(right), Some(checkpoint), None)
            if flag == "--bitcoin-history-compare" =>
        {
            bitcoin_history::compare(Path::new(&left), Path::new(&right), &checkpoint)
        }
        (Some(flag), Some(directory), Some(checkpoint), digest, None)
            if flag == "--bitcoin-history-inspect-tail" =>
        {
            bitcoin_history::inspect_tail(Path::new(&directory), &checkpoint, digest.as_deref())
        }
        (Some(flag), Some(source), Some(destination), Some(checkpoint), Some(digest))
            if flag == "--bitcoin-history-recover-copy" && args.next().is_none() =>
        {
            bitcoin_history::recover_copy(
                Path::new(&source),
                Path::new(&destination),
                &checkpoint,
                &digest,
            )
        }
        (Some(path), None, None, None, None)
            if path != "--receipt"
                && path != "--verify-receipt"
                && path != "--check-handoff-receipt"
                && path != "--replay-handoff-receipt"
                && path != "--preflight-handoff"
                && path != "--record-handoff-selection"
                && path != "--inspect-handoff-selection"
                && path != "--check-handoff-submission"
                && path != "--check-handoff-inclusion"
                && path != "--check-handoff-settlement"
                && path != "--compare"
                && path != "--compare-captures"
                && path != "--nom-momentum-archive"
                && path != "--nom-momentum-archive-receipt"
                && path != "--verify-nom-momentum-archive-receipt"
                && path != "--capture-comparison-inventory"
                && path != "--capture-comparison-receipt"
                && path != "--verify-capture-comparison-receipt"
                && path != "--bitcoin-funding"
                && path != "--bitcoin-funding-proof"
                && path != "--bitcoin-regtest-observe"
                && path != "--bitcoin-regtest-replay"
                && path != "--bitcoin-compare"
                && path != "--bitcoin-receipt"
                && path != "--verify-bitcoin-receipt"
                && path != "--bitcoin-comparison-receipt"
                && path != "--verify-bitcoin-comparison-receipt"
                && path != "--bitcoin-history-init"
                && path != "--bitcoin-history-append"
                && path != "--bitcoin-history-inspect"
                && path != "--bitcoin-history-compare"
                && path != "--bitcoin-history-inspect-tail"
                && path != "--bitcoin-history-recover-copy"
                && path != "--bitcoin-history-replay"
                && path != "--bitcoin-history-replay-receipt"
                && path != "--verify-bitcoin-history-replay-receipt" =>
        {
            run(Path::new(&path), false).map(|evaluation| evaluation.report)
        }
        _ => Err("usage"),
    };
    match outcome {
        Ok(value) => match writeln!(io::stdout().lock(), "{value}") {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        },
        Err(code) => {
            let _ = writeln!(
                io::stderr().lock(),
                "{}",
                json!({"schema":schema, "code":code})
            );
            if code == "usage" {
                ExitCode::from(2)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

fn verify_receipt(config: &Path, path: &Path) -> Result<Value, &'static str> {
    let recorded = receipt::read(path)?;
    let replay = receipt::build(run(config, false)?);
    receipt::verify(&recorded, &replay)
}

fn check_handoff_receipt(
    config_path: &Path,
    receipt_path: &Path,
    required_tail: [u8; 32],
    replay: bool,
) -> Result<Value, &'static str> {
    let inputs =
        config::read::<Limits, config::Hex<32>>(config_path, "ptlc-nom-resolution-review-v1")?;
    let terms = PreparedTerms::new(&inputs.terms).map_err(|_| "terms")?;
    let journal = inputs.open_journal(&terms).map_err(config::journal_error)?;
    let tail = journal.checkpoint().map_err(config::journal_error)?;
    if tail != required_tail {
        return Err("journal_tail_mismatch");
    }
    let selected = journal
        .selected_handoff()
        .map_err(config::journal_error)?
        .ok_or("handoff_selection_unavailable")?;
    let receipt = receipt::read_canonical_nom(receipt_path)?;
    check_handoff_receipt_context(&inputs, &selected, &receipt)?;
    let (schema, status) = if replay {
        let historical = journal
            .before_selected_handoff(inputs.required_journal_checkpoint)
            .map_err(config::journal_error)?;
        let recomputed = receipt::build(evaluate(&inputs, &terms, Some(historical), false)?);
        receipt::verify(&receipt.bytes(), &recomputed)?;
        ("ptlc-nom-handoff-receipt-replay-v1", "replayed_match")
    } else {
        ("ptlc-nom-handoff-receipt-link-v1", "recorded_match")
    };
    Ok(json!({
        "schema":schema, "status":status,
        "journal_checkpoint":config::hex(&tail), "journal_phase":"handoff_outcome_unknown",
        "reviewed_checkpoint":config::hex(&selected.reviewed_checkpoint),
        "receipt_digest":config::hex(&receipt.digest), "original_sha256":config::hex(&selected.original_digest),
        "block_hash":config::hex(&selected.block_hash), "reviewed_head":receipt.document["payload"]["report"]["head"]["digest"],
        "action_permission":"none",
    }))
}

fn check_handoff_receipt_context(
    inputs: &config::Inputs<Limits, config::Hex<32>>,
    selected: &HandoffSelection,
    receipt: &receipt::Receipt,
) -> Result<(), &'static str> {
    if receipt.digest != selected.review_receipt_digest {
        return Err("handoff_receipt_digest_mismatch");
    }
    let payload = &receipt.document["payload"];
    let report = &payload["report"];
    let original = &report["retained_long_original"];
    let timing = &report["long_confirmation_after_verified_send"];
    let budget = inputs
        .policy
        .long_confirmation_after_short_seconds
        .ok_or("handoff_receipt_context")?
        .get();
    if payload["agreement_digest"] != config::hex(&inputs.terms.agreement_digest)
        || payload["chain_id"] != inputs.terms.chain_id
        || payload["capture_manifest"] != config::hex(&inputs.capture_manifest.0)
        || report["schema"] != "ptlc-nom-resolution-report-v1"
        || report["head"]["digest"] != config::hex(&inputs.policy.expected_head.0)
        || report["producer_selection"] != config::hex(&inputs.policy.producer_selection.0)
        || report["reference_time"] != inputs.policy.reference_time
        || report["maximum_age_seconds"] != inputs.policy.maximum_age_seconds
        || report["minimum_successors"] != inputs.policy.minimum_successors
        || report["long_confirmation_after_short"]["long_confirmation_seconds"] != budget
        || (!timing.is_null() && timing["long_confirmation_seconds"] != budget)
        || timing["short_confirmation_depth"]["minimum_successors"]
            != json!(inputs.policy.minimum_short_send_successors)
        || original["journal_checkpoint"] != config::hex(&selected.reviewed_checkpoint)
        || original["journal_phase"] != "long_original_retained"
        || original["original_sha256"] != config::hex(&selected.original_digest)
        || original["block_hash"] != config::hex(&selected.block_hash)
        || original["action_permission"] != "none"
    {
        return Err("handoff_receipt_context");
    }
    Ok(())
}
