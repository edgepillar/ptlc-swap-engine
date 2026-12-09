//! Recheck a pre-handoff receipt against separately selected review pins.

use std::{num::NonZeroU64, path::Path};

use ptlc_swap_engine::{
    Error, HandoffInspection, HandoffSelection, PreparedTerms, RecoveryJournal,
    exchange::resolution::review::ShortSendConfirmation, view_history::ViewHistory,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    Limits, check_handoff_receipt_context,
    config::{self, Hex, InputError, Inputs, Momentum, hex},
    evaluate, nom_momentum_archive,
    observation_report::journal_phase,
    receipt, report,
};

mod submission;

#[derive(Clone, Copy)]
pub(super) enum Mode<'a> {
    Check,
    Record,
    Inspect,
    Submission(&'a Path),
    Inclusion(&'a Path),
    Settlement(&'a Path),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pins {
    schema: String,
    receipt_digest: Hex<32>,
    journal_checkpoint: Hex<32>,
    terms_binding: Hex<32>,
    capture_manifest: Hex<32>,
    view_head: Hex<32>,
    producer_selection: Hex<32>,
    reference_time: NonZeroU64,
    maximum_age_seconds: u64,
    minimum_successors: u64,
    minimum_short_send_successors: u64,
    long_confirmation_seconds: NonZeroU64,
    record_reference_time: Option<NonZeroU64>,
    short_confirmation: Option<ShortConfirmationPin>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ShortConfirmationPin {
    short_block_hash: Hex<32>,
    short_included_at: Momentum,
    short_send_timestamp: NonZeroU64,
}

impl ShortConfirmationPin {
    fn confirmation(&self, expires_at: u64) -> ShortSendConfirmation {
        ShortSendConfirmation {
            block_hash: self.short_block_hash.0,
            included_at: self.short_included_at.into(),
            timestamp: self.short_send_timestamp.get(),
            expires_at,
        }
    }

    fn check(&self, draft: &Value, short_expires_at: u64) -> Result<Value, &'static str> {
        let confirmation = self.confirmation(short_expires_at);
        let selected = report::short_send_confirmation(Some(confirmation));
        if confirmation.timestamp >= short_expires_at
            || draft["long_confirmation_after_verified_send"]["short_confirmation"] != selected
        {
            return Err("handoff_short_confirmation_mismatch");
        }
        Ok(selected)
    }
}

impl Pins {
    fn read(path: &Path) -> Result<Self, &'static str> {
        let bytes = config::read_bounded(path, 4096).map_err(|error| match error {
            InputError::Read => "preflight_pins_read",
            InputError::Size => "preflight_pins_size",
        })?;
        let pins: Self = serde_json::from_slice(&bytes).map_err(|_| "preflight_pins_format")?;
        if pins.schema != "ptlc-nom-handoff-preflight-pins-v1" {
            return Err("preflight_pins_schema");
        }
        Ok(pins)
    }

    fn check_config(
        &self,
        inputs: &Inputs<Limits, Hex<32>>,
        terms: &PreparedTerms,
    ) -> Result<HandoffSelection, &'static str> {
        let policy = &inputs.policy;
        let original = policy
            .retained_long_original
            .as_ref()
            .ok_or("handoff_candidate_required")?;
        if !original.include_handoff_candidate {
            return Err("handoff_candidate_required");
        }
        if original.journal_checkpoint.0 != self.journal_checkpoint.0
            || terms.binding_digest() != self.terms_binding.0
            || inputs.capture_manifest.0 != self.capture_manifest.0
            || policy.expected_head.0 != self.view_head.0
            || policy.producer_selection.0 != self.producer_selection.0
            || policy.reference_time != self.reference_time.get()
            || policy.maximum_age_seconds != self.maximum_age_seconds
            || policy.minimum_successors != self.minimum_successors
            || policy.minimum_short_send_successors != Some(self.minimum_short_send_successors)
            || policy.long_confirmation_after_short_seconds != Some(self.long_confirmation_seconds)
        {
            return Err("preflight_pins_mismatch");
        }
        Ok(HandoffSelection {
            reviewed_checkpoint: self.journal_checkpoint.0,
            original_digest: original.original_sha256.0,
            block_hash: original.block_hash.0,
            review_receipt_digest: self.receipt_digest.0,
        })
    }

    fn record_timing(
        &self,
        record_time: NonZeroU64,
        report: &Value,
        long_expires_at: u64,
    ) -> Result<Value, &'static str> {
        let record_time = record_time.get();
        if record_time < self.reference_time.get() {
            return Err("handoff_record_time_precedes_review");
        }
        let tip = report["tip_timestamp"]
            .as_u64()
            .ok_or("handoff_record_tip_time_missing")?;
        let age = record_time
            .checked_sub(tip)
            .ok_or("handoff_record_tip_in_future")?;
        if age > self.maximum_age_seconds {
            return Err("handoff_record_view_stale");
        }
        let bound = record_time
            .checked_add(self.long_confirmation_seconds.get())
            .ok_or("handoff_record_timing_overflow")?;
        if bound >= long_expires_at {
            return Err("handoff_record_long_window_closed");
        }
        Ok(json!({"reference_time":record_time, "tip_age_seconds":age,
            "long_confirmation_bound":bound, "long_expires_at":long_expires_at}))
    }
}

pub(super) fn run(
    config_path: &Path,
    receipt_path: &Path,
    pins_path: &Path,
    mode: Mode<'_>,
) -> Result<Value, &'static str> {
    let pins = Pins::read(pins_path)?;
    let recording = match mode {
        Mode::Record => Some((
            pins.record_reference_time
                .ok_or("handoff_record_time_required")?,
            pins.short_confirmation
                .as_ref()
                .ok_or("handoff_record_short_confirmation_required")?,
        )),
        _ => None,
    };
    let inputs = config::read::<Limits, Hex<32>>(config_path, "ptlc-nom-resolution-review-v1")?;
    let terms = PreparedTerms::new(&inputs.terms).map_err(|_| "terms")?;
    let expected = pins.check_config(&inputs, &terms)?;
    let saved = receipt::read_canonical_nom(receipt_path)?;
    if saved.digest != pins.receipt_digest.0 {
        return Err("preflight_receipt_digest_mismatch");
    }
    if matches!(
        mode,
        Mode::Inspect | Mode::Submission(_) | Mode::Inclusion(_) | Mode::Settlement(_)
    ) {
        check_handoff_receipt_context(&inputs, &expected, &saved)?;
        let confirmation = pins
            .short_confirmation
            .as_ref()
            .map(|pin| {
                pin.check(
                    &saved.document["payload"]["report"],
                    inputs.funding.short.expires_at,
                )
            })
            .transpose()?;
        let mut inspected = inspect_selection(&inputs, &terms, &pins, expected)?;
        if let Some(checked) = confirmation {
            inspected["short_confirmation"] = checked;
        }
        if let Mode::Submission(path) = mode {
            if inspected["status"] != "recorded_match" {
                return Err("handoff_submission_record_required");
            }
            return submission::check(
                path,
                inputs.terms.chain_id,
                &expected,
                &inspected["verified_prefix"]["checkpoint"],
            );
        }
        if let Mode::Inclusion(path) | Mode::Settlement(path) = mode {
            let settlement = matches!(mode, Mode::Settlement(_));
            if inspected["status"] != "recorded_match" {
                return Err(if settlement {
                    "handoff_settlement_record_required"
                } else {
                    "handoff_inclusion_record_required"
                });
            }
            let reviewed_tip: Momentum =
                serde_json::from_value(saved.document["payload"]["report"]["head"]["tip"].clone())
                    .map_err(|_| "handoff_inclusion_reviewed_tip")?;
            let producers = inputs.producer_pins(pins.producer_selection.0)?;
            let checkpoint = &inspected["verified_prefix"]["checkpoint"];
            let mut outcome = if settlement {
                let journal_checkpoint = checkpoint
                    .as_str()
                    .and_then(Hex::<32>::parse)
                    .ok_or("handoff_settlement_journal_checkpoint")?;
                let short = pins
                    .short_confirmation
                    .as_ref()
                    .ok_or("handoff_settlement_short_confirmation_required")?
                    .confirmation(inputs.funding.short.expires_at);
                nom_momentum_archive::check_handoff_settlement(
                    path,
                    &producers,
                    &nom_momentum_archive::RecordedSettlement {
                        reviewed_tip: reviewed_tip.into(),
                        journal_checkpoint: journal_checkpoint.0,
                        terms_binding: pins.terms_binding.0,
                        short,
                        long_block_hash: expected.block_hash,
                    },
                )?
            } else {
                nom_momentum_archive::check_handoff_inclusion(
                    path,
                    reviewed_tip.into(),
                    &producers,
                    expected.block_hash,
                )?
            };
            outcome["journal_checkpoint"] = checkpoint.clone();
            outcome["review_receipt_digest"] = json!(hex(&expected.review_receipt_digest));
            return Ok(outcome);
        }
        return Ok(inspected);
    }
    let replayed = receipt::build(evaluate(&inputs, &terms, None, false)?);
    receipt::verify(&saved.bytes(), &replayed)?;
    let report = &replayed.document["payload"]["report"];
    let (mut preflight, selection) = result(&report["retained_long_original"], &pins)?;
    if let Some((record_time, expected_confirmation)) = recording {
        let selection = selection.ok_or("handoff_preflight_not_ready")?;
        let confirmation = expected_confirmation.check(report, inputs.funding.short.expires_at)?;
        return record_selection(
            &inputs,
            &terms,
            &pins,
            report,
            selection,
            record_time,
            confirmation,
        );
    }
    if selection.is_some()
        && let Some(expected_confirmation) = pins.short_confirmation.as_ref()
    {
        preflight["short_confirmation"] =
            expected_confirmation.check(report, inputs.funding.short.expires_at)?;
    }
    if selection.is_some()
        && let Some(time) = pins.record_reference_time
    {
        preflight["record_timing"] =
            pins.record_timing(time, report, inputs.funding.long.expires_at)?;
    }
    Ok(preflight)
}

fn inspect_selection(
    inputs: &Inputs<Limits, Hex<32>>,
    terms: &PreparedTerms,
    pins: &Pins,
    selection: HandoffSelection,
) -> Result<Value, &'static str> {
    inputs.producer_pins(pins.producer_selection.0)?;
    let (inspection, state) = RecoveryJournal::inspect_selected_handoff(
        &inputs.directories.journal,
        terms,
        inputs.required_journal_checkpoint,
        selection,
    )
    .map_err(|error| match error {
        Error::Observation | Error::OutOfOrder | Error::DifferentOriginal => {
            "handoff_selection_mismatch"
        }
        other => config::journal_error(other),
    })?;
    let status = match state {
        HandoffInspection::RecordAbsent => "record_absent",
        HandoffInspection::RecordedMatch => "recorded_match",
        HandoffInspection::IncompleteTail => "incomplete_tail",
    };
    Ok(json!({
        "schema":"ptlc-nom-handoff-selection-inspection-v1", "status":status,
        "scope":"local_recovery_journal", "reviewed_head":hex(&pins.view_head.0),
        "expected_selection":selection_report(&selection),
        "verified_prefix":{"checkpoint":hex(&inspection.verified_checkpoint),
            "phase":journal_phase(inspection.verified_phase), "bytes":inspection.verified_bytes},
        "journal_sha256":hex(&inspection.journal_sha256), "trailing_bytes":inspection.trailing_bytes,
        "transport_outcome":"not_established", "action_permission":"none",
    }))
}

fn record_selection(
    inputs: &Inputs<Limits, Hex<32>>,
    terms: &PreparedTerms,
    pins: &Pins,
    report: &Value,
    selection: HandoffSelection,
    record_time: NonZeroU64,
    confirmation: Value,
) -> Result<Value, &'static str> {
    let producers = inputs.producer_pins(pins.producer_selection.0)?;
    let mut journal = RecoveryJournal::open_with_checkpoint(
        &inputs.directories.journal,
        terms,
        Some(selection.reviewed_checkpoint),
    )
    .map_err(config::journal_error)?;
    let history = ViewHistory::open_pinned_for_review(
        &inputs.directories.view_history,
        inputs.anchor,
        producers,
        Some(pins.view_head.0),
    )
    .map_err(|_| "view_history")?;
    let timing = pins.record_timing(record_time, report, inputs.funding.long.expires_at)?;
    let checkpoint = journal
        .record_selected_handoff(
            selection,
            &history,
            pins.view_head.0,
            pins.producer_selection.0,
        )
        .map_err(|error| match error {
            Error::Observation | Error::OutOfOrder | Error::DifferentOriginal => {
                "handoff_selection_changed"
            }
            _ => "handoff_record_state_unconfirmed",
        })?;
    Ok(json!({
        "schema":"ptlc-nom-handoff-selection-record-v1", "status":"handoff_outcome_unknown",
        "scope":"selected_momentum_view", "view_head":hex(&pins.view_head.0),
        "journal_checkpoint":hex(&checkpoint), "selection":selection_report(&selection),
        "record_timing":timing, "short_confirmation":confirmation,
        "account_pool_frontier":"not_established", "action_permission":"none",
    }))
}

pub(super) fn selection_report(selection: &HandoffSelection) -> Value {
    json!({
        "reviewed_checkpoint":hex(&selection.reviewed_checkpoint), "original_digest":hex(&selection.original_digest),
        "block_hash":hex(&selection.block_hash), "review_receipt_digest":hex(&selection.review_receipt_digest),
    })
}

fn result(
    original: &Value,
    pins: &Pins,
) -> Result<(Value, Option<HandoffSelection>), &'static str> {
    let checks = &original["handoff_checks"];
    let candidate = &checks["selected_view_candidate"];
    let status = candidate["status"]
        .as_str()
        .ok_or("handoff_candidate_required")?;
    let mut blockers = candidate["blockers"]
        .as_array()
        .ok_or("handoff_candidate_required")?
        .clone();
    let signed_entry = [
        "current_entry",
        "funding_write",
        "reclaim_policy",
        "deadline",
    ]
    .iter()
    .all(|name| checks["entry"][*name]["status"] == "observed");
    let selection = match status {
        "checks_passed_in_selected_view" if signed_entry => Some(HandoffSelection {
            reviewed_checkpoint: pins.journal_checkpoint.0,
            original_digest: original["original_sha256"]
                .as_str()
                .and_then(Hex::<32>::parse)
                .ok_or("handoff_candidate_required")?
                .0,
            block_hash: original["block_hash"]
                .as_str()
                .and_then(Hex::<32>::parse)
                .ok_or("handoff_candidate_required")?
                .0,
            review_receipt_digest: pins.receipt_digest.0,
        }),
        "checks_passed_in_selected_view" => {
            blockers.push(json!({"status":"missing", "reason":"signed_entry_evidence_required"}));
            None
        }
        "incomplete" | "conflict" | "handoff_outcome_unknown" => None,
        _ => return Err("handoff_candidate_required"),
    };
    let status = if status == "checks_passed_in_selected_view" && selection.is_none() {
        "incomplete"
    } else {
        status
    };
    let report = json!({
        "schema":"ptlc-nom-handoff-preflight-v1", "status":status, "blockers":blockers,
        "scope":"selected_momentum_view",
        "receipt_digest":hex(&pins.receipt_digest.0), "view_head":hex(&pins.view_head.0),
        "journal_checkpoint":hex(&pins.journal_checkpoint.0), "reference_time":pins.reference_time.get(),
        "terms_binding":hex(&pins.terms_binding.0), "capture_manifest":hex(&pins.capture_manifest.0),
        "producer_selection":hex(&pins.producer_selection.0),
        "selection":selection.as_ref().map(selection_report), "account_pool_frontier":"not_established", "action_permission":"none",
    });
    Ok((report, selection))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pins() -> Pins {
        Pins {
            schema: "ptlc-nom-handoff-preflight-pins-v1".to_owned(),
            receipt_digest: Hex([1; 32]),
            journal_checkpoint: Hex([2; 32]),
            terms_binding: Hex([3; 32]),
            capture_manifest: Hex([4; 32]),
            view_head: Hex([5; 32]),
            producer_selection: Hex([6; 32]),
            reference_time: NonZeroU64::MIN,
            maximum_age_seconds: 2,
            minimum_successors: 3,
            minimum_short_send_successors: 4,
            long_confirmation_seconds: NonZeroU64::MIN,
            record_reference_time: None,
            short_confirmation: None,
        }
    }

    #[test]
    fn preflight_only_emits_selection_for_observed_signed_entry_checks() {
        let pins = pins();
        let mut review = json!({
            "original_sha256":hex(&[7; 32]), "block_hash":hex(&[8; 32]),
            "handoff_checks":{"selected_view_candidate":{"status":"checks_passed_in_selected_view", "blockers":[]}},
        });
        let (missing, selection) = result(&review, &pins).unwrap();
        assert_eq!(missing["status"], "incomplete");
        assert_eq!(
            missing["blockers"][0]["reason"],
            "signed_entry_evidence_required"
        );
        assert!(missing["selection"].is_null());
        assert!(selection.is_none());

        review["handoff_checks"]["entry"] = json!({
            "current_entry":{"status":"observed"}, "funding_write":{"status":"observed"},
            "reclaim_policy":{"status":"observed"}, "deadline":{"status":"observed"},
        });
        let (ready, selection) = result(&review, &pins).unwrap();
        assert_eq!(ready["status"], "checks_passed_in_selected_view");
        assert_eq!(
            ready["selection"],
            json!({
                "reviewed_checkpoint":hex(&[2; 32]), "review_receipt_digest":hex(&[1; 32]),
                "original_digest":hex(&[7; 32]), "block_hash":hex(&[8; 32]),
            })
        );
        assert_eq!(ready["action_permission"], "none");
        assert_eq!(selection.unwrap().original_digest, [7; 32]);
        review["handoff_checks"]["selected_view_candidate"]["status"] =
            json!("handoff_outcome_unknown");
        assert!(result(&review, &pins).unwrap().1.is_none());
    }

    #[test]
    fn recording_time_rechecks_view_age_and_strict_long_expiry() {
        let mut pins = pins();
        pins.reference_time = NonZeroU64::new(101).unwrap();
        pins.maximum_age_seconds = 8;
        pins.long_confirmation_seconds = NonZeroU64::new(2).unwrap();
        let report = json!({"tip_timestamp":100});

        let time = |seconds| NonZeroU64::new(seconds).unwrap();
        assert_eq!(
            pins.record_timing(time(108), &report, 111),
            Ok(json!({
                "reference_time":108, "tip_age_seconds":8, "long_confirmation_bound":110, "long_expires_at":111,
            }))
        );
        assert_eq!(
            pins.record_timing(time(108), &report, 110),
            Err("handoff_record_long_window_closed")
        );
        assert_eq!(
            pins.record_timing(time(109), &report, 120),
            Err("handoff_record_view_stale")
        );
        assert_eq!(
            pins.record_timing(time(100), &report, 120),
            Err("handoff_record_time_precedes_review")
        );
        assert_eq!(
            pins.record_timing(time(u64::MAX), &json!({"tip_timestamp":u64::MAX}), u64::MAX),
            Err("handoff_record_timing_overflow")
        );
    }

    #[test]
    fn short_confirmation_pin_checks_the_exact_send_momentum_and_timestamp() {
        let input = json!({"short_block_hash":hex(&[7; 32]),
            "short_included_at":{"height":12,"hash":hex(&[8; 32])},"short_send_timestamp":105});
        let pin: ShortConfirmationPin = serde_json::from_value(input.clone()).unwrap();
        let mut confirmed = input;
        confirmed["short_expires_at"] = json!(106);
        let valid = |confirmation| json!({"long_confirmation_after_verified_send":{"short_confirmation":confirmation}});
        assert_eq!(
            pin.check(&valid(confirmed.clone()), 106).unwrap(),
            confirmed
        );

        for (field, different) in [
            ("short_block_hash", json!(hex(&[9; 32]))),
            (
                "short_included_at",
                json!({"height":12,"hash":hex(&[9; 32])}),
            ),
            ("short_send_timestamp", json!(104)),
        ] {
            let mut changed = confirmed.clone();
            changed[field] = different;
            assert_eq!(
                pin.check(&valid(changed), 106),
                Err("handoff_short_confirmation_mismatch")
            );
        }
        assert_eq!(
            pin.check(&valid(Value::Null), 106),
            Err("handoff_short_confirmation_mismatch")
        );
        confirmed["short_expires_at"] = json!(105);
        assert_eq!(
            pin.check(&valid(confirmed), 105),
            Err("handoff_short_confirmation_mismatch")
        );
    }
}
