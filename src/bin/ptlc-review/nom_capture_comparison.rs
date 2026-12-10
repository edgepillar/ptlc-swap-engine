use std::{collections::BTreeSet, path::Path};

use ptlc_swap_engine::{
    Error as JournalError, HandoffSelection, PreparedTerms, ReviewJournal,
    archive::{ExchangeArchive, FileFingerprint},
    exchange::{
        CaptureArchive, CaptureError, Progress, RetainedResolution,
        resolution::{
            LegResolution, Resolution, SignedReceivePlacement,
            review::{
                CaptureComparison, CaptureHandoffTiming, CaptureReviewOptions, CaptureSelection,
                CaptureTimingPolicy, CaptureTimingReview, Depth, EarlyLongWindow,
                HandoffOutcomePlacement, HandoffOutcomeReconciliation, HandoffOutcomeRelation,
                PriorTransferPlacement, RetainedHandoffOutcome, RetainedShortAdmission,
                ShortAdmissionKind,
            },
        },
    },
    view::{AccountMembership, Leg},
    view_history::{Error as HistoryError, ReviewHistory, ViewHistory},
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    config::{self, Hex, hex},
    handoff_preflight::selection_report,
    observation_report::{journal_phase, membership_status, momentum, relation},
    receipt::{self, NOM_CAPTURE_COMPARISON, Receipt},
    report,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    producer_selection: Hex<32>,
    expected_head: Hex<32>,
    previous_journal_checkpoint: Option<Hex<32>>,
    #[serde(default)]
    include_short_admission: bool,
    #[serde(default)]
    include_credit_evidence: bool,
    #[serde(default)]
    include_prior_receive_placement: bool,
    handoff_timing: Option<CaptureTimingPolicy>,
    minimum_short_send_successors: Option<u64>,
    retained_short_rejection: Option<Hex<32>>,
    recorded_handoff: Option<RecordedHandoffPins>,
    retained_handoff_outcome: Option<Hex<32>>,
    #[serde(default)]
    reconcile_retained_handoff_outcome: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordedHandoffPins {
    reviewed_checkpoint: Hex<32>,
    original_digest: Hex<32>,
    block_hash: Hex<32>,
    review_receipt_digest: Hex<32>,
}

impl RecordedHandoffPins {
    fn select(&self, journal: &ReviewJournal<'_>) -> Result<HandoffSelection, &'static str> {
        let recorded = journal
            .selected_handoff()
            .map_err(config::journal_error)?
            .ok_or("handoff_selection_unavailable")?;
        let expected = HandoffSelection {
            reviewed_checkpoint: self.reviewed_checkpoint.0,
            original_digest: self.original_digest.0,
            block_hash: self.block_hash.0,
            review_receipt_digest: self.review_receipt_digest.0,
        };
        if recorded != expected {
            return Err("handoff_selection_mismatch");
        }
        Ok(recorded)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifests {
    previous: Hex<32>,
    current: Hex<32>,
}

pub(super) fn issue_receipt(path: &Path) -> Result<Value, &'static str> {
    Ok(build_receipt(path)?.document)
}

pub(super) fn verify_receipt(path: &Path, receipt_path: &Path) -> Result<Value, &'static str> {
    let recorded = NOM_CAPTURE_COMPARISON.read(receipt_path)?;
    receipt::verify(&recorded, &build_receipt(path)?)
}

fn build_receipt(path: &Path) -> Result<Receipt, &'static str> {
    NOM_CAPTURE_COMPARISON.issue_bounded(json!({"report":compare(path)?}))
}

pub(super) fn compare(path: &Path) -> Result<Value, &'static str> {
    evaluate(path, false)
}

pub(super) fn inventory(path: &Path) -> Result<Value, &'static str> {
    evaluate(path, true)
}

fn evaluate(path: &Path, include_inventory: bool) -> Result<Value, &'static str> {
    let inputs = config::read::<Policy, Manifests>(path, "ptlc-nom-capture-comparison-v1")?;
    let required_journal = inputs
        .required_journal_checkpoint
        .ok_or("required_journal_checkpoint")?;
    let terms = PreparedTerms::new(&inputs.terms).map_err(|_| "terms")?;
    let producers = inputs.producer_pins(inputs.policy.producer_selection.0)?;
    let journal = inputs.open_journal(&terms).map_err(config::journal_error)?;
    if journal.checkpoint().map_err(config::journal_error)? != required_journal {
        return Err("journal_tail_mismatch");
    }
    let handoff = inputs
        .policy
        .recorded_handoff
        .as_ref()
        .map(|pins| pins.select(&journal))
        .transpose()?;
    let retained_handoff = inputs
        .policy
        .retained_handoff_outcome
        .map(|digest| digest.0);
    if retained_handoff.is_some() && handoff.is_none() {
        return Err("recorded_handoff_required");
    }
    if inputs.policy.reconcile_retained_handoff_outcome && retained_handoff.is_none() {
        return Err("retained_handoff_outcome_required");
    }
    let directories = &inputs.directories;
    let history = ViewHistory::open_pinned_for_review(
        &directories.view_history,
        inputs.anchor,
        producers,
        None,
    )
    .map_err(|_| "view_history")?;
    let captures = CaptureArchive::open(&directories.captures).map_err(|_| "capture_archive")?;
    let rpc = ExchangeArchive::open(&directories.rpc).map_err(|_| "rpc_archive")?;
    let selection = CaptureSelection {
        previous_manifest: inputs.capture_manifest.previous.0,
        current_manifest: inputs.capture_manifest.current.0,
        expected_head: inputs.policy.expected_head.0,
    };
    let previous_journal = inputs
        .policy
        .previous_journal_checkpoint
        .map(|value| value.0);
    let options = CaptureReviewOptions {
        previous_journal_checkpoint: previous_journal,
        include_short_admission: inputs.policy.include_short_admission,
    };
    let timing = inputs.policy.handoff_timing;
    let rejection_manifest = inputs
        .policy
        .retained_short_rejection
        .map(|manifest| manifest.0);
    if rejection_manifest.is_some() && timing.is_none() {
        return Err("retained_short_rejection");
    }
    let minimum_short_send_successors = inputs.policy.minimum_short_send_successors;
    if minimum_short_send_successors.is_some() && timing.is_none() {
        return Err("handoff_timing_required");
    }
    let timing_review = timing.map(|policy| CaptureTimingReview {
        policy,
        retained_short_rejection: rejection_manifest,
    });
    let compared = captures
        .compare_resolution_captures_with_timing_review(
            &rpc,
            &journal,
            &history,
            selection,
            options,
            timing_review,
            &inputs.funding,
            &inputs.assets,
        )
        .map_err(|error| match error {
            CaptureError::Journal(JournalError::JournalCheckpointMissing) => {
                "previous_journal_checkpoint"
            }
            _ => report::error(error),
        })?;
    let phase = journal.status().map_err(config::journal_error)?;
    let mut result = json!({
        "schema":"ptlc-nom-capture-comparison-report-v1",
        "chain_id":inputs.anchor.chain_id,
        "source_id":hex(&inputs.anchor.source_id),
        "producer_selection":hex(&inputs.policy.producer_selection.0),
        "terms_binding":hex(&terms.binding_digest()),
        "journal_checkpoint":hex(&required_journal),
        "journal_phase":journal_phase(phase),
        "current_relation_to_previous":relation(compared.branch.relation),
        "common_tip":momentum(compared.branch.common_tip),
        "previous":capture(&compared.previous),
        "current":capture(&compared.current),
        "previous_transfers_in_current":{
            "short":compared.previous_short_in_current.map(placement),
            "long":compared.previous_long_in_current.map(placement),
        },
        "canonicality":"not_established",
        "finality":"not_established",
        "action_permission":"none",
    });
    let recorded = compared.previous.capture_journal_checkpoint;
    if let Some(checkpoint) = recorded.or(previous_journal) {
        result["previous_journal"] = json!({
            "checkpoint":hex(&checkpoint),
            "phase":journal_phase(compared.previous_journal_phase),
            "selection":if recorded.is_some() { "manifest_checkpoint" } else { "caller_selected_prefix" },
        });
    }
    if options.include_short_admission {
        result["short_admission"] = compared.short_admission.map_or_else(
            || json!({"status":"not_admitted","action_permission":"none"}),
            short_admission,
        );
    }
    if let (Some(policy), Some((previous, current))) = (timing, compared.handoff_timing) {
        result["handoff_timing"] = json!({
            "reference_time":policy.reference_time.get(),
            "maximum_age_seconds":policy.maximum_age_seconds,
            "long_confirmation_seconds":policy.long_confirmation_seconds.get(),
            "previous":handoff_timing(previous),
            "current":handoff_timing(current),
            "action_permission":"none",
        });
        if let Some(minimum) = minimum_short_send_successors {
            result["handoff_timing"]["previous"]["short_confirmation_depth"] =
                short_confirmation_depth(previous, &compared.previous, minimum)?;
            result["handoff_timing"]["current"]["short_confirmation_depth"] =
                short_confirmation_depth(current, &compared.current, minimum)?;
        }
        if let Some(prior) = compared.previous_short_rejection {
            result["handoff_timing"]["previous_short_rejection"] = report::short_rejection(prior);
        }
        if let Some(retained) = compared.retained_short_rejection {
            result["handoff_timing"]["retained_short_rejection"] = json!({
                "capture_manifest":hex(&retained.capture_manifest),
                "checkpoint":hex(&retained.checkpoint.digest),
                "snapshot":hex(&retained.checkpoint.snapshot),
                "journal_checkpoint":hex(&retained.journal_checkpoint),
                "previous":report::short_rejection(retained.previous),
                "current":report::short_rejection(retained.current),
            });
        }
    }
    if inputs.policy.include_credit_evidence {
        result["credit_evidence"] = report::credit_evidence(
            &compared.previous.observation,
            &compared.current.observation,
        );
    }
    if inputs.policy.include_prior_receive_placement {
        let (_, current_view) = history
            .checked_view(&compared.current.checkpoint.digest)
            .map_err(|_| "view_history")?;
        let selected = |leg: Option<LegResolution>| {
            let Some(leg) = leg else {
                return Ok(None);
            };
            leg.signed_receive_placement(&current_view)
                .map(|evidence| evidence.map(signed_receive_placement))
                .map_err(|_| "prior_receive_membership")
        };
        let previous = &compared.previous.observation;
        result["previous_receive_placement_in_current"] = json!({
            "short":selected(previous.short)?,
            "long":selected(previous.long)?,
            "action_permission":"none",
        });
    }
    if let Some(handoff) = handoff {
        if compared.current.capture_journal_checkpoint != Some(required_journal) {
            return Err("current_capture_journal_checkpoint_required");
        }
        result["recorded_handoff"] =
            compare_recorded_handoff(handoff, &compared, &history, &journal)?;
        if let Some(digest) = retained_handoff {
            let retained = captures
                .replay_earlier_handoff_outcome(
                    &rpc,
                    &journal,
                    &history,
                    &digest,
                    &compared.previous.checkpoint.digest,
                    &compared.current.checkpoint.digest,
                    &inputs.funding,
                    &inputs.assets,
                )
                .map_err(|error| match error {
                    CaptureError::History(HistoryError::CheckpointOrder) => {
                        "retained_handoff_outcome_order"
                    }
                    other => report::error(other),
                })?;
            result["recorded_handoff"]["retained_outcome"] = retained_outcome(handoff, &retained)?;
            if inputs.policy.reconcile_retained_handoff_outcome {
                let reconcile = |placement, captured| {
                    retained
                        .reconcile(placement, captured)
                        .map(outcome_reconciliation)
                        .map_err(|error| report::error(CaptureError::ResolutionReview(error)))
                };
                result["recorded_handoff"]["outcome_reconciliation"] = json!({
                    "previous":reconcile(retained.previous, compared.previous.observation.long)?,
                    "current":reconcile(retained.current, compared.current.observation.long)?,
                    "action_permission":"none",
                });
            }
        }
    }
    if !include_inventory {
        return Ok(result);
    }

    let reference = NOM_CAPTURE_COMPARISON.issue_bounded(json!({"report":result}))?;
    let journal_file = journal.fingerprint().map_err(config::journal_error)?;
    let files = history.fingerprints().map_err(|_| "view_history")?;
    let (previous, previous_receipts) = captures
        .resolution_files(&journal, &selection.previous_manifest)
        .map_err(report::error)?;
    let (current, current_receipts) = captures
        .resolution_files(&journal, &selection.current_manifest)
        .map_err(report::error)?;
    let mut manifests = json!({"previous":fingerprint(previous),"current":fingerprint(current)});
    let mut selected: BTreeSet<_> = previous_receipts
        .into_iter()
        .chain(current_receipts)
        .collect();
    if let Some(retained) = compared.retained_short_rejection {
        let (file, receipts) = captures
            .resolution_files(&journal, &retained.capture_manifest)
            .map_err(report::error)?;
        manifests["retained_short_rejection"] = fingerprint(file);
        selected.extend(receipts);
    }
    if let Some(digest) = retained_handoff {
        let (file, receipts) = captures
            .resolution_files(&journal, &digest)
            .map_err(report::error)?;
        manifests["retained_handoff_outcome"] = fingerprint(file);
        selected.extend(receipts);
    }
    let exchanges = selected
        .into_iter()
        .map(|receipt| {
            let file = rpc.fingerprint(&receipt).map_err(|_| "rpc_archive")?;
            Ok::<_, &'static str>(json!({"receipt_digest":hex(&receipt),"file":fingerprint(file)}))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({
        "schema":"ptlc-nom-capture-comparison-inventory-v1",
        "comparison_receipt_digest":hex(&reference.digest),
        "journal":{"checkpoint":hex(&required_journal),"file":fingerprint(journal_file)},
        "view_history":{
            "head":hex(&selection.expected_head),
            "log":fingerprint(files.log),
            "snapshots":files.snapshots.into_iter().map(fingerprint).collect::<Vec<_>>(),
        },
        "capture_manifests":manifests,
        "rpc_exchanges":exchanges,
        "action_permission":"none",
    }))
}

fn compare_recorded_handoff(
    selection: HandoffSelection,
    compared: &CaptureComparison,
    history: &ReviewHistory,
    journal: &ReviewJournal<'_>,
) -> Result<Value, &'static str> {
    let membership = history
        .reconcile_retained_send(
            &compared.previous.checkpoint.digest,
            &compared.current.checkpoint.digest,
            journal,
            Leg::Long,
        )
        .map_err(|_| "long_membership")?;
    let old = compared.previous.observation.long;
    let previous = report::handoff_observation(selection.block_hash, membership.before, old)?;
    let current = report::handoff_observation(
        selection.block_hash,
        membership.after,
        compared.current.observation.long,
    )?;
    let mut contract_receive = None;
    let mut signed_credit = None;
    let mut payout = None;
    if let Some(leg) = old {
        let (_, current_view) = history
            .checked_view(&compared.current.checkpoint.digest)
            .map_err(|_| "view_history")?;
        contract_receive = leg.unlock_receive_placement(&current_view).map_err(|_| "prior_receive_membership")?
            .map(|(header, membership)| json!({"block_hash":hex(&header.hash), "placement":membership_status(membership)}));
        if matches!(leg.resolution, Resolution::Claimed(_)) {
            payout = compared.previous_long_in_current.map(placement);
            signed_credit = leg
                .signed_receive_placement(&current_view)
                .map_err(|_| "prior_receive_membership")?
                .map(signed_receive_placement);
        }
    }
    let previous_confirmation_retained = match membership.before {
        AccountMembership::Included { .. } => Some(membership.before == membership.after),
        _ => None,
    };
    Ok(json!({
        "scope":"selected_momentum_windows", "selection":selection_report(&selection),
        "previous":previous, "current":current, "previous_send_confirmation_retained":previous_confirmation_retained,
        "previous_contract_receive_in_current":contract_receive, "previous_payout_in_current":payout,
        "previous_signed_credit_in_current":signed_credit, "account_pool_frontier":"not_established",
        "transport_outcome":"not_established", "finality":"not_established", "action_permission":"none",
    }))
}

fn retained_outcome(
    selection: HandoffSelection,
    retained: &RetainedHandoffOutcome,
) -> Result<Value, &'static str> {
    let source = &retained.source;
    let journal_checkpoint = source
        .capture_journal_checkpoint
        .ok_or("retained_handoff_outcome")?;
    let confirming = AccountMembership::Included {
        momentum: retained.send_included_at,
    };
    let placement = |value: HandoffOutcomePlacement| {
        json!({
            "send":membership_status(value.send), "same_send_confirmation":value.send == confirming,
            "contract_receive":membership_status(value.contract_receive),
            "payout_child":value.payout_child.map(membership_status),
            "signed_recipient_receive":value.signed_recipient_receive.map(membership_status),
        })
    };
    Ok(json!({
        "capture_manifest":hex(&source.digest), "checkpoint":hex(&source.checkpoint.digest),
        "snapshot":hex(&source.checkpoint.snapshot), "journal_checkpoint":hex(&journal_checkpoint),
        "source":report::handoff_observation(selection.block_hash, confirming, source.observation.long)?,
        "previous_placement":placement(retained.previous), "current_placement":placement(retained.current),
        "action_permission":"none",
    }))
}

fn outcome_reconciliation(value: HandoffOutcomeReconciliation) -> Value {
    let relation = match value.relation {
        HandoffOutcomeRelation::NotEstablished => "not_established",
        HandoffOutcomeRelation::RetainedContextOnly => "retained_context_only",
        HandoffOutcomeRelation::CapturedOutcomeOnly => "captured_outcome_only",
        HandoffOutcomeRelation::SameUnlockOutcome => "same_unlock_outcome",
        HandoffOutcomeRelation::ConflictingOutcomes => "conflicting_outcomes",
    };
    json!({
        "relation":relation, "retained_context_supported":value.retained_context_supported,
        "captured_unlock_outcome":value.captured_unlock_outcome, "captured_reclaim":value.captured_reclaim,
    })
}

fn fingerprint(value: FileFingerprint) -> Value {
    json!({"sha256":hex(&value.sha256),"bytes":value.bytes})
}

fn handoff_timing(value: CaptureHandoffTiming) -> Value {
    json!({
        "tip_timestamp":value.tip_timestamp,
        "age_seconds":value.age_seconds,
        "freshness":if value.window.is_some() { "within_age_bound" } else { "stale_tip" },
        "assessment":value.window.map(report::short_send_evidence),
    })
}

fn short_confirmation_depth(
    value: CaptureHandoffTiming,
    capture: &RetainedResolution,
    minimum: u64,
) -> Result<Value, &'static str> {
    let confirmed = match value.window {
        Some(EarlyLongWindow::Confirmed {
            short_block_hash,
            short_included_at,
            ..
        }) => Some((short_block_hash, short_included_at)),
        Some(EarlyLongWindow::ShortSendExpired) => {
            // The timing result already verified this send and momentum against this view.
            let Some(Progress::Payout {
                unlock_hash,
                unlock_included_at: Some(included_at),
                ..
            }) = capture.observation.short.map(|leg| leg.unlock.unlock)
            else {
                return Err("short_send_depth_view");
            };
            Some((unlock_hash, included_at))
        }
        _ => None,
    };
    let Some((block_hash, included_at)) = confirmed else {
        return Ok(report::short_send_depth(minimum, Depth::Unobserved));
    };
    let tip = capture.checkpoint.tip;
    let successors = tip
        .height
        .checked_sub(included_at.height)
        .ok_or("short_send_depth_view")?;
    if successors == 0 && tip != included_at {
        return Err("short_send_depth_view");
    }
    let depth = if successors >= minimum {
        Depth::Reached {
            included_at,
            successors,
        }
    } else {
        Depth::Below {
            included_at,
            successors,
        }
    };
    let mut result = report::short_send_depth(minimum, depth);
    result["short_block_hash"] = json!(hex(&block_hash));
    Ok(result)
}

fn short_admission(value: RetainedShortAdmission) -> Value {
    let kind = match value.kind {
        ShortAdmissionKind::Original => "original",
        ShortAdmissionKind::RpcBody => "rpc_body",
    };
    json!({
        "status":"retained",
        "kind":kind,
        "recorded_receipt_digest":hex(&value.recorded_receipt),
        "block_hash":hex(&value.block_hash),
        "previously_admitted":value.previously_admitted,
        "previous_placement":membership_status(value.previous_placement),
        "current_placement":membership_status(value.current_placement),
        "acknowledgment":{
            "momentum":momentum(value.acknowledgment),
            "in_previous_view":value.acknowledgment_in_previous,
            "in_current_view":value.acknowledgment_in_current,
        },
        "action_permission":"none",
    })
}

fn capture(retained: &RetainedResolution) -> Value {
    let checkpoint = retained.checkpoint;
    let mut result = json!({
        "capture_manifest":hex(&retained.digest),
        "checkpoint":hex(&checkpoint.digest),
        "snapshot":hex(&checkpoint.snapshot),
        "tip":momentum(checkpoint.tip),
        "short":retained.observation.short.map(leg),
        "long":retained.observation.long.map(leg),
    });
    if let Some(checkpoint) = retained.capture_journal_checkpoint {
        result["capture_journal_checkpoint"] = json!(hex(&checkpoint));
    }
    result
}

fn leg(leg: LegResolution) -> Value {
    let transfer = match leg.resolution {
        Resolution::Claimed(transfer) | Resolution::Reclaimed(transfer) => Some(json!({
            "payout":{
                "parent_hash":hex(&transfer.payout.parent.hash),
                "child_hash":hex(&transfer.payout.child.hash),
                "included_at":momentum(transfer.payout.included_at),
            },
            "credit":transfer.credit.map(|(header, included_at)| json!({
                "block_hash":hex(&header.hash),
                "included_at":momentum(included_at),
            })),
        })),
        Resolution::Unresolved => None,
    };
    json!({"funding":report::funding_status(leg.unlock.funding), "resolution":report::resolution(leg), "transfer":transfer})
}

fn placement(value: PriorTransferPlacement) -> Value {
    json!({
        "payout_parent":membership_status(value.payout_parent),
        "payout_child":membership_status(value.payout_child),
        "credit":value.credit.map(membership_status),
    })
}

fn signed_receive_placement(value: SignedReceivePlacement) -> Value {
    json!({"block_hash":hex(&value.receipt.hash), "placement":membership_status(value.membership)})
}

#[cfg(test)]
mod tests {
    use super::*;
    use ptlc_swap_engine::{
        exchange::{LegObservation, resolution::Observation},
        funding, payout,
        view::{AccountHeader, MomentumId},
        view_history::Checkpoint,
    };

    #[test]
    fn retained_handoff_outcome_receipt_binds_the_source_and_both_placements() {
        let selected = HandoffSelection {
            reviewed_checkpoint: [1; 32],
            original_digest: [2; 32],
            block_hash: [3; 32],
            review_receipt_digest: [4; 32],
        };
        let send_at = MomentumId {
            height: 5,
            hash: [5; 32],
        };
        let receive_at = MomentumId {
            height: 6,
            hash: [6; 32],
        };
        let receive = AccountHeader {
            height: 7,
            hash: [7; 32],
            address: [8; 20],
        };
        let old = LegResolution {
            unlock: LegObservation {
                funding: funding::Observation::AwaitingReceive {
                    send_included_at: send_at,
                },
                unlock: Progress::Payout {
                    unlock_hash: selected.block_hash,
                    unlock_included_at: Some(send_at),
                    observation: payout::Observation::MethodErrorInView {
                        parent: receive,
                        included_at: receive_at,
                    },
                },
            },
            reclaim: None,
            resolution: Resolution::Unresolved,
        };
        let retained = RetainedResolution {
            digest: [9; 32],
            capture_journal_checkpoint: Some([10; 32]),
            checkpoint: Checkpoint {
                digest: [11; 32],
                snapshot: [12; 32],
                tip: receive_at,
                relation_to_previous: None,
            },
            observation: Observation {
                tip: receive_at,
                short: None,
                long: Some(old),
                funding_sequence: None,
            },
        };
        let previous = HandoffOutcomePlacement {
            send: AccountMembership::Included { momentum: send_at },
            contract_receive: AccountMembership::Included {
                momentum: receive_at,
            },
            payout_child: None,
            signed_recipient_receive: None,
        };
        let mut outcome = RetainedHandoffOutcome {
            source: retained,
            send_included_at: send_at,
            previous,
            current: HandoffOutcomePlacement {
                send: AccountMembership::Included {
                    momentum: MomentumId {
                        hash: [13; 32],
                        ..send_at
                    },
                },
                contract_receive: AccountMembership::Unobserved,
                ..previous
            },
        };
        let proof = retained_outcome(selected, &outcome).unwrap();
        assert_eq!(
            proof["source"]["contract_receive"]["status"],
            "method_error_in_view"
        );
        assert_eq!(
            proof["source"]["contract_receive"]["block_hash"],
            hex(&receive.hash)
        );
        assert_eq!(proof["previous_placement"]["same_send_confirmation"], true);
        assert_eq!(proof["current_placement"]["same_send_confirmation"], false);
        assert_eq!(
            proof["current_placement"]["contract_receive"]["status"],
            "outside_selected_view"
        );
        assert_eq!(proof["action_permission"], "none");
        let issued = NOM_CAPTURE_COMPARISON
            .issue_bounded(json!({"retained_outcome":proof}))
            .unwrap();
        outcome.source.digest = [14; 32];
        let changed = retained_outcome(selected, &outcome).unwrap();
        let replay = NOM_CAPTURE_COMPARISON
            .issue_bounded(json!({"retained_outcome":changed}))
            .unwrap();
        assert_ne!(issued.digest, replay.digest);
        let before =
            outcome_reconciliation(outcome.reconcile(outcome.previous, Some(old)).unwrap());
        let after = outcome_reconciliation(outcome.reconcile(outcome.current, None).unwrap());
        assert_eq!(
            before,
            json!({"retained_context_supported":true, "captured_unlock_outcome":true,
            "captured_reclaim":false, "relation":"same_unlock_outcome"})
        );
        assert_eq!(
            after,
            json!({"retained_context_supported":false, "captured_unlock_outcome":false,
            "captured_reclaim":false, "relation":"not_established"})
        );
        let with_reconciliation = NOM_CAPTURE_COMPARISON.issue_bounded(json!({
            "retained_outcome":changed, "outcome_reconciliation":{"previous":before,"current":after},
        })).unwrap();
        assert_ne!(with_reconciliation.digest, replay.digest);
    }

    #[test]
    fn short_depth_uses_each_capture_tip_and_preserves_expired_confirmation() {
        let old_momentum = MomentumId {
            height: 10,
            hash: [1; 32],
        };
        let new_momentum = MomentumId {
            height: 11,
            hash: [2; 32],
        };
        let old_tip = MomentumId {
            height: 12,
            hash: [3; 32],
        };
        let new_tip = MomentumId {
            height: 12,
            hash: [4; 32],
        };
        let block = [5; 32];
        let capture = |tip, short| RetainedResolution {
            digest: [6; 32],
            checkpoint: Checkpoint {
                digest: [7; 32],
                snapshot: [8; 32],
                tip,
                relation_to_previous: None,
            },
            capture_journal_checkpoint: None,
            observation: Observation {
                tip,
                short,
                long: None,
                funding_sequence: None,
            },
        };
        let timing = |window| CaptureHandoffTiming {
            tip_timestamp: 110,
            age_seconds: 0,
            window,
        };
        let confirmed = |short_included_at| {
            timing(Some(EarlyLongWindow::Confirmed {
                short_block_hash: block,
                short_included_at,
                short_send_timestamp: 109,
                long_confirmation: funding::ConfirmationWindow {
                    bound: 115,
                    expires_at: 120,
                },
            }))
        };
        let previous =
            short_confirmation_depth(confirmed(old_momentum), &capture(old_tip, None), 2).unwrap();
        assert_eq!(
            previous["observation"],
            json!({
                "status":"threshold_reached", "included_at":momentum(old_momentum), "successors":2,
            })
        );
        let current =
            short_confirmation_depth(confirmed(new_momentum), &capture(new_tip, None), 2).unwrap();
        assert_eq!(
            current["observation"],
            json!({
                "status":"below_threshold", "included_at":momentum(new_momentum), "successors":1,
            })
        );
        assert_eq!(current["short_block_hash"], hex(&block));

        let short = LegResolution {
            unlock: LegObservation {
                funding: funding::Observation::AcceptedInView {
                    send_included_at: old_momentum,
                    receive_included_at: old_momentum,
                    receive: AccountHeader {
                        height: 2,
                        address: [9; 20],
                        hash: [10; 32],
                    },
                },
                unlock: Progress::Payout {
                    unlock_hash: block,
                    unlock_included_at: Some(new_momentum),
                    observation: payout::Observation::AwaitingContractReceive,
                },
            },
            reclaim: None,
            resolution: Resolution::Unresolved,
        };
        let observed = capture(new_tip, Some(short));
        let expired = timing(Some(EarlyLongWindow::ShortSendExpired));
        assert_eq!(
            short_confirmation_depth(expired, &observed, 2).unwrap(),
            current
        );
        for window in [
            None,
            Some(EarlyLongWindow::AwaitingShortSend),
            Some(EarlyLongWindow::ShortReceiveRejected),
        ] {
            assert_eq!(
                short_confirmation_depth(timing(window), &observed, 0).unwrap(),
                report::short_send_depth(0, Depth::Unobserved)
            );
        }
        assert_eq!(
            short_confirmation_depth(confirmed(old_tip), &observed, 0),
            Err("short_send_depth_view")
        );
        assert_eq!(
            short_confirmation_depth(confirmed(new_tip), &capture(new_momentum, None), 0),
            Err("short_send_depth_view")
        );
    }
}
