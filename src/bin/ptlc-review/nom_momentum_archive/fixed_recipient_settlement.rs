use ptlc_swap_engine::{
    PreparedTerms, RecoveryJournal,
    exchange::{
        LegEvidence, Progress,
        resolution::{self, ArchiveError, Evidence, LegResolution, Resolution},
    },
    funding,
    payout::CreditEvidence,
    view::{MomentumId, PinnedArchive},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::PathBuf;

use super::{
    Agreement, CheckedHandoffCapture, HandoffCapture, Hex, RecordedSettlement, config, hex,
    momentum,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FixedRecipientSettlement {
    agreement: Agreement,
    journal: PathBuf,
    journal_checkpoint: Hex<32>,
    short: LegCaptures,
    long: LegCaptures,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegCaptures {
    create: HandoffCapture,
    create_receive: HandoffCapture,
    unlock_receive: HandoffCapture,
    recipient_receive: HandoffCapture,
}

struct CheckedLeg {
    create: CheckedHandoffCapture,
    create_receive: CheckedHandoffCapture,
    unlock_receive: CheckedHandoffCapture,
    recipient_receive: CheckedHandoffCapture,
}

impl LegCaptures {
    fn read(&self) -> Result<CheckedLeg, &'static str> {
        Ok(CheckedLeg {
            create: self.create.read()?,
            create_receive: self.create_receive.read()?,
            unlock_receive: self.unlock_receive.read()?,
            recipient_receive: self.recipient_receive.read()?,
        })
    }
}

impl CheckedLeg {
    fn evidence(&self) -> Evidence<'_> {
        Evidence {
            unlock: LegEvidence {
                create: &self.create.bytes,
                create_receive: Some(&self.create_receive.bytes),
                unlock_receive: Some(&self.unlock_receive.bytes),
                recipient_receive: Some(&self.recipient_receive.bytes),
            },
            reclaim: None,
        }
    }

    fn report(&self, earlier: LegResolution, end: LegResolution) -> Result<Value, &'static str> {
        let (Resolution::Claimed(earlier_claim), Resolution::Claimed(claim)) =
            (earlier.resolution, end.resolution)
        else {
            return Err("settlement_unclaimed");
        };
        let Some(CreditEvidence::SignedReceiveOutsideView { receipt: pending }) =
            earlier.credit_evidence()
        else {
            return Err("settlement_earlier_credit");
        };
        let Some((recipient, recipient_momentum)) = claim.credit else {
            return Err("settlement_credit_missing");
        };
        if pending != recipient || earlier_claim.payout != claim.payout {
            return Err("settlement_credit_link");
        }
        let funding::Observation::AcceptedInView {
            send_included_at,
            receive,
            receive_included_at,
        } = end.unlock.funding
        else {
            return Err("settlement_funding");
        };
        let Progress::Payout {
            unlock_hash,
            unlock_included_at: Some(unlock_momentum),
            ..
        } = end.unlock.unlock
        else {
            return Err("settlement_unclaimed");
        };
        Ok(json!({
            "create": momentum(send_included_at),
            "create_receive": {"block_hash":hex(&receive.hash), "momentum":momentum(receive_included_at)},
            "unlock":{"block_hash":hex(&unlock_hash), "momentum":momentum(unlock_momentum)},
            "payout":{"parent_hash":hex(&claim.payout.parent.hash), "child_hash":hex(&claim.payout.child.hash),
                "momentum":momentum(claim.payout.included_at)},
            "recipient_receive":{"block_hash":hex(&recipient.hash), "momentum":momentum(recipient_momentum),
                "through_earlier":"signed_receive_outside_view"},
            "capture_sha256":{
                "create":hex(&self.create.sha256), "create_receive":hex(&self.create_receive.sha256),
                "unlock_receive":hex(&self.unlock_receive.sha256), "recipient_receive":hex(&self.recipient_receive.sha256),
            },
            "account_rpc_exchanges":{
                "create":self.create.exchange, "create_receive":self.create_receive.exchange,
                "unlock_receive":self.unlock_receive.exchange, "recipient_receive":self.recipient_receive.exchange,
            },
        }))
    }
}

impl FixedRecipientSettlement {
    pub(super) fn review_recorded(
        &self,
        archive: &PinnedArchive,
        chain_id: u64,
        earlier: MomentumId,
        end: MomentumId,
        recorded: &RecordedSettlement,
    ) -> Result<Value, &'static str> {
        if self.journal_checkpoint.0 != recorded.journal_checkpoint {
            return Err("handoff_settlement_journal_checkpoint");
        }
        let settled = self.review(archive, chain_id, earlier, end)?;
        check_recorded_outcome(&settled, recorded)?;
        Ok(settled)
    }

    pub(super) fn review(
        &self,
        archive: &PinnedArchive,
        chain_id: u64,
        earlier: MomentumId,
        end: MomentumId,
    ) -> Result<Value, &'static str> {
        let (terms, funding, assets) = self.agreement.terms_and_openings();
        if terms.chain_id != chain_id {
            return Err("settlement_chain");
        }
        let prepared = PreparedTerms::new(&terms).map_err(|_| "settlement_terms")?;
        let journal = RecoveryJournal::open_for_review_with_checkpoint(
            &self.journal,
            &prepared,
            Some(self.journal_checkpoint.0),
        )
        .map_err(config::journal_error)?;
        if journal.checkpoint().map_err(config::journal_error)? != self.journal_checkpoint.0 {
            return Err("settlement_journal_checkpoint");
        }
        let short = self.short.read()?;
        let long = self.long.read()?;
        let observe = |tip| {
            resolution::observe_archived(
                archive,
                tip,
                &journal,
                &funding,
                &assets,
                Some(short.evidence()),
                Some(long.evidence()),
            )
            .map_err(|error| match error {
                ArchiveError::Prefix(_) => "settlement_prefix",
                ArchiveError::Resolution(_) => "settlement_resolution",
            })
        };
        let before = observe(earlier)?;
        let after = observe(end)?;
        let missing = "settlement_leg_missing";
        Ok(json!({
            "scope":"fixed_recipient_historical_settlement",
            "journal_checkpoint":hex(&self.journal_checkpoint.0),
            "terms_binding":hex(&prepared.binding_digest()),
            "short":short.report(before.short.ok_or(missing)?, after.short.ok_or(missing)?)?,
            "long":long.report(before.long.ok_or(missing)?, after.long.ok_or(missing)?)?,
            "action_permission":"none",
        }))
    }
}

fn check_recorded_outcome(
    settled: &Value,
    recorded: &RecordedSettlement,
) -> Result<(), &'static str> {
    if settled["terms_binding"] != hex(&recorded.terms_binding) {
        return Err("handoff_settlement_terms_binding");
    }
    let short = &settled["short"]["unlock"];
    if recorded.short.included_at.height > recorded.reviewed_tip.height
        || short["block_hash"] != hex(&recorded.short.block_hash)
        || short["momentum"] != momentum(recorded.short.included_at)
    {
        return Err("handoff_settlement_short_confirmation");
    }
    let long = &settled["long"]["unlock"];
    if long["block_hash"] != hex(&recorded.long_block_hash) {
        return Err("handoff_settlement_long_block");
    }
    if !long["momentum"]["height"]
        .as_u64()
        .is_some_and(|height| height > recorded.reviewed_tip.height)
    {
        return Err("handoff_settlement_long_placement");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use ptlc_swap_engine::exchange::resolution::review::ShortSendConfirmation;

    use super::*;

    fn recorded_example() -> (RecordedSettlement, Value) {
        let recorded = RecordedSettlement {
            reviewed_tip: MomentumId {
                height: 11,
                hash: [1; 32],
            },
            journal_checkpoint: [2; 32],
            terms_binding: [3; 32],
            short: ShortSendConfirmation {
                block_hash: [4; 32],
                included_at: MomentumId {
                    height: 10,
                    hash: [5; 32],
                },
                timestamp: 900,
                expires_at: 910,
            },
            long_block_hash: [6; 32],
        };
        let report = json!({
            "terms_binding":hex(&recorded.terms_binding),
            "short":{"unlock":{"block_hash":hex(&recorded.short.block_hash), "momentum":momentum(recorded.short.included_at)}},
            "long":{"unlock":{"block_hash":hex(&recorded.long_block_hash),
                "momentum":momentum(MomentumId { height: 12, hash: [7; 32] })}},
        });
        (recorded, report)
    }

    #[test]
    fn recorded_settlement_binds_both_unlocks_and_the_reviewed_short_position() {
        let (recorded, report) = recorded_example();
        assert_eq!(check_recorded_outcome(&report, &recorded), Ok(()));
        let mut other_short = report.clone();
        other_short["short"]["unlock"]["momentum"]["hash"] = json!(hex(&[8; 32]));
        assert_eq!(
            check_recorded_outcome(&other_short, &recorded),
            Err("handoff_settlement_short_confirmation")
        );
        let mut other_long = report;
        other_long["long"]["unlock"]["block_hash"] = json!(hex(&[9; 32]));
        assert_eq!(
            check_recorded_outcome(&other_long, &recorded),
            Err("handoff_settlement_long_block")
        );
    }

    #[test]
    fn recorded_settlement_requires_the_prepared_terms_and_a_later_long_inclusion() {
        let (recorded, report) = recorded_example();
        let mut other_terms = report.clone();
        other_terms["terms_binding"] = json!(hex(&[8; 32]));
        assert_eq!(
            check_recorded_outcome(&other_terms, &recorded),
            Err("handoff_settlement_terms_binding")
        );
        let mut early = report;
        early["long"]["unlock"]["momentum"] = momentum(recorded.reviewed_tip);
        assert_eq!(
            check_recorded_outcome(&early, &recorded),
            Err("handoff_settlement_long_placement")
        );
    }
}
