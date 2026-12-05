use ptlc_swap_engine::{
    PreparedTerms, RecoveryJournal,
    exchange::{LegEvidence, Progress, resolution::{self, ArchiveError, Evidence, LegResolution, Resolution}},
    funding,
    payout::CreditEvidence,
    view::{MomentumId, PinnedArchive},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::PathBuf;

use super::{Agreement, CheckedHandoffCapture, HandoffCapture, Hex, config, hex, momentum};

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
            send_included_at, receive, receive_included_at,
        } = end.unlock.funding
        else {
            return Err("settlement_funding");
        };
        let Progress::Payout { unlock_hash, unlock_included_at: Some(unlock_momentum), .. } =
            end.unlock.unlock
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
    pub(super) fn review(
        &self, archive: &PinnedArchive, chain_id: u64, earlier: MomentumId, end: MomentumId,
    ) -> Result<Value, &'static str> {
        let (terms, funding, assets) = self.agreement.terms_and_openings();
        if terms.chain_id != chain_id {
            return Err("settlement_chain");
        }
        let prepared = PreparedTerms::new(&terms).map_err(|_| "settlement_terms")?;
        let journal = RecoveryJournal::open_for_review_with_checkpoint(
            &self.journal, &prepared, Some(self.journal_checkpoint.0),
        ).map_err(config::journal_error)?;
        if journal.checkpoint().map_err(config::journal_error)? != self.journal_checkpoint.0 {
            return Err("settlement_journal_checkpoint");
        }
        let short = self.short.read()?;
        let long = self.long.read()?;
        let observe = |tip| resolution::observe_archived(
            archive, tip, &journal, &funding, &assets, Some(short.evidence()), Some(long.evidence()),
        ).map_err(|error| match error {
            ArchiveError::Prefix(_) => "settlement_prefix",
            ArchiveError::Resolution(_) => "settlement_resolution",
        });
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
