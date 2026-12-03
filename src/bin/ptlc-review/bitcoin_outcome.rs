//! Classify verified placements, including asymmetric outcomes, in two selected views.

use ptlc_swap_engine::{
    bitcoin::{funding_spends::Spend, nom_point_lock::{reclaim, unlock}, refund_context::{RefundClock, Window}},
    payout::Observation,
    reclaim::Progress as ReclaimProgress,
    view::MomentumId,
    view_history::{AnchorPin, Checkpoint},
};
use serde_json::{Value, json};

use super::{
    bitcoin_funding::{CompletionPlacement, CrossChainTerms, inclusion_clock_report},
    bitcoin_settlement::Policy,
    config::hex,
    observation_report::momentum,
};

pub(super) struct BitcoinEvidence<'a> {
    pub window: Window,
    pub archive_sha256: [u8; 32],
    pub archive_status: &'static str,
    pub claim: Option<&'a CompletionPlacement>,
    pub refund: Option<(Spend, RefundClock)>,
}

pub(super) struct NomEvidence<'a> {
    pub anchor: AnchorPin,
    pub checkpoint: Checkpoint,
    pub producer_selection: [u8; 32],
    pub unlock: Option<&'a unlock::SelectedReview>,
    pub reclaim: Option<&'a reclaim::SelectedReview>,
    pub terms: CrossChainTerms,
    pub adaptor_point: [u8; 33],
}

#[derive(Clone, Copy)]
enum Outcome {
    Claim,
    Refund,
}

impl Outcome {
    fn name(self) -> &'static str {
        match self {
            Self::Claim => "claim",
            Self::Refund => "refund",
        }
    }
}

fn select<T>(claim: Option<T>, refund: Option<T>) -> Result<Option<(Outcome, T)>, &'static str> {
    match (claim, refund) {
        (Some(_), Some(_)) => Err("bitcoin_cross_chain_outcome_conflicting_placements"),
        (Some(claim), None) => Ok(Some((Outcome::Claim, claim))),
        (None, Some(refund)) => Ok(Some((Outcome::Refund, refund))),
        (None, None) => Ok(None),
    }
}

fn nom_receive(observation: Observation) -> Option<(MomentumId, Value)> {
    let Observation::RecipientInView { payout, receipt, included_at } = observation else { return None };
    Some((included_at, json!({"send_hash":hex(&payout.child.hash),"receive_hash":hex(&receipt.hash),
        "included_at":momentum(included_at)})))
}

pub(super) fn report(policy: Policy, bitcoin: BitcoinEvidence<'_>, nom: NomEvidence<'_>) -> Result<Value, &'static str> {
    let claim = bitcoin.claim.and_then(|placement| placement.spend).map(|spend| (spend, None));
    let bitcoin_outcome = select(claim, bitcoin.refund.map(|(spend, clock)| (spend, Some(clock))))?;
    let bitcoin_depth = bitcoin_outcome.and_then(|(_, (spend, _))| bitcoin.window.tip.height.checked_sub(spend.height));
    let bitcoin_met = bitcoin_depth.is_some_and(|depth| depth >= policy.minimum_bitcoin_successors);
    let bitcoin_placement = bitcoin_outcome.map(|(_, (spend, clock))| json!({
        "block_hash":spend.block.to_string(),"height":spend.height,"txid":spend.txid.to_string(),"wtxid":spend.wtxid.to_string(),
        "transaction_index":spend.transaction_index,"input_index":spend.input_index,
        "refund_inclusion_clock":clock.map(inclusion_clock_report),
    }));

    let claim_credit = match nom.unlock.map(|view| view.progress) {
        Some(unlock::Progress::InView { before_expiry: true, payout, .. }) => nom_receive(payout),
        _ => None,
    };
    let refund_credit = match nom.reclaim.map(|view| view.progress) {
        Some(ReclaimProgress::InView { refund, .. }) => nom_receive(refund),
        _ => None,
    };
    let nom_outcome = select(claim_credit, refund_credit)?;
    let nom_depth = nom_outcome.as_ref().and_then(|(_, (included_at, _))| nom.checkpoint.tip.height.checked_sub(included_at.height));
    let nom_met = nom_depth.is_some_and(|depth| depth >= policy.minimum_nom_successors);
    let bitcoin_kind = bitcoin_outcome.map(|(kind, _)| kind);
    let nom_kind = nom_outcome.as_ref().map(|(kind, _)| *kind);
    let pattern = match (bitcoin_kind, nom_kind) {
        (Some(Outcome::Claim), Some(Outcome::Claim)) => "both_claims",
        (Some(Outcome::Refund), Some(Outcome::Refund)) => "both_refunds",
        (Some(Outcome::Claim), Some(Outcome::Refund)) => "bitcoin_claim_nom_refund",
        (Some(Outcome::Refund), Some(Outcome::Claim)) => "bitcoin_refund_nom_claim",
        (Some(_), None) => "bitcoin_placement_only",
        (None, Some(_)) => "nom_placement_only",
        (None, None) => "neither_placement_established",
    };
    Ok(json!({
        "scope":"caller_selected_bitcoin_regtest_and_nom_views",
        "observed_pattern":pattern,"paired_depth_met":bitcoin_met && nom_met,
        "binding":nom.terms.binding_report(&nom.adaptor_point),
        "bitcoin":{"outcome":bitcoin_kind.map(Outcome::name),"placement":bitcoin_placement,
            "archive_status":bitcoin.archive_status,"archive_sha256":hex(&bitcoin.archive_sha256),
            "headers_sha256":hex(&bitcoin.window.header_bytes_sha256),
            "claim_completion_status":bitcoin.claim.map(|placement| placement.status),
            "successors":bitcoin_depth,"minimum_successors":policy.minimum_bitcoin_successors,"minimum_met":bitcoin_met},
        "nom":{"outcome":nom_kind.map(Outcome::name),"placement":nom_outcome.map(|(_, (_, placement))| placement),
            "checkpoint":hex(&nom.checkpoint.digest),"snapshot":hex(&nom.checkpoint.snapshot),"tip":momentum(nom.checkpoint.tip),
            "source_id":hex(&nom.anchor.source_id),"anchor":momentum(nom.anchor.anchor),"producer_selection":hex(&nom.producer_selection),
            "unlock_reviewed":nom.unlock.is_some(),"reclaim_reviewed":nom.reclaim.is_some(),
            "successors":nom_depth,"minimum_successors":policy.minimum_nom_successors,"minimum_met":nom_met},
        "cross_chain_clock_binding":"not_established","canonicality":"not_established","finality":"not_established",
        "action_permission":"none",
    }))
}

#[cfg(test)]
mod tests;
