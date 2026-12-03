//! Combine already checked Bitcoin claim and NoM payout observations.

use ptlc_swap_engine::{
    bitcoin::{funding_spends::Spend, nom_point_lock::unlock::{Progress, SelectedReview}, refund_context::Window},
    payout::Observation,
    view::MomentumId,
    view_history::{AnchorPin, Checkpoint},
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{bitcoin_funding::{CompletionPlacement, CrossChainTerms}, config::hex, observation_report::momentum};

pub(super) use comparison::compare;

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Policy {
    minimum_bitcoin_successors: u32,
    minimum_nom_successors: u64,
}

pub(super) struct BitcoinEvidence<'a> {
    pub window: Window,
    pub archive_sha256: [u8; 32],
    pub placement: &'a CompletionPlacement,
}

pub(super) struct NomEvidence<'a> {
    pub anchor: AnchorPin,
    pub producer_selection: [u8; 32],
    pub checkpoint: Checkpoint,
    pub unlock: &'a SelectedReview,
    pub terms: CrossChainTerms,
    pub adaptor_point: [u8; 33],
}

pub(super) struct Review {
    policy: Policy,
    terms: CrossChainTerms,
    adaptor_point: [u8; 33],
    bitcoin: BitcoinReview,
    nom: NomReview,
}

struct BitcoinReview {
    window: Window,
    archive_sha256: [u8; 32],
    status: &'static str,
    claim: Option<Spend>,
    successors: Option<u32>,
}

struct NomReview {
    anchor: AnchorPin,
    producer_selection: [u8; 32],
    checkpoint: Checkpoint,
    status: &'static str,
    receive: Option<ReceivePlacement>,
    successors: Option<u64>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct ReceivePlacement {
    payout_hash: [u8; 32],
    receipt_hash: [u8; 32],
    included_at: MomentumId,
}

pub(super) fn review(policy: Policy, bitcoin: BitcoinEvidence<'_>, nom: NomEvidence<'_>) -> Review {
    let bitcoin_successors = bitcoin.placement.spend.and_then(|spend| bitcoin.window.tip.height.checked_sub(spend.height));
    let (nom_status, nom_receive) = match nom.unlock.progress {
        Progress::InView { before_expiry: true, payout: Observation::RecipientInView { payout, receipt, included_at }, .. } => {
            let observed = ReceivePlacement { payout_hash: payout.child.hash, receipt_hash: receipt.hash, included_at };
            ("recipient_receive_in_view", Some(observed))
        }
        Progress::FundingNotEstablished => ("funding_not_established", None),
        Progress::SendOutsideView => ("unlock_outside_view", None),
        Progress::InView { before_expiry: false, .. } => ("unlock_not_before_expiry", None),
        Progress::InView { payout: Observation::MethodErrorInView { .. }, .. } => ("method_error_in_view", None),
        Progress::InView { payout: Observation::PayoutInView(_) | Observation::RecipientOutsideView { .. }, .. } =>
            ("recipient_receive_not_established", None),
        Progress::InView { .. } => ("contract_receive_not_established", None),
    };
    let nom_successors = nom_receive.and_then(|receive| nom.checkpoint.tip.height.checked_sub(receive.included_at.height));
    Review {
        policy, terms: nom.terms, adaptor_point: nom.adaptor_point,
        bitcoin: BitcoinReview { window: bitcoin.window, archive_sha256: bitcoin.archive_sha256,
            status: bitcoin.placement.status, claim: bitcoin.placement.spend, successors: bitcoin_successors },
        nom: NomReview { anchor: nom.anchor, producer_selection: nom.producer_selection, checkpoint: nom.checkpoint,
            status: nom_status, receive: nom_receive, successors: nom_successors },
    }
}

impl Review {
    fn bitcoin_depth_met(&self) -> bool {
        self.bitcoin.successors.is_some_and(|depth| depth >= self.policy.minimum_bitcoin_successors)
    }

    fn nom_depth_met(&self) -> bool {
        self.nom.successors.is_some_and(|depth| depth >= self.policy.minimum_nom_successors)
    }

    fn conditions_met(&self) -> bool {
        self.bitcoin_depth_met() && self.nom_depth_met()
    }

    fn binding(&self) -> Value {
        json!({"nom_chain_id":self.terms.nom_chain_id,"nom_entry_id":hex(&self.terms.nom_entry_id),
            "nom_create_sha256":hex(&self.terms.nom_capture_sha256),"claim_template_sha256":hex(&self.terms.claim_template_sha256),
            "alice_pre_signature_sha256":hex(&self.terms.alice_pre_signature_sha256),"adaptor_point":hex(&self.adaptor_point)})
    }

    fn bitcoin_side(&self) -> Value {
        let bitcoin = &self.bitcoin;
        let claim = bitcoin.claim.map(|spend| json!({
            "block_hash":spend.block.to_string(),"height":spend.height,"txid":spend.txid.to_string(),"wtxid":spend.wtxid.to_string(),
        }));
        json!({"status":bitcoin.status,"claim":claim,"archive_sha256":hex(&bitcoin.archive_sha256),
            "headers_sha256":hex(&bitcoin.window.header_bytes_sha256),"successors":bitcoin.successors,
            "minimum_successors":self.policy.minimum_bitcoin_successors,"minimum_met":self.bitcoin_depth_met()})
    }

    fn nom_side(&self) -> Value {
        let nom = &self.nom;
        let receive = nom.receive.map(|receive| json!({"payout_hash":hex(&receive.payout_hash),
            "recipient_receive_hash":hex(&receive.receipt_hash),"included_at":momentum(receive.included_at)}));
        json!({"status":nom.status,"receive":receive,"checkpoint":hex(&nom.checkpoint.digest),
            "snapshot":hex(&nom.checkpoint.snapshot),"tip":momentum(nom.checkpoint.tip),"successors":nom.successors,
            "minimum_successors":self.policy.minimum_nom_successors,"minimum_met":self.nom_depth_met()})
    }

    pub(super) fn report(&self) -> Value {
        json!({
            "scope":"caller_selected_bitcoin_regtest_and_nom_views",
            "status":if self.conditions_met() { "conditions_met_in_selected_views" } else { "conditions_not_met" },
            "binding":self.binding(),"bitcoin":self.bitcoin_side(),"nom":self.nom_side(),
            "cross_chain_clock_binding":"not_established","canonicality":"not_established","finality":"not_established",
            "action_permission":"none",
        })
    }
}

mod comparison;

#[cfg(test)]
mod tests;
