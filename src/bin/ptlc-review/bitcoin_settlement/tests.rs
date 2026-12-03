use bitcoin::{BlockHash, Txid, Wtxid, hashes::Hash};
use ptlc_swap_engine::{bitcoin::{funding_spends::Spend, refund_context::Anchor}, payout::ConfirmedPayout,
    view::{AccountHeader, MomentumId}};

use super::*;

#[test]
fn cross_chain_settlement_requires_both_verified_placements_at_the_selected_depth() {
    let funding_block = Anchor { height: 1, block_hash: BlockHash::from_byte_array([1; 32]) };
    let bitcoin_tip = Anchor { height: 4, block_hash: BlockHash::from_byte_array([4; 32]) };
    let window = Window { anchor: funding_block, tip: bitcoin_tip, funding_height: 1, next_block_height: 5,
        tip_median_time_past: 123, header_bytes_sha256: [5; 32], regtest_work: None };
    let txid = Txid::from_byte_array([6; 32]);
    let wtxid = Wtxid::from_byte_array([7; 32]);
    let spend = Spend { txid, wtxid, block: BlockHash::from_byte_array([2; 32]), height: 2,
        transaction_index: 1, input_index: 0, before_funding: false };
    let placed = CompletionPlacement { status: "verified_in_selected_archive", spend: Some(spend) };
    let absent = CompletionPlacement { status: "claim_not_observed_in_archive", spend: None };
    let momentum = |height| MomentumId { height, hash: [height as u8; 32] };
    let checkpoint = Checkpoint { digest: [8; 32], snapshot: [9; 32], tip: momentum(105), relation_to_previous: None };
    let terms = CrossChainTerms { nom_chain_id: 1, nom_entry_id: [11; 32], nom_capture_sha256: [12; 32],
        claim_template_sha256: [13; 32], alice_pre_signature_sha256: [14; 32] };
    let account = |value: u8, height| AccountHeader { address: [value; 20], height, hash: [value; 32] };
    let payout = ConfirmedPayout { parent: account(21, 3), child: account(22, 2), included_at: momentum(102) };
    let received = Observation::RecipientInView { payout, receipt: account(23, 1), included_at: momentum(103) };
    let build = |placement: &CompletionPlacement, payout: Observation, before_expiry, policy| {
        let unlock = SelectedReview { progress: Progress::InView { included_at: momentum(101), confirming_timestamp: 1_002,
            before_expiry, payout }, contract_receive_sha256: Some([25; 32]), recipient_receive_sha256: Some([26; 32]) };
        report(policy, BitcoinEvidence { window, archive_sha256: [31; 32], placement },
            NomEvidence { checkpoint, unlock: &unlock, terms, adaptor_point: [32; 33] })
    };

    let both = Policy { minimum_bitcoin_successors: 2, minimum_nom_successors: 2 };
    let complete = build(&placed, received, true, both);
    assert_eq!(complete["status"], "conditions_met_in_selected_views");
    assert_eq!(complete["bitcoin"]["claim"]["wtxid"], wtxid.to_string());
    assert_eq!(complete["bitcoin"]["successors"], 2);
    assert_eq!(complete["nom"]["receive"]["recipient_receive_hash"], hex(&[23; 32]));
    assert_eq!(complete["nom"]["successors"], 2);
    assert_eq!(complete["binding"]["nom_entry_id"], hex(&terms.nom_entry_id));
    assert_eq!(complete["action_permission"], "none");
    assert_eq!(complete["cross_chain_clock_binding"], "not_established");
    assert_eq!(complete["finality"], "not_established");

    let zero = Policy { minimum_bitcoin_successors: 0, minimum_nom_successors: 0 };
    let missing_claim = build(&absent, received, true, zero);
    assert_eq!(missing_claim["status"], "conditions_not_met");
    assert_eq!(missing_claim["bitcoin"]["successors"], Value::Null);
    let payout_only = build(&placed, Observation::PayoutInView(payout), true, zero);
    assert_eq!(payout_only["status"], "conditions_not_met");
    assert_eq!(payout_only["nom"]["status"], "recipient_receive_not_established");
    assert_eq!(payout_only["nom"]["successors"], Value::Null);
    let not_before_expiry = build(&placed, received, false, zero);
    assert_eq!(not_before_expiry["status"], "conditions_not_met");
    assert_eq!(not_before_expiry["nom"]["status"], "unlock_not_before_expiry");
    let deeper = build(&placed, received, true, Policy { minimum_bitcoin_successors: 3, minimum_nom_successors: 3 });
    assert_eq!(deeper["status"], "conditions_not_met");
    assert_eq!(deeper["bitcoin"]["minimum_met"], false);
    assert_eq!(deeper["nom"]["minimum_met"], false);
}
