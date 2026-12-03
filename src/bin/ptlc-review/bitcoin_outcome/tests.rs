use bitcoin::{BlockHash, Txid, Wtxid, hashes::Hash};
use ptlc_swap_engine::{
    bitcoin::{RefundLocktime, refund_context::Anchor}, payout::ConfirmedPayout, view::AccountHeader,
};

use super::*;

#[test]
fn outcome_matrix_preserves_asymmetric_placements_and_uncertainty() {
    let at = |height| MomentumId { height, hash: [height as u8; 32] };
    let account = |byte: u8, height| AccountHeader { address: [byte; 20], height, hash: [byte; 32] };
    let anchor = AnchorPin { source_id: [7; 32], chain_id: 1, anchor: at(100) };
    let checkpoint = Checkpoint { digest: [8; 32], snapshot: [9; 32], tip: at(106), relation_to_previous: None };
    let terms = CrossChainTerms { nom_chain_id: 1, nom_entry_id: [10; 32], nom_capture_sha256: [11; 32],
        claim_template_sha256: [12; 32], alice_pre_signature_sha256: [13; 32] };
    let window = Window { anchor: Anchor { height: 1, block_hash: BlockHash::from_byte_array([1; 32]) },
        tip: Anchor { height: 5, block_hash: BlockHash::from_byte_array([5; 32]) }, funding_height: 1, next_block_height: 6,
        tip_median_time_past: 500, header_bytes_sha256: [14; 32], regtest_work: None };
    let spend = Spend { txid: Txid::from_byte_array([15; 32]), wtxid: Wtxid::from_byte_array([16; 32]),
        block: BlockHash::from_byte_array([3; 32]), height: 3, transaction_index: 1, input_index: 0, before_funding: false };
    let claim = CompletionPlacement { status: "verified_in_selected_archive", spend: Some(spend) };
    let wrong_nonce = CompletionPlacement { status: "different_nonce", spend: None };
    let refund = (spend, RefundClock { locktime: RefundLocktime::BlockHeight(2), next_block_clock: 3 });
    let payout = ConfirmedPayout { parent: account(21, 3), child: account(22, 2), included_at: at(103) };
    let claim_credit = Observation::RecipientInView { payout, receipt: account(23, 3), included_at: at(104) };
    let refund_credit = Observation::RecipientInView { payout, receipt: account(24, 4), included_at: at(105) };
    let unlocked = unlock::Progress::InView { included_at: at(102), confirming_timestamp: 500, before_expiry: true, payout: claim_credit };
    let reclaimed = ReclaimProgress::InView { send_included_at: at(102), refund: refund_credit };
    let build = |policy, claim, refund, unlock_progress: Option<unlock::Progress>, reclaim_progress: Option<ReclaimProgress>| {
        let unlock = unlock_progress.map(|progress| unlock::SelectedReview { progress,
            contract_receive_sha256: Some([25; 32]), recipient_receive_sha256: Some([26; 32]) });
        let reclaim = reclaim_progress.map(|progress| reclaim::SelectedReview { progress, send: account(27, 3),
            acknowledged: at(101), capture_sha256: [28; 32], contract_receive_sha256: Some([29; 32]), funder_receive_sha256: Some([30; 32]) });
        report(policy, BitcoinEvidence { window, archive_sha256: [31; 32], archive_status: "selected_archive", claim, refund },
            NomEvidence { anchor, checkpoint, producer_selection: [32; 32], unlock: unlock.as_ref(), reclaim: reclaim.as_ref(),
                terms, adaptor_point: [33; 33] })
    };
    let zero = Policy { minimum_bitcoin_successors: 0, minimum_nom_successors: 0 };
    let pairs = [
        (Some(&claim), None, Some(unlocked), None, "both_claims"),
        (None, Some(refund), None, Some(reclaimed), "both_refunds"),
        (Some(&claim), None, None, Some(reclaimed), "bitcoin_claim_nom_refund"),
        (None, Some(refund), Some(unlocked), None, "bitcoin_refund_nom_claim"),
    ];
    for (bitcoin_claim, bitcoin_refund, nom_unlock, nom_reclaim, pattern) in pairs {
        let result = build(zero, bitcoin_claim, bitcoin_refund, nom_unlock, nom_reclaim).unwrap();
        assert_eq!(result["observed_pattern"], pattern);
        assert_eq!(result["paired_depth_met"], true);
        assert_eq!(result["action_permission"], "none");
        assert_eq!(result["finality"], "not_established");
        assert_eq!(result["bitcoin"]["placement"]["wtxid"], spend.wtxid.to_string());
    }
    let deeper = Policy { minimum_bitcoin_successors: 2, minimum_nom_successors: 2 };
    let shallow = build(deeper, Some(&claim), None, None, Some(reclaimed)).unwrap();
    assert_eq!(shallow["observed_pattern"], "bitcoin_claim_nom_refund");
    assert_eq!(shallow["paired_depth_met"], false);
    assert_eq!(shallow["nom"]["successors"], 1);
    assert_eq!(shallow["nom"]["placement"]["receive_hash"], hex(&[24; 32]));

    let wrong_claim = build(zero, Some(&wrong_nonce), None, None, Some(reclaimed)).unwrap();
    assert_eq!(wrong_claim["observed_pattern"], "nom_placement_only");
    assert_eq!(wrong_claim["paired_depth_met"], false);
    assert_eq!(wrong_claim["bitcoin"]["outcome"], Value::Null);
    let no_credit = ReclaimProgress::InView { send_included_at: at(102), refund: Observation::PayoutInView(payout) };
    let funding_only = build(zero, Some(&claim), None, None, Some(no_credit)).unwrap();
    assert_eq!(funding_only["observed_pattern"], "bitcoin_placement_only");
    assert_eq!(funding_only["paired_depth_met"], false);
    assert_eq!(build(zero, Some(&claim), Some(refund), None, None).unwrap_err(),
        "bitcoin_cross_chain_outcome_conflicting_placements");
    assert_eq!(build(zero, None, None, Some(unlocked), Some(reclaimed)).unwrap_err(),
        "bitcoin_cross_chain_outcome_conflicting_placements");
}
