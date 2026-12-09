use bitcoin::{BlockHash, Txid, Wtxid, hashes::Hash};
use ptlc_swap_engine::{
    bitcoin::{RefundLocktime, refund_context::Anchor},
    payout::ConfirmedPayout,
    view::{AccountHeader, MomentumId},
    view_history::Checkpoint,
};

use super::*;

#[test]
fn refund_pair_requires_exact_placements_and_separate_depths() {
    let funding = Anchor {
        height: 1,
        block_hash: BlockHash::from_byte_array([1; 32]),
    };
    let tip = Anchor {
        height: 5,
        block_hash: BlockHash::from_byte_array([5; 32]),
    };
    let window = Window {
        anchor: funding,
        tip,
        funding_height: 1,
        next_block_height: 6,
        tip_median_time_past: 400,
        header_bytes_sha256: [6; 32],
        regtest_work: None,
    };
    let spend = Spend {
        txid: Txid::from_byte_array([7; 32]),
        wtxid: Wtxid::from_byte_array([8; 32]),
        block: BlockHash::from_byte_array([3; 32]),
        height: 3,
        transaction_index: 1,
        input_index: 0,
        before_funding: false,
    };
    let clock = RefundClock {
        locktime: RefundLocktime::BlockHeight(2),
        next_block_clock: 3,
    };
    let at = |height| MomentumId {
        height,
        hash: [height as u8; 32],
    };
    let anchor = AnchorPin {
        source_id: [9; 32],
        chain_id: 1,
        anchor: at(100),
    };
    let checkpoint = Checkpoint {
        digest: [10; 32],
        snapshot: [11; 32],
        tip: at(106),
        relation_to_previous: None,
    };
    let terms = CrossChainTerms {
        nom_chain_id: 1,
        nom_entry_id: [12; 32],
        nom_capture_sha256: [13; 32],
        claim_template_sha256: [14; 32],
        alice_pre_signature_sha256: [15; 32],
    };
    let account = |byte: u8, height| AccountHeader {
        address: [byte; 20],
        height,
        hash: [byte; 32],
    };
    let payout = ConfirmedPayout {
        parent: account(21, 3),
        child: account(22, 2),
        included_at: at(103),
    };
    let receipt = account(23, 4);
    let included = Observation::RecipientInView {
        payout,
        receipt,
        included_at: at(104),
    };
    let build_in_view = |view, policy, refund, status, observed| {
        let reclaim = SelectedReview {
            send: account(24, 3),
            acknowledged: at(101),
            capture_sha256: [25; 32],
            contract_receive_sha256: Some([26; 32]),
            funder_receive_sha256: Some([27; 32]),
            progress: Progress::InView {
                send_included_at: at(102),
                refund: observed,
            },
        };
        report(
            policy,
            BitcoinEvidence {
                window,
                archive_sha256: [28; 32],
                status,
                refund,
            },
            NomEvidence {
                anchor,
                view,
                reclaim: Some(&reclaim),
                terms,
                adaptor_point: [30; 33],
            },
        )
    };
    let history = NomView::History {
        checkpoint,
        producer_selection: [29; 32],
    };
    let build =
        |policy, refund, status, observed| build_in_view(history, policy, refund, status, observed);
    let zero = Policy {
        minimum_bitcoin_successors: 0,
        minimum_nom_successors: 0,
    };
    let two = Policy {
        minimum_bitcoin_successors: 2,
        minimum_nom_successors: 2,
    };
    let checked = Some((spend, clock));
    let seen = "refund_observed_in_complete_archive";
    let complete = build(two, checked, seen, included);
    assert_eq!(complete["status"], "refund_conditions_met_on_both_sides");
    assert_eq!(
        complete["bitcoin"]["refund"]["wtxid"],
        spend.wtxid.to_string()
    );
    assert_eq!(complete["bitcoin"]["refund"]["inclusion_clock"]["value"], 3);
    assert_eq!(complete["bitcoin"]["successors"], 2);
    assert_eq!(
        complete["nom"]["receive"]["funder_receive_hash"],
        hex(&receipt.hash)
    );
    assert_eq!(complete["nom"]["successors"], 2);
    assert_eq!(
        complete["binding"]["nom_entry_id"],
        hex(&terms.nom_entry_id)
    );
    assert_eq!(complete["action_permission"], "none");

    let archive = NomView::Archive {
        tip: checkpoint.tip,
        manifest_sha256: [31; 32],
    };
    let archived = build_in_view(archive, two, checked, seen, included);
    assert_eq!(archived["status"], complete["status"]);
    assert_eq!(archived["nom"]["receive"], complete["nom"]["receive"]);
    assert_eq!(archived["nom"]["successors"], 2);
    assert_eq!(archived["nom"]["archive_manifest_sha256"], hex(&[31; 32]));
    assert!(archived["nom"].get("checkpoint").is_none());
    let pending = build_in_view(
        archive,
        zero,
        checked,
        seen,
        Observation::PayoutInView(payout),
    );
    assert_eq!(pending["status"], "refund_conditions_met_only_on_bitcoin");
    assert_eq!(pending["nom"]["successors"], Value::Null);

    for status in [
        "refund_locked_at_inclusion",
        "different_witness_for_known_transaction",
        "conflicting_spend_evidence",
    ] {
        let bitcoin_unverified = build(zero, None, status, included);
        assert_eq!(
            bitcoin_unverified["status"],
            "refund_conditions_met_only_on_nom"
        );
        assert_eq!(bitcoin_unverified["bitcoin"]["status"], status);
        assert_eq!(bitcoin_unverified["bitcoin"]["successors"], Value::Null);
    }
    let payout_only = build(zero, checked, seen, Observation::PayoutInView(payout));
    assert_eq!(
        payout_only["status"],
        "refund_conditions_met_only_on_bitcoin"
    );
    assert_eq!(
        payout_only["nom"]["status"],
        "funder_receive_not_established"
    );
    assert_eq!(payout_only["nom"]["successors"], Value::Null);
    let method_error = Observation::MethodErrorInView {
        parent: payout.parent,
        included_at: payout.included_at,
    };
    let neither = build(
        zero,
        None,
        "claim_observed_in_complete_archive",
        method_error,
    );
    assert_eq!(neither["status"], "refund_conditions_not_met");
    assert_eq!(neither["nom"]["status"], "method_error_in_view");
    let deeper = Policy {
        minimum_bitcoin_successors: 3,
        minimum_nom_successors: 2,
    };
    let short_depth = build(deeper, checked, seen, included);
    assert_eq!(short_depth["status"], "refund_conditions_met_only_on_nom");
    assert_eq!(short_depth["bitcoin"]["successors"], 2);
    assert_eq!(short_depth["bitcoin"]["minimum_met"], false);
}
