use bitcoin::{BlockHash, Txid, Wtxid, hashes::Hash};
use ptlc_swap_engine::{
    bitcoin::refund_context::Anchor,
    payout::ConfirmedPayout,
    view::{AccountHeader, MomentumId},
};

use super::*;

fn observations() -> (CompletionPlacement, ConfirmedPayout, Observation) {
    let spend = Spend {
        txid: Txid::from_byte_array([6; 32]),
        wtxid: Wtxid::from_byte_array([7; 32]),
        block: BlockHash::from_byte_array([2; 32]),
        height: 2,
        transaction_index: 1,
        input_index: 0,
        before_funding: false,
    };
    let placed = CompletionPlacement {
        status: "verified_in_selected_archive",
        spend: Some(spend),
    };
    let account = |value: u8, height| AccountHeader {
        address: [value; 20],
        height,
        hash: [value; 32],
    };
    let payout = ConfirmedPayout {
        parent: account(21, 3),
        child: account(22, 2),
        included_at: at(102),
    };
    let received = Observation::RecipientInView {
        payout,
        receipt: account(23, 1),
        included_at: at(103),
    };
    (placed, payout, received)
}

fn at(height: u64) -> MomentumId {
    MomentumId {
        height,
        hash: [height as u8; 32],
    }
}

fn build(
    placement: &CompletionPlacement,
    payout: Observation,
    before_expiry: bool,
    policy: Policy,
) -> Review {
    let checkpoint = Checkpoint {
        digest: [8; 32],
        snapshot: [9; 32],
        tip: at(105),
        relation_to_previous: None,
    };
    build_in_view(
        placement,
        payout,
        before_expiry,
        policy,
        NomView::History {
            checkpoint,
            producer_selection: [24; 32],
        },
    )
}

fn build_in_view(
    placement: &CompletionPlacement,
    payout: Observation,
    before_expiry: bool,
    policy: Policy,
    view: NomView,
) -> Review {
    let funding_block = Anchor {
        height: 1,
        block_hash: BlockHash::from_byte_array([1; 32]),
    };
    let bitcoin_tip = Anchor {
        height: 4,
        block_hash: BlockHash::from_byte_array([4; 32]),
    };
    let window = Window {
        anchor: funding_block,
        tip: bitcoin_tip,
        funding_height: 1,
        next_block_height: 5,
        tip_median_time_past: 123,
        header_bytes_sha256: [5; 32],
        regtest_work: None,
    };
    let anchor = AnchorPin {
        source_id: [10; 32],
        chain_id: 1,
        anchor: at(100),
    };
    let terms = CrossChainTerms {
        nom_chain_id: 1,
        nom_entry_id: [11; 32],
        nom_capture_sha256: [12; 32],
        claim_template_sha256: [13; 32],
        alice_pre_signature_sha256: [14; 32],
    };
    let unlock = SelectedReview {
        progress: Progress::InView {
            included_at: at(101),
            confirming_timestamp: 1_002,
            before_expiry,
            payout,
        },
        contract_receive_sha256: Some([25; 32]),
        recipient_receive_sha256: Some([26; 32]),
    };
    review(
        policy,
        BitcoinEvidence {
            window,
            archive_sha256: [31; 32],
            placement,
        },
        NomEvidence {
            anchor,
            view,
            unlock: &unlock,
            terms,
            adaptor_point: [32; 33],
        },
    )
}

#[test]
fn cross_chain_settlement_requires_both_verified_placements_at_the_selected_depth() {
    let (placed, payout, received) = observations();
    let absent = CompletionPlacement {
        status: "claim_not_observed_in_archive",
        spend: None,
    };

    let both = Policy {
        minimum_bitcoin_successors: 2,
        minimum_nom_successors: 2,
    };
    let complete = build(&placed, received, true, both).report();
    assert_eq!(complete["status"], "conditions_met_in_selected_views");
    assert_eq!(
        complete["bitcoin"]["claim"]["wtxid"],
        placed.spend.unwrap().wtxid.to_string()
    );
    assert_eq!(complete["bitcoin"]["successors"], 2);
    assert_eq!(
        complete["nom"]["receive"]["recipient_receive_hash"],
        hex(&[23; 32])
    );
    assert_eq!(complete["nom"]["successors"], 2);
    assert_eq!(complete["binding"]["nom_entry_id"], hex(&[11; 32]));
    assert_eq!(complete["action_permission"], "none");
    assert_eq!(complete["cross_chain_clock_binding"], "not_established");
    assert_eq!(complete["finality"], "not_established");

    let zero = Policy {
        minimum_bitcoin_successors: 0,
        minimum_nom_successors: 0,
    };
    let missing_claim = build(&absent, received, true, zero).report();
    assert_eq!(missing_claim["status"], "conditions_not_met");
    assert_eq!(missing_claim["bitcoin"]["successors"], Value::Null);
    let payout_only = build(&placed, Observation::PayoutInView(payout), true, zero).report();
    assert_eq!(payout_only["status"], "conditions_not_met");
    assert_eq!(
        payout_only["nom"]["status"],
        "recipient_receive_not_established"
    );
    assert_eq!(payout_only["nom"]["successors"], Value::Null);
    let not_before_expiry = build(&placed, received, false, zero).report();
    assert_eq!(not_before_expiry["status"], "conditions_not_met");
    assert_eq!(
        not_before_expiry["nom"]["status"],
        "unlock_not_before_expiry"
    );
    let deeper = build(
        &placed,
        received,
        true,
        Policy {
            minimum_bitcoin_successors: 3,
            minimum_nom_successors: 3,
        },
    )
    .report();
    assert_eq!(deeper["status"], "conditions_not_met");
    assert_eq!(deeper["bitcoin"]["minimum_met"], false);
    assert_eq!(deeper["nom"]["minimum_met"], false);
}

#[test]
fn cross_chain_settlement_comparison_distinguishes_placement_loss_from_reinclusion() {
    let (placed, payout, received) = observations();
    let policy = Policy {
        minimum_bitcoin_successors: 2,
        minimum_nom_successors: 2,
    };
    let left = build(&placed, received, true, policy);
    let same = compare(&left, &left).unwrap();
    assert_eq!(same["condition_relation"], "met_in_both");
    assert_eq!(same["bitcoin_placement_relation"], "same_position");
    assert_eq!(same["nom_receive_placement_relation"], "same_position");

    let mut pending = build(&placed, Observation::PayoutInView(payout), true, policy);
    let NomView::History { checkpoint, .. } = &mut pending.nom.view else {
        unreachable!()
    };
    checkpoint.digest = [41; 32];
    let lost = compare(&left, &pending).unwrap();
    assert_eq!(lost["condition_relation"], "met_only_in_left");
    assert_eq!(
        lost["nom_receive_placement_relation"],
        "verified_receive_only_in_left"
    );
    assert_eq!(lost["nom_checkpoint_relation"], "different_checkpoints");
    assert_eq!(lost["right"]["nom"]["receive"], Value::Null);
    assert_eq!(
        compare(&pending, &left).unwrap()["condition_relation"],
        "met_only_in_right"
    );

    let absent = CompletionPlacement {
        status: "claim_not_observed_in_archive",
        spend: None,
    };
    let missing = build(&absent, received, true, policy);
    let lost = compare(&left, &missing).unwrap();
    assert_eq!(lost["condition_relation"], "met_only_in_left");
    assert_eq!(
        lost["bitcoin_placement_relation"],
        "verified_position_only_in_left"
    );

    let placed_again = CompletionPlacement {
        status: placed.status,
        spend: placed.spend.map(|spend| Spend {
            block: BlockHash::from_byte_array([42; 32]),
            ..spend
        }),
    };
    let Observation::RecipientInView { receipt, .. } = received else {
        unreachable!()
    };
    let received_again = Observation::RecipientInView {
        payout,
        receipt,
        included_at: at(104),
    };
    let again = build(&placed_again, received_again, true, policy);
    let compared = compare(&left, &again).unwrap();
    assert_eq!(
        compared["bitcoin_placement_relation"],
        "same_witness_different_position"
    );
    assert_eq!(
        compared["nom_receive_placement_relation"],
        "same_receive_different_position"
    );
    assert_eq!(compared["condition_relation"], "met_only_in_left");
    assert_eq!(compared["right"]["nom"]["successors"], 1);
    assert_eq!(compared["finality"], "not_established");
    assert_eq!(compared["action_permission"], "none");

    let mut changed = build(&placed, received, true, policy);
    changed.policy.minimum_nom_successors = 3;
    let changed_policy = compare(&left, &changed).unwrap();
    assert_eq!(changed_policy["status"], "policy_changed");
    assert_eq!(changed_policy["condition_relation"], Value::Null);
    changed.policy = policy;
    let NomView::History {
        producer_selection, ..
    } = &mut changed.nom.view
    else {
        unreachable!()
    };
    *producer_selection = [43; 32];
    let changed_selection = compare(&left, &changed).unwrap();
    assert_eq!(changed_selection["status"], "nom_selection_changed");
    assert_eq!(changed_selection["condition_relation"], Value::Null);
    assert_eq!(
        changed_selection["nom_receive_placement_relation"],
        Value::Null
    );
    changed.terms.nom_capture_sha256 = [44; 32];
    assert_eq!(
        compare(&left, &changed).unwrap_err(),
        "bitcoin_compare_settlement_binding"
    );
}

#[test]
fn archived_settlement_keeps_its_provenance_and_depth() {
    let (placed, _, received) = observations();
    let policy = Policy {
        minimum_bitcoin_successors: 2,
        minimum_nom_successors: 2,
    };
    let history = build(&placed, received, true, policy);
    let shallow_view = NomView::Archive {
        tip: at(104),
        manifest_sha256: [42; 32],
    };
    let shallow = build_in_view(&placed, received, true, policy, shallow_view).report();
    assert_eq!(shallow["nom"]["successors"], 1);
    assert_eq!(shallow["status"], "conditions_not_met");
    let deep_view = NomView::Archive {
        tip: at(105),
        manifest_sha256: [43; 32],
    };
    let archived = build_in_view(&placed, received, true, policy, deep_view);
    let complete = archived.report();
    assert_eq!(complete["status"], "conditions_met_in_selected_views");
    assert_eq!(complete["nom"]["archive_manifest_sha256"], hex(&[43; 32]));
    assert!(complete["nom"].get("checkpoint").is_none());
    assert_eq!(
        compare(&history, &archived).unwrap()["status"],
        "nom_selection_changed"
    );
    assert_eq!(
        compare(&archived, &archived).unwrap()["nom_checkpoint_relation"],
        "same_archive_manifest"
    );
}
