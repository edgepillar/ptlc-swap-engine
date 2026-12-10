use bitcoin::{BlockHash, Txid, Wtxid, hashes::Hash};
use ptlc_swap_engine::{
    bitcoin::{RefundLocktime, refund_context::Anchor},
    payout::ConfirmedPayout,
    view::AccountHeader,
    view_history::Checkpoint,
};

use super::*;

#[test]
fn outcome_matrix_preserves_asymmetric_placements_and_uncertainty() {
    let at = |height| MomentumId {
        height,
        hash: [height as u8; 32],
    };
    let account = |byte: u8, height| AccountHeader {
        address: [byte; 20],
        height,
        hash: [byte; 32],
    };
    let anchor = AnchorPin {
        source_id: [7; 32],
        chain_id: 1,
        anchor: at(100),
    };
    let checkpoint = Checkpoint {
        digest: [8; 32],
        snapshot: [9; 32],
        tip: at(106),
        relation_to_previous: None,
    };
    let terms = CrossChainTerms {
        nom_chain_id: 1,
        nom_entry_id: [10; 32],
        nom_capture_sha256: [11; 32],
        claim_template_sha256: [12; 32],
        alice_pre_signature_sha256: [13; 32],
    };
    let window = Window {
        anchor: Anchor {
            height: 1,
            block_hash: BlockHash::from_byte_array([1; 32]),
        },
        tip: Anchor {
            height: 5,
            block_hash: BlockHash::from_byte_array([5; 32]),
        },
        funding_height: 1,
        next_block_height: 6,
        tip_median_time_past: 500,
        header_bytes_sha256: [14; 32],
        regtest_work: None,
    };
    let spend = Spend {
        txid: Txid::from_byte_array([15; 32]),
        wtxid: Wtxid::from_byte_array([16; 32]),
        block: BlockHash::from_byte_array([3; 32]),
        height: 3,
        transaction_index: 1,
        input_index: 0,
        before_funding: false,
    };
    let claim = CompletionPlacement {
        status: "verified_in_selected_archive",
        spend: Some(spend),
    };
    let wrong_nonce = CompletionPlacement {
        status: "different_nonce",
        spend: None,
    };
    let refund = (
        spend,
        RefundClock {
            locktime: RefundLocktime::BlockHeight(2),
            next_block_clock: 3,
        },
    );
    let payout = ConfirmedPayout {
        parent: account(21, 3),
        child: account(22, 2),
        included_at: at(103),
    };
    let claim_credit = Observation::RecipientInView {
        payout,
        receipt: account(23, 3),
        included_at: at(104),
    };
    let refund_credit = Observation::RecipientInView {
        payout,
        receipt: account(24, 4),
        included_at: at(105),
    };
    let unlocked = unlock::Progress::InView {
        included_at: at(102),
        confirming_timestamp: 500,
        before_expiry: true,
        payout: claim_credit,
    };
    let reclaimed = ReclaimProgress::InView {
        send_included_at: at(102),
        refund: refund_credit,
    };
    let build_in_view = |view,
                         options,
                         claim,
                         refund,
                         unlock_progress: Option<unlock::Progress>,
                         reclaim_progress: Option<ReclaimProgress>| {
        let unlock = unlock_progress.map(|progress| unlock::SelectedReview {
            progress,
            contract_receive_sha256: Some([25; 32]),
            recipient_receive_sha256: Some([26; 32]),
        });
        let reclaim = reclaim_progress.map(|progress| reclaim::SelectedReview {
            progress,
            send: account(27, 3),
            acknowledged: at(101),
            capture_sha256: [28; 32],
            contract_receive_sha256: Some([29; 32]),
            funder_receive_sha256: Some([30; 32]),
        });
        review(
            options,
            BitcoinEvidence {
                window,
                archive_sha256: [31; 32],
                archive_status: "selected_archive",
                claim,
                refund,
            },
            NomEvidence {
                anchor,
                view,
                unlock: unlock.as_ref(),
                reclaim: reclaim.as_ref(),
                terms,
                adaptor_point: [33; 33],
            },
        )
        .map(|(proof, comparison)| {
            assert!(comparison.is_none());
            assert!(proof.get("comparison_requested").is_none());
            proof
        })
    };
    let history = NomView::History {
        checkpoint,
        producer_selection: [32; 32],
    };
    let archive = NomView::Archive {
        tip: checkpoint.tip,
        manifest_sha256: [33; 32],
    };
    let build = |options, claim, refund, unlock, reclaim| {
        build_in_view(history, options, claim, refund, unlock, reclaim)
    };
    let zero = Options {
        minimum_bitcoin_successors: 0,
        minimum_nom_successors: 0,
        compare_outcomes: false,
    };
    let pairs = [
        (Some(&claim), None, Some(unlocked), None, "both_claims"),
        (None, Some(refund), None, Some(reclaimed), "both_refunds"),
        (
            Some(&claim),
            None,
            None,
            Some(reclaimed),
            "bitcoin_claim_nom_refund",
        ),
        (
            None,
            Some(refund),
            Some(unlocked),
            None,
            "bitcoin_refund_nom_claim",
        ),
    ];
    for (bitcoin_claim, bitcoin_refund, nom_unlock, nom_reclaim, pattern) in pairs {
        let result = build(zero, bitcoin_claim, bitcoin_refund, nom_unlock, nom_reclaim).unwrap();
        assert_eq!(result["observed_pattern"], pattern);
        assert_eq!(result["paired_depth_met"], true);
        assert_eq!(result["action_permission"], "none");
        assert_eq!(result["finality"], "not_established");
        assert_eq!(
            result["bitcoin"]["placement"]["wtxid"],
            spend.wtxid.to_string()
        );
        let archived = build_in_view(
            archive,
            zero,
            bitcoin_claim,
            bitcoin_refund,
            nom_unlock,
            nom_reclaim,
        )
        .unwrap();
        assert_eq!(archived["observed_pattern"], pattern);
        assert_eq!(archived["paired_depth_met"], true);
        assert_eq!(archived["nom"]["placement"], result["nom"]["placement"]);
        assert_eq!(archived["nom"]["successors"], result["nom"]["successors"]);
        assert_eq!(archived["nom"]["archive_manifest_sha256"], hex(&[33; 32]));
        assert!(archived["nom"].get("checkpoint").is_none());
    }
    let deeper = Options {
        minimum_bitcoin_successors: 2,
        minimum_nom_successors: 2,
        compare_outcomes: false,
    };
    let shallow = build(deeper, Some(&claim), None, None, Some(reclaimed)).unwrap();
    assert_eq!(shallow["observed_pattern"], "bitcoin_claim_nom_refund");
    assert_eq!(shallow["paired_depth_met"], false);
    assert_eq!(shallow["nom"]["successors"], 1);
    assert_eq!(shallow["nom"]["placement"]["receive_hash"], hex(&[24; 32]));

    let wrong_claim = build(zero, Some(&wrong_nonce), None, None, Some(reclaimed)).unwrap();
    assert_eq!(wrong_claim["observed_pattern"], "nom_placement_only");
    assert_eq!(wrong_claim["paired_depth_met"], false);
    assert_eq!(wrong_claim["bitcoin"]["outcome"], Value::Null);
    let no_credit = ReclaimProgress::InView {
        send_included_at: at(102),
        refund: Observation::PayoutInView(payout),
    };
    let funding_only = build(zero, Some(&claim), None, None, Some(no_credit)).unwrap();
    assert_eq!(funding_only["observed_pattern"], "bitcoin_placement_only");
    assert_eq!(funding_only["paired_depth_met"], false);
    assert_eq!(
        build(zero, Some(&claim), Some(refund), None, None).unwrap_err(),
        "bitcoin_cross_chain_outcome_conflicting_placements"
    );
    assert_eq!(
        build(zero, None, None, Some(unlocked), Some(reclaimed)).unwrap_err(),
        "bitcoin_cross_chain_outcome_conflicting_placements"
    );
}

#[test]
fn outcome_comparison_checks_placements_and_comparable_depth_without_asserting_chain_loss() {
    let at = |height| MomentumId {
        height,
        hash: [height as u8; 32],
    };
    let anchor = AnchorPin {
        source_id: [7; 32],
        chain_id: 1,
        anchor: at(100),
    };
    let checkpoint = Checkpoint {
        digest: [8; 32],
        snapshot: [9; 32],
        tip: at(106),
        relation_to_previous: None,
    };
    let spend = Spend {
        txid: Txid::from_byte_array([15; 32]),
        wtxid: Wtxid::from_byte_array([16; 32]),
        block: BlockHash::from_byte_array([3; 32]),
        height: 3,
        transaction_index: 1,
        input_index: 0,
        before_funding: false,
    };
    let receive = NomReceive {
        send: [17; 32],
        receive: [18; 32],
        included_at: at(104),
    };
    let selection = || Selection {
        policy: Policy {
            minimum_bitcoin_successors: 2,
            minimum_nom_successors: 2,
        },
        terms: CrossChainTerms {
            nom_chain_id: 1,
            nom_entry_id: [10; 32],
            nom_capture_sha256: [11; 32],
            claim_template_sha256: [12; 32],
            alice_pre_signature_sha256: [13; 32],
        },
        adaptor_point: [20; 33],
        pattern: "bitcoin_claim_nom_refund",
        bitcoin: Some((Outcome::Claim, spend)),
        bitcoin_archive: [21; 32],
        bitcoin_depth: Some(2),
        bitcoin_met: true,
        nom: Some((Outcome::Refund, receive)),
        nom_anchor: anchor,
        nom_view: NomView::History {
            checkpoint,
            producer_selection: [22; 32],
        },
        nom_depth: Some(2),
        nom_met: true,
    };
    let left = selection();
    let mut right = selection();
    assert_eq!(
        compare(&left, &right).unwrap()["paired_depth_relation"],
        "met_in_both"
    );

    right.bitcoin = Some((
        Outcome::Claim,
        Spend {
            height: 4,
            block: BlockHash::from_byte_array([4; 32]),
            ..spend
        },
    ));
    right.bitcoin_depth = Some(1);
    right.bitcoin_met = false;
    right.nom = Some((
        Outcome::Refund,
        NomReceive {
            included_at: at(105),
            ..receive
        },
    ));
    right.nom_depth = Some(1);
    right.nom_met = false;
    let changed = Checkpoint {
        digest: [23; 32],
        ..checkpoint
    };
    right.nom_view = NomView::History {
        checkpoint: changed,
        producer_selection: [22; 32],
    };
    let reincluded = compare(&left, &right).unwrap();
    assert_eq!(reincluded["paired_depth_relation"], "met_only_in_left");
    assert_eq!(
        reincluded["bitcoin_placement_relation"],
        "same_witness_different_position"
    );
    assert_eq!(
        reincluded["nom_placement_relation"],
        "same_receive_different_position"
    );
    assert_eq!(
        reincluded["nom_checkpoint_relation"],
        "different_checkpoints"
    );
    assert_eq!(reincluded["action_permission"], "none");

    right.bitcoin = None;
    right.bitcoin_depth = None;
    right.pattern = "nom_placement_only";
    let only_left = compare(&left, &right).unwrap();
    assert_eq!(
        only_left["bitcoin_placement_relation"],
        "verified_position_only_in_left"
    );
    assert_eq!(only_left["right"]["bitcoin"]["placement"], Value::Null);
    let only_right = compare(&right, &left).unwrap();
    assert_eq!(
        only_right["bitcoin_placement_relation"],
        "verified_position_only_in_right"
    );
    assert_eq!(only_right["paired_depth_relation"], "met_only_in_right");

    right.nom = Some((
        Outcome::Claim,
        NomReceive {
            receive: [24; 32],
            ..receive
        },
    ));
    let other_outcome = compare(&left, &right).unwrap();
    assert_eq!(
        other_outcome["nom_placement_relation"],
        "different_verified_outcomes"
    );
    right.policy.minimum_bitcoin_successors += 1;
    let policy_change = compare(&left, &right).unwrap();
    assert_eq!(policy_change["status"], "partially_compared");
    assert_eq!(policy_change["bitcoin_depth_relation"], Value::Null);
    assert_eq!(policy_change["nom_depth_relation"], "met_only_in_left");
    assert_eq!(policy_change["paired_depth_relation"], Value::Null);
    right.nom_view = NomView::History {
        checkpoint: changed,
        producer_selection: [24; 32],
    };
    let selection_change = compare(&left, &right).unwrap();
    assert_eq!(
        selection_change["nom_checkpoint_relation"],
        "different_selection"
    );
    assert_eq!(selection_change["nom_placement_relation"], Value::Null);
    assert_eq!(selection_change["nom_depth_relation"], Value::Null);

    let mut archived = selection();
    archived.nom_view = NomView::Archive {
        tip: checkpoint.tip,
        manifest_sha256: [25; 32],
    };
    let from_same_archive = compare(&archived, &archived).unwrap();
    assert_eq!(
        from_same_archive["nom_checkpoint_relation"],
        "same_archive_manifest"
    );
    assert_eq!(from_same_archive["nom_placement_relation"], "same_position");
    assert_eq!(from_same_archive["paired_depth_relation"], "met_in_both");
    assert_eq!(
        from_same_archive["left"]["nom"]["archive_manifest_sha256"],
        hex(&[25; 32])
    );
    assert!(from_same_archive["left"]["nom"].get("checkpoint").is_none());
    let mixed_views = compare(&left, &archived).unwrap();
    assert_eq!(
        mixed_views["nom_checkpoint_relation"],
        "different_selection"
    );
    assert_eq!(mixed_views["nom_placement_relation"], Value::Null);
    let mut other_archive = selection();
    other_archive.nom_view = NomView::Archive {
        tip: checkpoint.tip,
        manifest_sha256: [26; 32],
    };
    let different_manifest = compare(&archived, &other_archive).unwrap();
    assert_eq!(
        different_manifest["bitcoin_placement_relation"],
        "same_position"
    );
    assert_eq!(different_manifest["nom_placement_relation"], Value::Null);
    assert_eq!(different_manifest["nom_depth_relation"], Value::Null);
    assert_eq!(different_manifest["paired_depth_relation"], Value::Null);
    right.adaptor_point[0] ^= 1;
    assert_eq!(
        compare(&left, &right).unwrap_err(),
        "bitcoin_compare_outcome_binding"
    );
}
