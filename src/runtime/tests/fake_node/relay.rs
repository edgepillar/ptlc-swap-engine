//! A Bitcoin node that would refuse a party's own spend (v1b): the claim of
//! Bob, 161 vB, or the refund of Alice, 138 vB.

use bitcoin::{Transaction, consensus::encode::deserialize_hex};

use super::{
    outage::{Swap, noted},
    *,
};
use crate::{
    btc::LIFTS_OVER_FLOOR,
    runtime::bump::Bump,
    session::{Event, tests::bitcoin_swap::bitcoin_agreement},
};

const POLICY: Bump = Bump {
    after: 60,
    feerate: 10,
    max_fee_sat: 50_000,
};
const BUMP: &str = "; a bump (`--bump-feerate`) could pay the rest";
const RAISE: &str = "; a bump with a higher `--bump-max-sat` could pay the rest";

/// A swap whose claim and refund pay `fee_sat`.
fn paying(fee_sat: u64) -> Swap {
    let mut agreement = bitcoin_agreement();
    agreement.bitcoin.fee_sat = fee_sat;
    Swap::new(agreement)
}

/// The node takes a transaction from `floor` on, and now from `minimum` on,
/// both in sat/vB.
fn takes(swap: &Swap, floor: f64, minimum: f64) {
    let fees = json!({"minrelaytxfee": floor / 1e5, "mempoolminfee": minimum / 1e5});
    swap.answer("getmempoolinfo", fees);
}

/// Why `party` holds `step` back in this round, if it does.
fn holds(party: &mut Runtime<Mailbox>, step: &str, at: i64) -> Option<String> {
    let _ = party.take_notes();
    let _ = party.round(at);
    let notes = party.take_notes();
    let held = format!("holding {step}: ");
    notes
        .iter()
        .find_map(|note| note.strip_prefix(&held))
        .map(str::to_owned)
}

/// What a party says when its `spend` pays `fee` where the node takes it
/// only from `least` on.
fn too_little(spend: &str, least: u64, fee: u64, help: &str) -> Option<String> {
    Some(format!(
        "this Bitcoin node takes this party's {spend} only from {least} sat on, and the agreed \
         fee is {fee} sat{help}"
    ))
}

/// Alice sends no offer and locks no bitcoin while her refund could never go
/// out. A child helps her only with a node that lets it pay for a refund
/// below the floor. A mempool that is full now does not matter to her: the
/// refund has no deadline.
#[test]
fn alice_commits_only_if_her_refund_could_go_out() {
    let swap = paying(137);
    let at = swap.agreement.alice_fund_deadline() - 300;
    swap.node.lock().unwrap().now = at as u64;
    let mut alice = swap.start(Role::Alice).unwrap();
    // A release before 31.0, where a bump changes nothing.
    let refused = |help| too_little("refund", 138, 137, help);
    assert_eq!(holds(&mut alice, "Offer", at), refused(""));
    alice.bump_spends(POLICY);
    assert_eq!(holds(&mut alice, "Offer", at), refused(""));
    // A later one, without a bump and with one.
    swap.answer("getnetworkinfo", json!({"version": LIFTS_OVER_FLOOR}));
    alice.bump = None;
    assert_eq!(holds(&mut alice, "Offer", at), refused(BUMP));
    assert!(alice.journal.sent().is_empty());
    alice.bump_spends(POLICY);
    assert_eq!(holds(&mut alice, "Offer", at), None);
    assert_eq!(alice.journal.sent().len(), 1);

    // From 1 sat/vB on, her refund goes out alone.
    let swap = paying(138);
    takes(&swap, 1.0, 50.0);
    let mut alice = swap.start_at(Role::Alice, at).unwrap();
    assert_eq!(holds(&mut alice, "Offer", at), None);
    assert_eq!(alice.journal.sent().len(), 1);

    let swap = paying(137);
    swap.alice_may_fund(at);
    let mut alice = swap.start(Role::Alice).unwrap();
    assert_eq!(holds(&mut alice, "FundBitcoin", at), refused(""));
    // A node that does not say what it takes counts as one that refuses.
    swap.bitcoin_fails(Some("getmempoolinfo"));
    assert!(alice.round(at).is_err());
    swap.bitcoin_fails(None);
    assert!(alice.journal.prepared_sends().is_empty());
    assert!(swap.broadcast().is_none());
    takes(&swap, 0.1, 0.1);
    assert_eq!(holds(&mut alice, "FundBitcoin", at), None);
    assert!(swap.broadcast().is_some());
}

/// Alice journaled her funding, and stopped before she broadcast it. Nothing
/// is locked yet, so she asks again, also whether her blocks get into the NoM
/// chain. A funding that the node knows is out.
#[test]
fn a_journaled_funding_that_never_left_is_asked_about() {
    for out in [false, true] {
        let swap = paying(137);
        let at = swap.alice_funds();
        if out {
            swap.answer(
                "getrawtransaction",
                json!({"confirmations": 1, "blockhash": "ab".repeat(32)}),
            );
            swap.answer("getblockheader", json!({"confirmations": 1, "height": 200}));
            // Who spends it is another question.
            swap.bitcoin_fails(Some("getblock"));
        }
        let mut alice = swap.start(Role::Alice).unwrap();
        let held = holds(&mut alice, "FundBitcoin", at + 1);
        assert_eq!(held.is_some(), !out, "{held:?}");
        if !out {
            assert!(swap.broadcast().is_none());
            takes(&swap, 0.1, 0.1);
            alice.way.assumed = false;
            swap.node.lock().unwrap().refuses = true;
            let held = holds(&mut alice, "FundBitcoin", at + 2).unwrap();
            assert!(held.contains("first a trial"), "{held}");
            assert!(swap.broadcast().is_none());
            alice.way.assumed = true;
            assert_eq!(holds(&mut alice, "FundBitcoin", at + 3), None);
            assert!(swap.broadcast().is_some());
        }
    }
}

/// Bob accepts no offer and locks no tokens while his claim could not go
/// out. While only the mempool is full, a bump is enough, whatever the
/// node's release.
#[test]
fn bob_commits_only_if_his_claim_could_go_out() {
    for (fee_sat, held) in [(160, too_little("claim", 161, 160, "")), (161, None)] {
        let swap = paying(fee_sat);
        let at = swap.early();
        swap.node.lock().unwrap().now = at as u64;
        let mut bob = swap.start(Role::Bob).unwrap();
        assert_eq!(holds(&mut bob, "Accept", at), held);
        assert_eq!(bob.journal.sent().is_empty(), held.is_some());
    }

    let swap = paying(1_000);
    let at = swap.early();
    let mut bob = swap.bob_may_create(at);
    // Twenty sat/vB, or 3,220 sat for the claim.
    takes(&swap, 1.0, 20.0);
    let refused = |help| too_little("claim", 3_220, 1_000, help);
    assert_eq!(holds(&mut bob, "CreateShort", at + 1), refused(BUMP));
    // A bump that never comes counts as none.
    bob.bump_spends(Bump { after: 0, ..POLICY });
    assert_eq!(holds(&mut bob, "CreateShort", at + 1), refused(BUMP));
    // This one may not pay the 4,440 sat that are missing for both.
    bob.bump_spends(Bump {
        max_fee_sat: 4_439,
        ..POLICY
    });
    assert_eq!(holds(&mut bob, "CreateShort", at + 1), refused(RAISE));
    assert_eq!(swap.contract_sends(), 0);
    bob.bump_spends(POLICY);
    assert_eq!(holds(&mut bob, "CreateShort", at + 1), None);
    assert_eq!(swap.contract_sends(), 1);

    // A child can pay no more than the claim leaves it, less its own output:
    // 4,439 sat here, or 4,440.
    for (amount_sat, held) in [(5_769, refused("")), (5_770, None)] {
        let mut agreement = bitcoin_agreement();
        agreement.bitcoin.amount_sat = amount_sat;
        let swap = Swap::new(agreement);
        takes(&swap, 1.0, 20.0);
        let mut bob = swap.bob_may_create(swap.early());
        bob.bump_spends(POLICY);
        assert_eq!(holds(&mut bob, "CreateShort", swap.early() + 1), held);
    }
}

/// Bob's Create is journaled, and no node holds it. Nothing is locked yet.
#[test]
fn a_journaled_create_that_never_left_is_asked_about() {
    let swap = paying(1_000);
    let at = swap.early();
    swap.bob_creates(at);
    takes(&swap, 1.0, 20.0);
    let mut bob = swap.start(Role::Bob).unwrap();
    let mut held = |second: i64| {
        swap.node.lock().unwrap().momentum += 1;
        holds(&mut bob, "CreateShort", at + second)
    };
    for second in 1..=6 {
        assert_eq!(held(second), too_little("claim", 3_220, 1_000, BUMP));
        assert_eq!(swap.contract_sends(), 0);
    }
    takes(&swap, 1.0, 1.0);
    for second in 7..=12 {
        assert_eq!(held(second), None);
    }
    assert_eq!(swap.contract_sends(), 1);
}

/// A party that asked for a bump commits only with a wallet that can sign
/// it, also while its spend would go out alone.
#[test]
fn a_bump_needs_a_wallet_that_signs() {
    let swap = paying(1_000);
    let at = swap.early();
    let mut bob = swap.bob_may_create(at);
    bob.bump_spends(POLICY);
    swap.bitcoin_fails(Some("signrawtransactionwithwallet"));
    let held = holds(&mut bob, "CreateShort", at + 1).unwrap();
    assert!(
        held.starts_with("the wallet that has to sign a bump of this party's claim does not: "),
        "{held}"
    );
    // The wallet answers, and holds another key.
    swap.bitcoin_fails(None);
    swap.answer(
        "signrawtransactionwithwallet",
        json!({"complete": false, "hex": "00"}),
    );
    assert!(holds(&mut bob, "CreateShort", at + 1).is_some());
    assert_eq!(swap.contract_sends(), 0);
    bob.bump = None;
    assert_eq!(holds(&mut bob, "CreateShort", at + 1), None);
    assert_eq!(swap.contract_sends(), 1);
}

/// Bob's entry is live, and by now his claim could not go out. He does not
/// tell Alice of the entry: she would unlock it, and he can still reclaim.
#[test]
fn bob_does_not_invite_an_unlock_that_he_could_not_answer() {
    let swap = paying(1_000);
    let at = swap.early();
    let id = swap.bob_creates(at);
    swap.journal(
        Role::Bob,
        at + 1,
        [Event::Confirmed {
            intent: Intent::CreateShort,
            momentum_timestamp: at + 1,
        }],
    );
    swap.entry_exists(id, at + 1);
    takes(&swap, 1.0, 20.0);
    let mut bob = swap.start(Role::Bob).unwrap();
    let mut round = |second: i64| {
        swap.node.lock().unwrap().now = (at + second) as u64;
        let _ = bob.round(at + second);
        noted(
            &mut bob,
            "holding the message about our entry: Alice would unlock it, and this Bitcoin node \
             takes this party's claim only from 3220 sat on",
        )
    };
    for second in [2, 63, 124] {
        assert!(round(second), "{second}");
        assert!(!swap.alice_told(id));
    }
    takes(&swap, 1.0, 1.0);
    assert!(!round(126));
    assert!(swap.alice_told(id));
}

/// Once the funds are locked, nothing asks what the node takes: the claim is
/// offered to it whatever it would say.
#[test]
fn a_claim_does_not_wait_for_what_the_node_says_it_takes() {
    let swap = paying(1_000);
    let at = swap.early();
    let id = swap.bob_creates(at);
    swap.entry_is_live(id, at + 1, at + 1);
    swap.bob_learns_t(id, at + 2);
    swap.answer("gettxout", Value::Null);
    takes(&swap, 100.0, 100.0);
    swap.bitcoin_fails(Some("getmempoolinfo"));
    let mut bob = swap.start(Role::Bob).unwrap();
    assert_eq!(holds(&mut bob, "ClaimBitcoin", at + 3), None);
    assert_eq!(swap.spend_sent(), Some(0));
}

/// The node refuses Bob's claim on its own. The first package pays what the
/// node asks for now, if that is more than the policy's first step: the
/// second step could come after Alice's refund. Without an answer, it pays
/// the policy's.
#[test]
fn the_first_package_pays_what_the_node_asks_for() {
    for (minimum, child_pays) in [
        // 20 sat/vB for the 272 vB of both, less the claim's own 1,000 sat.
        (Some(20.0), 4_440),
        (Some(19.001), 4_440),
        (Some(10.0), 1_720),
        (Some(1.0), 1_720),
        (None, 1_720),
    ] {
        let swap = paying(1_000);
        let at = swap.early();
        let id = swap.bob_creates(at);
        swap.entry_is_live(id, at + 1, at + 1);
        swap.bob_learns_t(id, at + 2);
        swap.answer("gettxout", json!({"value": 0.001, "confirmations": 5}));
        swap.answer("estimatesmartfee", json!({"errors": ["no data"]}));
        swap.answer("submitpackage", json!({"package_msg": "success"}));
        match minimum {
            Some(minimum) => takes(&swap, 1.0, minimum),
            None => swap.bitcoin_fails(Some("getmempoolinfo")),
        }
        let mut bob = swap.start(Role::Bob).unwrap();
        bob.bump_spends(POLICY);
        let _ = bob.round(at + 3);
        let _ = bob.round(at + 4);
        let package = swap.last_package();
        let [claim, child]: [Transaction; 2] = package
            .iter()
            .map(|text| deserialize_hex(text).unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        assert_eq!(child.input[0].previous_output.txid, claim.compute_txid());
        let paid = claim.output[0].value - child.output[0].value;
        assert_eq!(paid.to_sat(), child_pays, "{minimum:?}");
    }
}
