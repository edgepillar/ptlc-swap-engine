//! A NoM node that answers but does not follow its chain: its newest
//! momentum is older than the agreement's timing allows.

use super::{
    dropped::{alice_may_unlock, forget, prepared_unlock, swap},
    outage::{Swap, V1a, noted},
    *,
};
use crate::session::{Event, Witness, message::Body, tests::bitcoin_swap::bitcoin_agreement};

/// Put the node's newest momentum `age` seconds before `now`.
fn behind(node: &Mutex<Node>, now: i64, age: i64) {
    let mut node = node.lock().unwrap();
    node.now = (now - age) as u64;
    node.momentum += 1;
}

/// Alice's node is behind, or cut off from its peers. It would take her
/// Unlock, and nobody can tell when the chain will confirm it. She keeps it
/// back, a journaled one too, until the node follows the chain again.
#[test]
fn a_first_unlock_waits_for_a_node_that_follows_the_chain() {
    for journaled in [false, true] {
        let swap = swap();
        alice_may_unlock(&swap);
        if journaled {
            prepared_unlock(&swap);
        }
        let lag = Terms::V1b(swap.agreement.clone()).momentum_lag();
        let now = swap.agreement.alice_unlock_deadline() - 1;
        let mut alice = swap.start(Role::Alice).unwrap();
        behind(&swap.node, now, lag + 1);
        alice.round(now).unwrap();
        assert!(noted(&mut alice, "holding UnlockShort"), "{journaled}");
        assert!(!alice.session().revealed());
        assert_eq!(forget(&swap), 0);

        behind(&swap.node, now, lag);
        alice.round(now).unwrap();
        assert!(alice.session().revealed(), "{:?}", alice.take_notes());
        assert_eq!(forget(&swap), 1);
    }
}

/// `t` is out once her node took the Unlock. If the node then loses it and
/// falls behind, she publishes it there all the same.
#[test]
fn an_unlock_that_is_out_goes_to_a_node_that_is_behind() {
    let swap = swap();
    alice_may_unlock(&swap);
    let lag = Terms::V1b(swap.agreement.clone()).momentum_lag();
    let now = swap.agreement.alice_unlock_deadline() - 1;
    let mut alice = swap.start(Role::Alice).unwrap();
    behind(&swap.node, now, 0);
    alice.round(now).unwrap();
    assert_eq!(forget(&swap), 1);
    behind(&swap.node, now, lag + 1);
    alice.round(now).unwrap();
    assert_eq!(forget(&swap), 1, "{:?}", alice.take_notes());
}

/// A party that cannot follow the chain does not commit its funds: Bob's
/// Create and Alice's funding wait, new and journaled ones.
#[test]
fn funds_are_committed_only_while_the_node_follows_the_chain() {
    let lag = Terms::V1b(bitcoin_agreement()).momentum_lag();

    let swap = Swap::new(bitcoin_agreement());
    let at = swap.early();
    swap.bob_creates(at);
    let mut bob = swap.start(Role::Bob).unwrap();
    behind(&swap.node, at + 1, lag + 1);
    bob.round(at + 1).unwrap();
    assert!(noted(&mut bob, "holding CreateShort"));
    assert_eq!(swap.contract_sends(), 0);
    behind(&swap.node, at + 2, lag);
    let _ = bob.round(at + 2);
    assert_eq!(swap.contract_sends(), 1, "{:?}", bob.take_notes());

    for journaled in [false, true] {
        let swap = Swap::new(bitcoin_agreement());
        let at = swap.agreement.alice_fund_deadline() - 300;
        if journaled {
            swap.alice_funds();
        } else {
            swap.alice_may_fund(at);
        }
        let mut alice = swap.start(Role::Alice).unwrap();
        behind(&swap.node, at + 1, lag + 1);
        let _ = alice.round(at + 1);
        assert!(noted(&mut alice, "holding FundBitcoin"));
        assert!(swap.broadcast().is_none());
        behind(&swap.node, at + 2, lag);
        let _ = alice.round(at + 2);
        assert!(swap.broadcast().is_some(), "{:?}", alice.take_notes());
    }
}

/// Bob does not tell Alice of his entry either: she would unlock it, and he
/// could not read `t` on a node that is behind. That holds for a journaled
/// message at a start, too.
#[test]
fn bob_does_not_invite_an_unlock_while_his_node_is_behind() {
    for journaled in [false, true] {
        let swap = Swap::new(bitcoin_agreement());
        let lag = Terms::V1b(swap.agreement.clone()).momentum_lag();
        let at = swap.early();
        let id = swap.bob_creates(at);
        if journaled {
            swap.entry_is_live(id, at + 1, at + 1);
        } else {
            let intent = Intent::CreateShort;
            swap.journal(
                Role::Bob,
                at + 1,
                [Event::Confirmed {
                    intent,
                    momentum_timestamp: at + 1,
                }],
            );
            swap.entry_exists(id, at + 1);
        }
        behind(&swap.node, at + 2, lag + 1);
        let mut bob = swap.start_at(Role::Bob, at + 2).unwrap();
        let _ = bob.round(at + 2);
        assert!(noted(&mut bob, "holding the message about our entry"));
        assert!(!swap.alice_told(id));

        behind(&swap.node, at + 63, lag);
        let _ = bob.round(at + 63);
        assert!(swap.alice_told(id), "{:?}", bob.take_notes());
    }
}

/// Bob knows `t`. His own Unlock takes his side and reveals nothing new, so
/// it goes to a node that is behind, too: it may still get through.
#[test]
fn bob_claims_on_a_node_that_is_behind() {
    let V1a {
        node,
        mut alice,
        mut bob,
        agreement,
        id,
        at,
        ..
    } = V1a::entry_is_live();
    bob.round(at).unwrap();
    let pre_signature = bob
        .journal
        .sent()
        .iter()
        .find_map(|body| match body {
            Body::ShortFunded { pre_signature, .. } => Some(*pre_signature),
            _ => None,
        })
        .unwrap();
    let unlock = Publish::Unlock {
        leg: LegId::Short,
        entry_id: id,
        witness: Witness::CompleteWithSecret { pre_signature },
    };
    let (block, _) = alice.build_block(unlock).unwrap();
    let learned = Event::UnlockSend {
        leg: LegId::Short,
        hash: block.hash(),
        sender: agreement.alice.account,
        amount: [0; 32],
        data: block.template().data.clone(),
        confirmed_at: Some(at),
    };
    assert!(bob.record(learned, at).unwrap());

    let lag = bob.terms.momentum_lag();
    behind(&node, at + 1, lag + 1);
    bob.round(at + 1).unwrap();
    let notes = bob.take_notes();
    assert!(
        bob.journal
            .prepared_sends()
            .iter()
            .any(|send| send.intent == Intent::UnlockLong),
        "{notes:?}"
    );
    let mine = encode::address(&agreement.bob.account);
    let node = node.lock().unwrap();
    let sent = node.blocks.values().filter(|block| {
        block["address"] == *mine && block["toAddress"] == encode::address(&PTLC_CONTRACT)
    });
    assert_eq!(sent.count(), 2, "his Create and his Unlock: {notes:?}");
}
