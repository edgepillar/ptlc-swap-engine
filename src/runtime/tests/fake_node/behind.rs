//! A NoM node that answers but does not follow its chain: its newest
//! momentum is older than the agreement's timing allows.

use super::{
    dropped::{alice_may_unlock, forget, prepared_unlock, swap},
    outage::{Swap, V1a, noted},
    *,
};
use crate::session::{
    Event, LegEnd, Witness, message::Body, tests::bitcoin_swap::bitcoin_agreement,
};

/// Put the node's newest momentum `age` seconds before `now`.
fn behind(node: &Mutex<Node>, now: i64, age: i64) {
    let mut node = node.lock().unwrap();
    node.now = (now - age) as u64;
    node.momentum += 1;
}

/// The node is syncing and has not reached the Create of entry `id`. The
/// contract has a block of someone else's by then. Returns the Create.
fn before_the_create(node: &Mutex<Node>, id: &str) -> Value {
    let mut node = node.lock().unwrap();
    node.entries.remove(id).unwrap();
    let contract = encode::address(&PTLC_CONTRACT);
    let top = json!({"hash": "ee".repeat(32), "height": 1, "address": contract,
        "confirmationDetail": node.detail()});
    node.frontiers.insert(contract, top);
    node.blocks.remove(id).unwrap()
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
        let now = swap.agreement.alice_unlock_deadline() - 5;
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

/// Her clock is past her deadline, and the chain's newest momentum is not. The
/// session goes by the chain then, and would still let her show `t`. The Unlock
/// could come too late. A journaled one stays back too.
#[test]
fn no_first_unlock_goes_out_once_her_own_clock_is_past_the_deadline() {
    for journaled in [false, true] {
        let swap = swap();
        alice_may_unlock(&swap);
        if journaled {
            prepared_unlock(&swap);
        }
        let terms = Terms::V1b(swap.agreement.clone());
        let deadline = swap.agreement.alice_unlock_deadline();
        let age = terms.skew() + 1;
        assert!(age < terms.momentum_lag());
        let mut alice = swap.start(Role::Alice).unwrap();
        behind(&swap.node, deadline, age);
        alice.round(deadline).unwrap();
        let why = "holding UnlockShort: it reveals `t`, and the local clock";
        assert!(noted(&mut alice, why), "{journaled}");
        assert!(!alice.session().revealed());
        assert_eq!(forget(&swap), 0);

        // The clock was a second ahead, and has been set right.
        behind(&swap.node, deadline - 1, age);
        alice.round(deadline - 1).unwrap();
        assert!(alice.session().revealed(), "{:?}", alice.take_notes());
        assert_eq!(forget(&swap), 1);
    }
}

/// The momentum ages while the node takes its time to answer. That counts
/// when the round reads it, and again once the block is built: no first
/// Unlock goes out over a momentum that is too old by then, and no Create.
#[test]
fn a_slow_round_ages_the_momentum() {
    let second = Duration::from_millis(1_100);
    for (slow, why) in [
        (
            "ledger.getFrontierMomentum",
            "holding UnlockShort: it reveals",
        ),
        (
            "embedded.plasma.getRequiredPoWForAccountBlock",
            "dropped UnlockShort: it reveals",
        ),
    ] {
        let swap = swap();
        alice_may_unlock(&swap);
        let lag = Terms::V1b(swap.agreement.clone()).momentum_lag();
        let now = swap.agreement.alice_unlock_deadline() - 100;
        let mut alice = swap.start(Role::Alice).unwrap();
        behind(&swap.node, now, lag);
        swap.node.lock().unwrap().slow = Some((slow, second));
        alice.round(now).unwrap();
        assert!(noted(&mut alice, why), "{slow}");
        assert!(alice.journal.prepared(Intent::UnlockShort).is_none());
        assert_eq!(forget(&swap), 0);
    }

    let swap = Swap::new(bitcoin_agreement());
    let at = swap.early();
    swap.bob_creates(at);
    let mut bob = swap.start(Role::Bob).unwrap();
    behind(
        &swap.node,
        at + 1,
        Terms::V1b(swap.agreement.clone()).momentum_lag(),
    );
    swap.node.lock().unwrap().slow = Some(("ledger.getFrontierMomentum", second));
    bob.round(at + 1).unwrap();
    assert!(noted(&mut bob, "holding CreateShort"));
    assert_eq!(swap.contract_sends(), 0);
}

/// `t` is out once her node took the Unlock. If the node then loses it and
/// falls behind, she publishes it there all the same.
#[test]
fn an_unlock_that_is_out_goes_to_a_node_that_is_behind() {
    let swap = swap();
    alice_may_unlock(&swap);
    let lag = Terms::V1b(swap.agreement.clone()).momentum_lag();
    let now = swap.agreement.alice_unlock_deadline() - 5;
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

/// In v1a, Alice's Create and Bob's wait in the same way.
#[test]
fn v1a_funds_wait_for_a_node_that_follows_the_chain() {
    let node = Arc::new(Mutex::new(Node {
        now: now() as u64,
        ..Node::default()
    }));
    let url = serve(node.clone());
    let (mut alice, mut bob) = parties(&node, &url, 1);
    let lag = alice.terms.momentum_lag();
    let at = now();
    let creates = || {
        let node = node.lock().unwrap();
        let sends = node.blocks.values().filter(|block| block["blockType"] == 2);
        sends.count()
    };
    for (alice_age, bob_age, expected) in [(lag + 1, 0, 0), (lag, lag + 1, 1), (0, lag, 2)] {
        let (mut held_alice, mut held_bob) = (false, false);
        for _ in 0..6 {
            behind(&node, at, alice_age);
            let _ = alice.round(at);
            held_alice |= noted(&mut alice, "holding CreateLong");
            behind(&node, at, bob_age);
            let _ = bob.round(at);
            held_bob |= noted(&mut bob, "holding CreateShort");
        }
        assert_eq!(creates(), expected);
        assert_eq!((held_alice, held_bob), (expected == 0, expected == 1));
    }
}

/// So does her first Unlock in v1a, also when the node is so far behind that
/// it has not reached her own Create. Were her entry gone, Bob would know
/// `t`, and she would keep nothing back.
#[test]
fn a_first_v1a_unlock_waits_for_a_node_that_follows_the_chain() {
    let V1a {
        node,
        mut alice,
        mut bob,
        at,
        ..
    } = V1a::entry_is_live();
    let lag = alice.terms.momentum_lag();
    let mut held = false;
    for _ in 0..4 {
        behind(&node, at, 0);
        let _ = bob.round(at);
        behind(&node, at, lag + 1);
        let _ = alice.round(at);
        held |= noted(&mut alice, "holding UnlockShort");
    }
    assert!(held && !alice.session().revealed());
    let create = &alice.journal.prepared_sends()[0];
    assert_eq!(create.intent, Intent::CreateLong);
    let id = encode::hex(&create.hash);
    let entry = node.lock().unwrap().entries[&id].clone();
    let create = before_the_create(&node, &id);
    behind(&node, at, lag + 1);
    let _ = alice.round(at);
    assert!(noted(&mut alice, "holding UnlockShort"));
    assert!(alice.journal.prepared(Intent::UnlockShort).is_none());
    {
        let mut node = node.lock().unwrap();
        node.entries.insert(id.clone(), entry);
        node.blocks.insert(id, create);
    }
    behind(&node, at, lag);
    let _ = alice.round(at);
    assert!(alice.session().revealed(), "{:?}", alice.take_notes());
}

/// Bob does not tell Alice of his entry either: she would unlock it, and he
/// could not read `t` on a node that is behind. That holds for a journaled
/// message too, at a start and each time it is due again.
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
        for second in [2, 63, 124] {
            behind(&swap.node, at + second, lag + 1);
            let _ = bob.round(at + second);
            assert!(noted(&mut bob, "holding the message about our entry"));
            assert!(!swap.alice_told(id), "{second}");
        }

        behind(&swap.node, at + 185, lag);
        let _ = bob.round(at + 185);
        assert!(swap.alice_told(id), "{:?}", bob.take_notes());
    }
}

/// A Reclaim commits nothing and reveals nothing. It goes to a node that is
/// behind as soon as that node has reached the expiry: before, the contract
/// would refuse it.
#[test]
fn a_reclaim_waits_only_for_the_expiry_on_the_node() {
    let swap = swap();
    let at = swap.early();
    let id = swap.bob_creates(at);
    swap.entry_is_live(id, at + 1, at + 1);
    let mut bob = swap.start(Role::Bob).unwrap();
    let before = swap.contract_sends();
    let age = 10 * bob.terms.momentum_lag();
    let late = swap.agreement.nom.expiry + age;
    behind(&swap.node, late, age + 1);
    let _ = bob.round(late);
    assert!(!noted(&mut bob, "ReclaimShort"));
    assert_eq!(swap.contract_sends(), before);
    // The session of an earlier version went by the local clock alone, and has
    // written down that the entry has expired.
    bob.journal.record(&Event::Tick, late).unwrap();
    let _ = bob.round(late);
    assert!(noted(&mut bob, "holding ReclaimShort"));
    assert_eq!(swap.contract_sends(), before);
    behind(&swap.node, late, age);
    let _ = bob.round(late);
    let notes = bob.take_notes();
    assert_eq!(swap.contract_sends(), before + 1, "{notes:?}");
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

/// Bob's node lost its data and is syncing again. It has no entry of his,
/// because it has not reached his Create: he does not take that for an
/// Unlock, which would end the session with his funds in the contract. The
/// entry is gone once the node has the contract's receive of the Create.
#[test]
fn an_entry_a_syncing_node_has_not_reached_is_not_gone() {
    let swap = swap();
    let at = swap.early();
    let id = swap.bob_creates(at);
    swap.entry_is_live(id, at + 1, at + 1);
    let mut bob = swap.start(Role::Bob).unwrap();
    bob.round(at + 1).unwrap();
    assert_eq!(bob.session().summary().short, LegEnd::Open);

    let id = encode::hex(&id);
    let mut create = before_the_create(&swap.node, &id);
    let received = create["pairedAccountBlock"].take();
    for reached in [None, Some(create.clone())] {
        if let Some(create) = reached {
            swap.node.lock().unwrap().blocks.insert(id.clone(), create);
        }
        let _ = bob.round(at + 2);
        let notes = bob.take_notes();
        assert_eq!(bob.session().summary().short, LegEnd::Open, "{notes:?}");
    }

    create["pairedAccountBlock"] = received;
    swap.node.lock().unwrap().blocks.insert(id, create);
    let _ = bob.round(at + 3);
    let notes = bob.take_notes();
    assert_eq!(bob.session().summary().short, LegEnd::Redeemed, "{notes:?}");
}

/// Bob's entry is gone. Before he could read whether his Reclaim took it,
/// his node was changed for one that is still syncing. It knows no Reclaim,
/// which says nothing: he asks again until it has removed the entry too.
#[test]
fn a_verdict_waits_for_a_node_that_has_removed_the_entry() {
    let swap = swap();
    let at = swap.early();
    let id = swap.bob_creates(at);
    swap.entry_is_live(id, at + 1, at + 1);
    let late = swap.late();
    behind(&swap.node, late, 0);
    let mut bob = swap.start(Role::Bob).unwrap();
    let _ = bob.round(late);
    let reclaim = bob.journal.prepared_sends().last().unwrap().clone();
    assert_eq!(reclaim.intent, Intent::ReclaimShort);
    let gone = Event::Entry {
        leg: LegId::Short,
        id,
        entry: None,
    };
    assert!(bob.record(gone, late).unwrap());

    let (id, reclaim) = (encode::hex(&id), encode::hex(&reclaim.hash));
    let entry = swap.node.lock().unwrap().entries[&id].clone();
    let create = before_the_create(&swap.node, &id);
    let mut taken = swap.node.lock().unwrap().blocks.remove(&reclaim).unwrap();
    for reached in [false, true] {
        if reached {
            let mut node = swap.node.lock().unwrap();
            node.blocks.insert(id.clone(), create.clone());
            node.entries.insert(id.clone(), entry.clone());
        }
        let _ = bob.round(late + 1);
        let notes = bob.take_notes();
        assert_eq!(bob.session().summary().short, LegEnd::Open, "{notes:?}");
    }

    taken["pairedAccountBlock"] = json!({"height": 6, "descendantBlocks": [
        {"toAddress": encode::address(&swap.agreement.bob.account), "amount": "1"}]});
    {
        let mut node = swap.node.lock().unwrap();
        node.entries.clear();
        node.blocks.insert(reclaim, taken);
    }
    let _ = bob.round(late + 2);
    let notes = bob.take_notes();
    assert_eq!(
        bob.session().summary().short,
        LegEnd::Reclaimed,
        "{notes:?}"
    );
}
