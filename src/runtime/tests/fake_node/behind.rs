//! A NoM node that answers but does not follow its chain: its newest
//! momentum is older than the agreement's timing allows, or its last ones came
//! too slowly for the chain that most pillars make.

use super::{
    dropped::{alice_may_unlock, forget, forget_sends, prepared_unlock, swap},
    outage::{Swap, V1a, noted},
    *,
};
use crate::{
    runtime::{
        clock,
        nodes::{self, Head, Lag},
    },
    session::{Event, LegEnd, Witness, message::Body, tests::bitcoin_swap::bitcoin_agreement},
};

/// Put the node's newest momentum `age` seconds before `now`.
fn behind(node: &Mutex<Node>, now: i64, age: i64) {
    let mut node = node.lock().unwrap();
    node.now = (now - age) as u64;
    node.momentum += 1;
}

/// Its newest momentum is from `now`, and the last twelve took so many seconds.
fn slow(node: &Mutex<Node>, now: i64, took: u64) {
    behind(node, now, 0);
    node.lock().unwrap().twelve_took = Some(took);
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

/// The node of a pillar can be on a branch that this pillar alone makes. Each of
/// its momentums is new then, and they come slowly. It gets no Create, no
/// funding and no Unlock that shows `t`, and Bob tells Alice nothing of his entry.
#[test]
fn a_branch_that_few_pillars_make_is_not_the_chain() {
    let why = "its last 12 momentums took 241 s, and they should take 120 s";
    for journaled in [false, true] {
        let swap = swap();
        alice_may_unlock(&swap);
        if journaled {
            prepared_unlock(&swap);
        }
        let now = swap.agreement.alice_unlock_deadline() - 5;
        let mut alice = swap.start(Role::Alice).unwrap();
        slow(&swap.node, now, 241);
        alice.round(now).unwrap();
        let held = "holding UnlockShort: it reveals `t`, and the NoM node may not follow the chain";
        assert!(noted(&mut alice, &format!("{held}: {why}")), "{journaled}");
        assert!(!alice.session().revealed());
        assert_eq!(forget(&swap), 0);

        slow(&swap.node, now, 240);
        alice.round(now).unwrap();
        assert!(alice.session().revealed(), "{:?}", alice.take_notes());
        assert_eq!(forget(&swap), 1);
    }

    let swap = Swap::new(bitcoin_agreement());
    let at = swap.early();
    swap.bob_creates(at);
    let mut bob = swap.start(Role::Bob).unwrap();
    slow(&swap.node, at + 1, 241);
    bob.round(at + 1).unwrap();
    assert!(noted(&mut bob, "holding CreateShort"));
    assert_eq!(swap.contract_sends(), 0);
    slow(&swap.node, at + 2, 240);
    let _ = bob.round(at + 2);
    assert_eq!(swap.contract_sends(), 1, "{:?}", bob.take_notes());

    let swap = Swap::new(bitcoin_agreement());
    let at = swap.agreement.alice_fund_deadline() - 300;
    swap.alice_may_fund(at);
    let mut alice = swap.start(Role::Alice).unwrap();
    slow(&swap.node, at + 1, 241);
    let _ = alice.round(at + 1);
    assert!(noted(&mut alice, "holding FundBitcoin"));
    assert!(swap.broadcast().is_none());

    let swap = Swap::new(bitcoin_agreement());
    let at = swap.early();
    let id = swap.bob_creates(at);
    swap.entry_is_live(id, at + 1, at + 1);
    slow(&swap.node, at + 2, 241);
    let mut bob = swap.start_at(Role::Bob, at + 2).unwrap();
    let _ = bob.round(at + 2);
    assert!(noted(&mut bob, "holding the message about our entry"));
    assert!(!swap.alice_told(id));
}

/// In v1b, Bob needs nothing of that message to read `t`. So it also waits for the node
/// once his entry has expired.
#[test]
fn a_v1b_message_waits_for_the_node_also_after_the_expiry() {
    for took in [241, 240] {
        let swap = Swap::new(bitcoin_agreement());
        let at = swap.early();
        let id = swap.bob_creates(at);
        swap.bob_has_seen_entry(id, at + 1);
        swap.entry_exists(id, at + 1);
        let late = swap.late();
        slow(&swap.node, late, took);
        let mut bob = swap.start_at(Role::Bob, late).unwrap();
        let _ = bob.round(late);
        let held = noted(&mut bob, "holding the message about our entry");
        assert_eq!((held, swap.alice_told(id)), (took == 241, took == 240));
    }
}

/// What such a branch confirms can all be gone once the node is back on the chain.
/// So his Create does not count there. Once it has expired, he waits for that no
/// more: Alice may have his entry, and then he has to answer.
#[test]
fn a_create_counts_on_a_slow_branch_only_once_it_has_expired() {
    let told = "the NoM node may not follow the chain: its last 12 momentums took 241 s";
    let expiry = bitcoin_agreement().nom.expiry;
    for (after, took, counts) in [(3, 241, false), (3, 240, true), (expiry, 241, true)] {
        let swap = Swap::new(bitcoin_agreement());
        let at = swap.early();
        swap.bob_creates(at);
        let mut bob = swap.start(Role::Bob).unwrap();
        swap.node.lock().unwrap().depth = Some(0);
        slow(&swap.node, at + 1, 240);
        let _ = bob.round(at + 1);
        assert_eq!(swap.contract_sends(), 1);
        assert!(!noted(&mut bob, "CreateShort confirmed"));
        swap.node.lock().unwrap().depth = None;
        swap.entry_exists(bob.session().own_entry().unwrap(), at + 2);
        let now = expiry.min(at + after);
        slow(&swap.node, now, took);
        let _ = bob.round(now);
        let notes = bob.take_notes();
        let says = |what: &str| notes.iter().any(|note| note.starts_with(what));
        assert_eq!(
            says("CreateShort confirmed"),
            counts,
            "{now} {took} {notes:?}"
        );
        assert_eq!(says(told), took == 241, "{notes:?}");
        // Nothing of such a branch is noted as final either.
        assert_eq!(bob.watch.momentums.is_empty(), took == 241);
    }
}

/// No momentum of such a branch says that it is too late for her Unlock for good.
#[test]
fn a_slow_branch_gives_no_unlock_up() {
    let swap = swap();
    alice_may_unlock(&swap);
    let mut alice = swap.start(Role::Alice).unwrap();
    let deadline = swap.agreement.alice_unlock_deadline();
    slow(&swap.node, deadline - 5, 120);
    alice.round(deadline - 5).unwrap();
    assert!(alice.session().revealed());
    forget_sends(&swap, Role::Alice);
    alice.assumes_final = false;
    // It goes by the momentum with 36 above it.
    let from = swap.agreement.reclaim_from();
    for (now, twelve_took, is_over) in [
        (from + 760, 252, false),
        (from + 719, 240, false),
        (from + 359, 120, false),
        (from + 360, 120, true),
    ] {
        slow(&swap.node, now, twelve_took);
        alice.round(now).unwrap();
        assert_eq!(
            noted(&mut alice, "too late for good"),
            is_over,
            "{now} {twelve_took}"
        );
    }
}

/// Only a branch that the node has given up had his Create, and his journal has it
/// confirmed. Once his entry has expired, no chain can take that Create any more, and
/// he waits for nothing. He goes by a chain that most pillars make, as it is at the
/// same moment. The same holds if his journal has only the entry, and not if it has
/// neither: then the Create goes out again, or he waits until his node takes it.
#[test]
fn a_create_that_the_chain_never_took_ends_the_leg() {
    let from = bitcoin_agreement().reclaim_from();
    let is_over = |now: i64, twelve_took: u64, there: &str| {
        let swap = Swap::new(bitcoin_agreement());
        let at = swap.early();
        let id = swap.bob_creates(at);
        match there {
            "nothing but a sent Create" => {}
            "a Create that the node refuses" => swap.node.lock().unwrap().refuses = true,
            "nothing but a seen entry" => swap.bob_has_seen_entry(id, at + 1),
            _ => swap.entry_is_live(id, at + 1, at + 1),
        }
        let id = encode::hex(&id);
        {
            let mut node = swap.node.lock().unwrap();
            if there != "the entry" {
                node.entries.remove(&id);
            }
            if there != "the block" {
                node.blocks.remove(&id);
            }
        }
        let mut bob = swap.start(Role::Bob).unwrap();
        bob.assumes_final = false;
        slow(&swap.node, now, twelve_took);
        let round = bob.round(now);
        let is_wrong = matches!(round, Err(RuntimeError::Fault(_)));
        assert!(!is_wrong, "{there}: {round:?}");
        let is_told = noted(&mut bob, "was only in a branch that the node has given up");
        let short = bob.session().summary().short;
        // The contract pays back one that goes out again, and that ends the leg too.
        let not_funded = is_told || there == "nothing but a sent Create";
        assert_eq!(short == LegEnd::NotFunded, not_funded, "{short:?} {there}");
        is_told
    };
    for (now, twelve_took, there, expected) in [
        (from + 360, 120, "nothing", true),
        (from + 359, 120, "nothing", false),
        (from + 720, 240, "nothing", true),
        (from + 732, 244, "nothing", false),
        (from + 360, 120, "the block", false),
        (from + 360, 120, "the entry", false),
        (from + 360, 120, "nothing but a seen entry", true),
        (from + 360, 120, "nothing but a sent Create", false),
        (from + 360, 120, "a Create that the node refuses", false),
    ] {
        let given = is_over(now, twelve_took, there);
        assert_eq!(given, expected, "{} {twelve_took} {there}", now - from);
    }
}

/// What ends a leg needs six confirmations at least, and the momentums above it
/// have to keep half the pace. Those below it do not count: most pillars can have
/// made them.
#[test]
fn what_ends_a_leg_needs_momentums_above_it_that_keep_the_pace() {
    let slow = Lag::Slow {
        momentums: 12,
        took: 241,
    };
    for (above, took, required, slow, settles) in [
        (4, 40, 1, None, false),
        (5, 50, 1, None, true),
        (5, 100, 6, Some(slow), true),
        (5, 101, 1, None, false),
        (6, 60, 8, None, false),
        (7, 140, 8, None, true),
        (11, 220, 1, Some(slow), true),
        (11, 221, 1, None, false),
        (12, 9_000, 1, None, true),
        (12, 120, 1, Some(slow), false),
        (12, 120, 14, None, false),
    ] {
        let (height, time) = (500, 1_800_000_000);
        let head = Head { height, time, slow };
        let given = head.settles(height - above, time - took, required);
        assert_eq!(given, settles, "{above} {took} {required}");
        // One that came after the newest momentum was read.
        assert!(!head.settles(height + 1, time, required));
    }
}

/// The party reads of it every ten minutes, and not in each round.
#[test]
fn a_party_reads_every_ten_minutes_that_its_node_may_not_follow() {
    let swap = Swap::new(bitcoin_agreement());
    let at = swap.early();
    swap.bob_creates(at);
    let mut bob = swap.start(Role::Bob).unwrap();
    slow(&swap.node, at + 1, 240);
    let _ = bob.round(at + 1);
    let told = "start it with the --rpc of another node";
    assert!(!noted(&mut bob, told));
    for (ago, is_told) in [(None, true), (Some(590), false), (Some(600), true)] {
        bob.told_of_slow = ago.map(|ago| clock() - Duration::from_secs(ago));
        slow(&swap.node, at + 2, 241);
        let _ = bob.round(at + 2);
        assert_eq!(noted(&mut bob, told), is_told, "{ago:?}");
    }
}

/// The genesis says nothing of the pace: it can be from long before the second
/// momentum. And a node that does not show a momentum below its newest one
/// contradicts itself, which says nothing good.
#[test]
fn the_pace_of_a_node_is_read_from_its_last_momentums() {
    let at = now();
    // `shown` is another momentum of the node, and how long before the newest one
    // it was made.
    let lag = |height: u64, age: i64, shown: Option<(u64, i64)>| {
        let newest = at - age;
        let other = shown.map(|(height, took)| (height, newest - took));
        let only = [(height, newest)].into_iter().chain(other).collect();
        let node = Node {
            only,
            ..Node::default()
        };
        let node = NomClient::new(&serve(Arc::new(Mutex::new(node))), Limits::default()).unwrap();
        let head = node.frontier_momentum().unwrap();
        nodes::lag(None, &node, &head, at).map_err(|error| error.to_string())
    };
    let slow = |momentums, took| Ok(Some(Lag::Slow { momentums, took }));
    for height in [1, 2] {
        assert_eq!(lag(height, 0, None), Ok(None));
    }
    for (height, from, momentums) in [(3, 2, 1), (14, 2, 12), (15, 3, 12), (500, 488, 12)] {
        assert_eq!(lag(height, 0, Some((from, 240))), Ok(None));
        assert_eq!(lag(height, 360, Some((from, 241))), slow(momentums, 241));
        assert_eq!(lag(height, 361, None), Ok(Some(Lag::Since(at - 361))));
    }
    // A clock that went back does not make them slow.
    assert_eq!(lag(500, 0, Some((488, -5))), Ok(None));
    let nothing = lag(500, 0, Some((487, 120)));
    assert_eq!(nothing, Err("malformed NoM RPC response".to_owned()));
}
