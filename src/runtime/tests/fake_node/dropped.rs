//! A send, mostly Alice's Unlock, that a reorganization drops before it has
//! the agreement's confirmations.

use std::rc::Rc;

use super::{
    outage::{Swap, V1a, noted},
    *,
};
use crate::{
    nom::{abi, amount_from_u128},
    runtime::WORK_BUDGET,
    session::{
        Action, EntryView, Event, LegEnd, message::Body, tests::bitcoin_swap::bitcoin_agreement,
        v1b,
    },
};

pub(super) const ENTRY: [u8; 32] = [0x77; 32];

/// From here on, this thread has the clock and the random numbers of a simulated
/// world, and tries so many hashes a second, however fast the machine is. What a
/// search finds is still a matter of luck: a block has the time of the real
/// clock, and its hash is new in each run.
pub(super) fn searches(seed: u64, hashes: u64) -> simulated::Stay {
    let stay = simulated::enter(seed, Rc::new(|host, _, _| panic!("{host}")));
    simulated::hash_rate(hashes);
    stay
}

/// A v1b swap whose NoM sends need two confirmations.
pub(super) fn swap() -> Swap {
    let mut agreement = bitcoin_agreement();
    agreement.confirmations = 2;
    let swap = Swap::new(agreement);
    swap.node.lock().unwrap().depth = Some(2);
    swap
}

/// Alice funded, and Bob's entry is live for her: she asks for her Unlock.
/// From now on, the node confirms a block it takes once.
pub(super) fn alice_may_unlock(swap: &Swap) {
    let at = swap.alice_funds() + 60;
    let alice = Keystore::open(&swap.folders[Role::Alice as usize]).unwrap();
    let (vout, template, pre_signature) =
        v1b::pre_sign_claim(&swap.agreement, &swap.funding, alice.bitcoin(), &[0xaa; 32]).unwrap();
    let nom = &swap.agreement.nom;
    let entry = EntryView {
        id: ENTRY,
        creator: swap.agreement.bob.account,
        token: nom.token,
        amount: amount_from_u128(nom.amount),
        expiration_time: nom.expiry,
        point_type: 2,
        point_lock: swap.agreement.adaptor.to_vec(),
        destination: swap.agreement.alice.account,
    };
    swap.journal(
        Role::Alice,
        at,
        [
            Event::BitcoinTx {
                intent: Intent::FundBitcoin,
                confirmations: Some(2),
            },
            Event::Sent {
                body: Body::BtcFunded {
                    funding: swap.funding.clone(),
                    vout,
                    template,
                    pre_signature,
                },
            },
            Event::Received {
                body: Body::NomFunded { entry_id: ENTRY },
            },
            Event::Entry {
                leg: LegId::Short,
                id: ENTRY,
                entry: Some(entry),
            },
        ],
    );
    swap.entry_exists(ENTRY, at);
    swap.answer(
        "getrawtransaction",
        json!({"confirmations": 5, "blockhash": "ab".repeat(32)}),
    );
    swap.answer("getblockheader", json!({"confirmations": 5, "height": 196}));
    swap.answer("gettxout", json!({"value": 0.001}));
    swap.node.lock().unwrap().depth = Some(1);
}

/// One round, with the chain's clock at `now` too, under a new momentum. That is
/// there at once here, so the party cannot tell when the next one is due, and
/// waits for none ([`Pace`](crate::runtime::outbid::Pace)).
pub(super) fn round(swap: &Swap, party: &mut Runtime<Mailbox>, now: i64) {
    party.pace = None;
    {
        let mut node = swap.node.lock().unwrap();
        node.now = now as u64;
        node.momentum += 1;
    }
    party.round(now).unwrap();
}

/// Alice's Unlock, prepared and journaled before her deadline by a process
/// that then stopped. Whether the node took it is left to the caller.
pub(super) fn prepared_unlock(swap: &Swap) -> Vec<u8> {
    let before = swap.agreement.alice_unlock_deadline() - 1;
    swap.node.lock().unwrap().now = before as u64;
    let mut alice = swap.start(Role::Alice).unwrap();
    let unlock = Publish::Unlock {
        leg: LegId::Short,
        entry_id: ENTRY,
        witness: crate::session::Witness::Scalar,
    };
    let (block, signed) = alice.build_block(unlock).unwrap();
    let event = Event::Prepared {
        intent: Intent::UnlockShort,
        hash: block.hash(),
        signed: signed.clone(),
    };
    assert!(alice.record(event, before).unwrap());
    signed
}

pub(super) fn account(swap: &Swap, role: Role) -> String {
    encode::address(match role {
        Role::Alice => &swap.agreement.alice.account,
        Role::Bob => &swap.agreement.bob.account,
    })
}

/// Forget every block of Alice's, as go-zenon does when it rolls back a
/// momentum that holds them, or that they acknowledge. Returns how many of
/// them called the contract.
pub(super) fn forget(swap: &Swap) -> usize {
    forget_sends(swap, Role::Alice).len()
}

/// As [`forget`], for `role`. Returns the blocks that called the contract.
pub(super) fn forget_sends(swap: &Swap, role: Role) -> Vec<Value> {
    let account = account(swap, role);
    let mut node = swap.node.lock().unwrap();
    let sent = |block: &Value| block["address"] == *account && block["blockType"] == 2;
    let held = node.blocks.values().chain(&node.pool);
    let held = held.filter(|block| sent(block)).cloned().collect();
    node.blocks.retain(|_, block| !sent(block));
    node.pool.retain(|block| !sent(block));
    node.frontiers.remove(&account);
    held
}

/// Another node still had `role`'s `block`, and a momentum of time `now`
/// holds it, under two in all. It takes its place on the account's chain.
fn comes_back(swap: &Swap, role: Role, mut block: Value, now: i64) {
    forget_sends(swap, role);
    let mut node = swap.node.lock().unwrap();
    node.now = now as u64;
    node.depth = Some(2);
    block["confirmationDetail"] = node.detail();
    let (hash, address) = (block["hash"].clone(), block["address"].clone());
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    node.frontiers.insert(text(&address), block.clone());
    node.blocks.insert(text(&hash), block);
}

/// The block that calls the contract at the top of `role`'s chain, as its
/// node reads it.
pub(super) fn on_top(swap: &Swap, role: Role) -> Option<Value> {
    let node = swap.node.lock().unwrap();
    let top = node.frontiers.get(&account(swap, role))?;
    (top["blockType"] == 2).then(|| top.clone())
}

/// `block` calls the contract as `earlier` did, at the same height of the
/// same chain, and is another block.
pub(super) fn assert_in_place_of(block: &Value, earlier: &Value, context: &str) {
    assert_ne!(block["hash"], earlier["hash"], "{context}");
    for field in ["address", "height", "previousHash", "data", "amount"] {
        assert_eq!(block[field], earlier[field], "{field}: {context}");
    }
}

pub(super) fn hash_of(block: &Value) -> [u8; 32] {
    crate::rpc::as_hex::<32>(block["hash"].as_str().unwrap()).unwrap()
}

/// Alice's node took her Unlock in time, and a reorganization drops it past
/// her deadline. `t` is out, so she sends it again, after a restart too,
/// until the chain reaches the expiry. It goes out as a new block: a node
/// offers one to each peer once, so the old one would get nowhere.
#[test]
fn an_unlock_the_node_took_goes_out_again_until_the_expiry() {
    for (pool_only, restart) in [(false, false), (false, true), (true, false), (true, true)] {
        let swap = swap();
        alice_may_unlock(&swap);
        swap.node.lock().unwrap().pool_only = pool_only;
        let (deadline, expiry) = (
            swap.agreement.alice_unlock_deadline(),
            swap.agreement.nom.expiry,
        );
        let mut alice = swap.start(Role::Alice).unwrap();
        round(&swap, &mut alice, deadline - 5);
        assert!(alice.session().revealed());
        let mut seen = vec![on_top(&swap, Role::Alice).unwrap()];
        for (now, again) in [(deadline, true), (expiry - 5, true), (expiry, false)] {
            assert_eq!(forget(&swap), 1, "{now}");
            if restart {
                drop(alice);
                alice = swap.start(Role::Alice).unwrap();
            }
            round(&swap, &mut alice, now);
            let context = format!("{now}: {:?}", alice.take_notes());
            assert_eq!(context.contains("holding UnlockShort"), !again, "{context}");
            let Some(unlock) = on_top(&swap, Role::Alice) else {
                assert!(!again, "{context}");
                break;
            };
            assert!(again, "{context}");
            for earlier in &seen {
                assert_in_place_of(&unlock, earlier, &context);
            }
            // While the node holds it, it stays the same.
            round(&swap, &mut alice, now + 1);
            let top = on_top(&swap, Role::Alice).unwrap();
            assert_eq!(top["hash"], unlock["hash"]);
            seen.push(unlock);
        }
        assert_eq!(seen.len(), 3);
    }
}

/// The node's answer is enough: a reorganization can drop the Unlock before
/// Alice reads it back. A node that loses each block she gives it gets the
/// next one only after some rounds.
#[test]
fn an_unlock_counts_as_out_once_the_node_took_it() {
    for journaled in [false, true] {
        let swap = swap();
        alice_may_unlock(&swap);
        if journaled {
            prepared_unlock(&swap);
        }
        let deadline = swap.agreement.alice_unlock_deadline();
        let mut alice = swap.start(Role::Alice).unwrap();
        swap.node.lock().unwrap().loses = true;
        round(&swap, &mut alice, deadline - 5);
        assert!(alice.session().revealed(), "journaled before: {journaled}");
        let replaced = |alice: &Runtime<Mailbox>| {
            let sends = alice.journal.prepared_sends().iter();
            sends.last().unwrap().earlier.len()
        };
        let first = replaced(&alice);
        assert_eq!(first, usize::from(journaled));
        let mut rounds = Vec::new();
        for second in 0..40 {
            let before = replaced(&alice);
            round(&swap, &mut alice, deadline + second);
            if replaced(&alice) > before {
                rounds.push(second);
            }
        }
        // The first is replaced at once, and the next ones once they were
        // missing 3, 6 and 12 times. A round looks for the block it has just
        // signed once more. The one that another process had signed was
        // replaced a round sooner.
        let expected: &[i64] = if journaled {
            &[1, 6, 17]
        } else {
            &[0, 2, 7, 18]
        };
        assert_eq!(rounds, expected);
        // The next one stays, and once she saw that, a drop is made good at
        // once again.
        swap.node.lock().unwrap().loses = false;
        for second in 40..45 {
            round(&swap, &mut alice, deadline + second);
        }
        assert_eq!(forget(&swap), 1, "{:?}", alice.take_notes());
        round(&swap, &mut alice, deadline + 45);
        assert_eq!(forget(&swap), 1, "{:?}", alice.take_notes());
    }
}

/// An Unlock that was journaled and that the node never took has revealed
/// nothing. Past the deadline it stays here, whether the node is asked for
/// the first time or refused it before.
#[test]
fn an_unlock_the_node_never_took_stays_back_past_the_deadline() {
    let deadline = swap().agreement.alice_unlock_deadline();
    for refused in [false, true] {
        let swap = swap();
        alice_may_unlock(&swap);
        if !refused {
            prepared_unlock(&swap);
        }
        let mut alice = swap.start(Role::Alice).unwrap();
        if refused {
            swap.node.lock().unwrap().refuses = true;
            for second in (5..=10).rev() {
                round(&swap, &mut alice, deadline - second);
                assert!(noted(&mut alice, "publish refused"));
            }
            swap.node.lock().unwrap().refuses = false;
        }
        for second in 0..5 {
            round(&swap, &mut alice, deadline + second);
        }
        assert!(!alice.session().revealed());
        assert_eq!(forget(&swap), 0, "{:?}", alice.take_notes());
    }
}

/// Bob's Create and his Reclaim go out as new blocks too, as soon as his
/// node has dropped them. A Create that another process journaled is
/// replaced at a start: that process may have published it.
#[test]
fn a_dropped_create_or_reclaim_is_replaced_at_once() {
    let swap = swap();
    let at = swap.early();
    let journaled = swap.bob_creates(at);
    swap.node.lock().unwrap().depth = Some(1);
    let mut bob = swap.start(Role::Bob).unwrap();
    round(&swap, &mut bob, at + 1);
    let create = on_top(&swap, Role::Bob).unwrap();
    assert_ne!(hash_of(&create), journaled);
    round(&swap, &mut bob, at + 2);
    assert_eq!(forget_sends(&swap, Role::Bob).len(), 1);
    round(&swap, &mut bob, at + 3);
    let again = on_top(&swap, Role::Bob).unwrap();
    assert_in_place_of(&again, &create, &format!("{:?}", bob.take_notes()));
    drop(bob);

    // The entry is his last Create's, and Alice never unlocks it.
    let id = hash_of(&again);
    swap.node.lock().unwrap().depth = Some(2);
    swap.entry_is_live(id, at + 4, at + 4);
    swap.node.lock().unwrap().depth = Some(1);
    let late = swap.late();
    let mut bob = swap.start(Role::Bob).unwrap();
    round(&swap, &mut bob, late);
    let reclaim = on_top(&swap, Role::Bob).unwrap();
    assert_ne!(reclaim["data"], again["data"]);
    round(&swap, &mut bob, late + 1);
    assert!(!forget_sends(&swap, Role::Bob).is_empty());
    swap.entry_exists(id, late + 2);
    round(&swap, &mut bob, late + 2);
    let again = on_top(&swap, Role::Bob).unwrap();
    assert_ne!(again["hash"], reclaim["hash"], "{:?}", bob.take_notes());
    assert_eq!(again["data"], reclaim["data"]);
}

/// The contract has executed Bob's Reclaim, and his node shows that and the
/// missing entry at once. He looks at his own sends before the entry counts
/// as gone. Otherwise he would take the Reclaim for not executed, and wait
/// for an Unlock for good. The block that executed can be one that he had
/// replaced, and that a peer brought back after the reorganization.
#[test]
fn bob_s_reclaim_is_seen_before_his_entry_counts_as_gone() {
    for replaced in [false, true] {
        let swap = swap();
        let own = account(&swap, Role::Bob);
        let at = swap.early();
        let id = swap.bob_creates(at);
        swap.entry_is_live(id, at + 1, at + 1);
        swap.node.lock().unwrap().depth = Some(1);
        let late = swap.late();
        let mut bob = swap.start(Role::Bob).unwrap();
        round(&swap, &mut bob, late);
        let mut reclaim = on_top(&swap, Role::Bob).unwrap();
        if replaced {
            assert!(!forget_sends(&swap, Role::Bob).is_empty());
            swap.entry_exists(id, late + 1);
            round(&swap, &mut bob, late + 1);
            assert_ne!(on_top(&swap, Role::Bob).unwrap()["hash"], reclaim["hash"]);
            assert!(!forget_sends(&swap, Role::Bob).is_empty());
            swap.entry_exists(id, late + 1);
        }
        {
            let mut node = swap.node.lock().unwrap();
            node.depth = Some(2);
            let contract = encode::address(&PTLC_CONTRACT);
            let detail = node.detail();
            let hash = reclaim["hash"].as_str().unwrap().to_owned();
            let receive = json!({"hash": "56".repeat(32), "height": 6, "blockType": 5,
                "address": contract, "fromBlockHash": hash, "confirmationDetail": detail});
            reclaim["confirmationDetail"] = detail;
            reclaim["pairedAccountBlock"] = json!({"height": 6,
                "descendantBlocks": [{"toAddress": own, "amount": "1"}]});
            node.blocks.insert(hash, reclaim);
            node.entries.clear();
            node.frontiers.insert(contract, receive.clone());
            node.contract = vec![receive];
        }
        for second in 2..8 {
            round(&swap, &mut bob, late + second);
        }
        let summary = bob.session().summary();
        let notes = bob.take_notes();
        let ends = (summary.short, summary.done);
        assert_eq!(ends, (LegEnd::Reclaimed, true), "{replaced}: {notes:?}");
    }
}

/// A block the node only refused is not out, so it goes out again as it is
/// for a while, in case the node takes it after all, and then a new one
/// replaces it.
#[test]
fn a_refused_block_goes_out_again_before_it_is_replaced() {
    let swap = swap();
    let at = swap.early();
    swap.bob_creates(at);
    swap.node.lock().unwrap().refuses = true;
    let mut bob = swap.start(Role::Bob).unwrap();
    let send = |bob: &Runtime<Mailbox>| bob.journal.prepared_sends()[0].clone();
    let mut replaced = Vec::new();
    let mut refusals = 0;
    for second in 1..=45 {
        let before = send(&bob);
        round(&swap, &mut bob, at + second);
        for note in bob.take_notes() {
            refusals += u32::from(note.contains("publish refused"));
            assert!(!note.contains("replaced dropped") || second == 1, "{note}");
        }
        let after = send(&bob);
        if after.earlier.len() > before.earlier.len() {
            assert_eq!(after.earlier.last(), Some(&(before.hash, before.signed)));
            replaced.push((second, refusals));
        }
    }
    // The first may have been out: another process had signed it. Each
    // later one goes out once when it is signed, and is replaced after 3, 6,
    // 12 and 24 more refusals, the first of them in the same round.
    assert_eq!(replaced, [(1, 2), (3, 6), (8, 13), (19, 26), (42, 51)]);

    // The node takes the last one as it is.
    swap.node.lock().unwrap().refuses = false;
    let last = send(&bob);
    round(&swap, &mut bob, at + 46);
    assert_eq!(hash_of(&on_top(&swap, Role::Bob).unwrap()), last.hash);
    assert_eq!(send(&bob).hash, last.hash);
}

/// Another block of the account, built on `block`.
pub(super) fn built_on(block: &Value) -> Value {
    json!({"hash": "5c".repeat(32), "height": block["height"].as_u64().unwrap() + 1,
        "blockType": 3, "address": block["address"], "previousHash": block["hash"],
        "confirmationDetail": null})
}

/// The blocks of `address` that the node holds, the lowest first.
pub(super) fn chain_of(node: &Mutex<Node>, address: &str) -> Vec<Value> {
    let node = node.lock().unwrap();
    let held = node.blocks.values().chain(&node.pool);
    let mut own: Vec<Value> = held
        .filter(|block| block["address"] == *address)
        .cloned()
        .collect();
    own.sort_by_key(|block| block["height"].as_u64());
    own
}

/// Another program with Bob's keys built a block on his Create. A
/// reorganization drops both, from a momentum or from the pool. The Create is
/// replaced at its height.
#[test]
fn a_create_is_replaced_below_the_block_that_was_built_on_it() {
    for pool_only in [false, true] {
        let swap = swap();
        let at = swap.early();
        swap.bob_creates(at);
        let bob_s = account(&swap, Role::Bob);
        let mut bob = swap.start(Role::Bob).unwrap();
        {
            let mut node = swap.node.lock().unwrap();
            node.depth = Some(1);
            node.pool_only = pool_only;
        }
        round(&swap, &mut bob, at + 1);
        let create = on_top(&swap, Role::Bob).unwrap();
        {
            let mut node = swap.node.lock().unwrap();
            let above = built_on(&create);
            node.frontiers.insert(bob_s.clone(), above.clone());
            if pool_only {
                node.pool.push(above);
            } else {
                node.confirm(above);
            }
        }
        round(&swap, &mut bob, at + 2);
        assert_eq!(chain_of(&swap.node, &bob_s).len(), 2);

        {
            let mut node = swap.node.lock().unwrap();
            node.blocks.retain(|_, block| block["address"] != *bob_s);
            node.pool.clear();
            node.frontiers.remove(&bob_s);
        }
        round(&swap, &mut bob, at + 3);
        for second in 4..9 {
            // No new momentum: the Create would soon have to pay more.
            bob.round(at + second).unwrap();
        }
        let notes = format!("{:?}", bob.take_notes());
        let again = chain_of(&swap.node, &bob_s);
        assert_eq!(again.len(), 1, "{notes}");
        assert_in_place_of(&again[0], &create, &notes);
    }
}

/// Bob knows `t`, and he may reclaim his own entry. His Unlock and, built on
/// it, his Reclaim wait in the pool when a reorganization drops them. Both
/// are replaced, one on the other.
#[test]
fn two_sends_dropped_together_are_both_replaced() {
    let V1a {
        node,
        mut alice,
        mut bob,
        agreement,
        at,
        ..
    } = V1a::entry_is_live();
    run_until((&mut alice, &mut bob), at, |alice, _| {
        alice.session().revealed()
    });
    let unlock = alice.journal.prepared_sends().last().unwrap().clone();
    assert_eq!(unlock.intent, Intent::UnlockShort);
    let data: Value = serde_json::from_slice(&unlock.signed).unwrap();
    let bob_s = encode::address(&agreement.bob.account);
    let late = agreement.reclaim_from(LegId::Short) + 5;
    let below = {
        // Her Unlock was dropped for good.
        let mut node = node.lock().unwrap();
        node.blocks.remove(&encode::hex(&unlock.hash)).unwrap();
        node.pool_only = true;
        node.now = late as u64;
        node.frontiers[&bob_s].clone()
    };
    let seen = Event::UnlockSend {
        leg: LegId::Short,
        hash: unlock.hash,
        sender: agreement.alice.account,
        amount: [0; 32],
        data: STANDARD.decode(data["data"].as_str().unwrap()).unwrap(),
        confirmed_at: None,
    };
    assert!(bob.record(seen, late).unwrap());
    let _ = bob.round(late);
    let pooled = || -> Vec<Value> {
        let height = below["height"].as_u64();
        let own = chain_of(&node, &bob_s);
        own.into_iter()
            .filter(|block| block["height"].as_u64() > height)
            .collect()
    };
    let first = pooled();
    assert_eq!(first.len(), 2, "{:?}", bob.take_notes());
    assert_eq!(first[1]["previousHash"], first[0]["hash"]);

    {
        let mut node = node.lock().unwrap();
        node.pool.clear();
        node.frontiers.insert(bob_s.clone(), below.clone());
    }
    for second in 1..5 {
        {
            let mut node = node.lock().unwrap();
            node.now = (late + second) as u64;
            node.momentum += 1;
        }
        let _ = bob.round(late + second);
    }
    let notes = format!("{:?}", bob.take_notes());
    let second = pooled();
    assert_eq!(second.len(), 2, "{notes}");
    assert_in_place_of(&second[0], &first[0], &notes);
    assert_eq!(second[1]["previousHash"], second[0]["hash"]);
    assert_eq!(second[1]["data"], first[1]["data"]);
}

/// The dropped block can come back just as its replacement reads its
/// position, alone or with another block on top of it, and be gone again
/// when the runtime looks for it. The replacement would be built on top of
/// it, and if it came back once more, both would execute. It is made once
/// the block stays away.
#[test]
fn a_replacement_is_not_built_on_a_block_that_comes_and_goes() {
    for (alone, why) in [
        (true, "it is not replaced"),
        (false, "the account changed while"),
    ] {
        let swap = swap();
        let at = swap.early();
        swap.bob_creates(at);
        swap.node.lock().unwrap().depth = Some(1);
        let mut bob = swap.start(Role::Bob).unwrap();
        round(&swap, &mut bob, at + 1);
        round(&swap, &mut bob, at + 2);
        let create = forget_sends(&swap, Role::Bob).remove(0);
        {
            let mut node = swap.node.lock().unwrap();
            node.returning = vec![create.clone()];
            if !alone {
                node.returning.push(built_on(&create));
            }
            node.flickers = true;
        }
        for second in 3..6 {
            round(&swap, &mut bob, at + second);
            let notes = bob.take_notes();
            assert!(notes.iter().any(|note| note.contains(why)), "{notes:?}");
            assert_eq!(on_top(&swap, Role::Bob), None);
        }
        swap.node.lock().unwrap().returning.clear();
        round(&swap, &mut bob, at + 6);
        let notes = bob.take_notes();
        let again = on_top(&swap, Role::Bob).unwrap();
        assert_in_place_of(&again, &create, &format!("{notes:?}"));
        let sends = bob.journal.prepared_sends();
        assert_eq!(sends[0].earlier.last().unwrap().0, hash_of(&create));
    }
}

/// It can also come back with another block of the account on top of it. The
/// replacement would be built on that one, and both would execute.
#[test]
fn a_replacement_is_not_built_above_a_block_that_comes_back() {
    let swap = swap();
    let at = swap.early();
    swap.bob_creates(at);
    swap.node.lock().unwrap().pool_only = true;
    let mut bob = swap.start(Role::Bob).unwrap();
    round(&swap, &mut bob, at + 1);
    let create = forget_sends(&swap, Role::Bob).remove(0);
    let above = built_on(&create);
    let _ = bob.take_notes();
    swap.node.lock().unwrap().returning = vec![create.clone(), above.clone()];
    for second in 2..5 {
        round(&swap, &mut bob, at + second);
    }
    let notes = bob.take_notes();
    assert!(notes.iter().any(|note| note.contains("it is not replaced")));
    assert_eq!(
        bob.journal.prepared_sends()[0].hash,
        hash_of(&create),
        "{notes:?}"
    );
    let node = swap.node.lock().unwrap();
    assert_eq!(node.frontiers[&account(&swap, Role::Bob)], above);
}

/// A reorganization can take the chain back to the momentum that an earlier
/// block of the send was built under. The replacement would be that block
/// again, which the session refuses. It waits for the next momentum.
#[test]
fn a_replacement_is_not_a_block_from_before() {
    let swap = swap();
    let at = swap.early();
    swap.bob_creates(at);
    swap.node.lock().unwrap().depth = Some(1);
    let mut bob = swap.start(Role::Bob).unwrap();
    let mut signed = Vec::new();
    for (second, momentum) in [(1, 7), (2, 8), (3, 7), (4, 9)] {
        swap.node.lock().unwrap().momentum = momentum - 1;
        round(&swap, &mut bob, at + second);
        let create = on_top(&swap, Role::Bob);
        let again = noted(&mut bob, "would be the same block");
        let waits = second == 3;
        assert_eq!((create.is_none(), again), (waits, waits), "{second}");
        signed.extend(create.map(|create| hash_of(&create)));
        forget_sends(&swap, Role::Bob);
    }
    assert_eq!(signed.len(), 3);
    let send = &bob.journal.prepared_sends()[0];
    assert_eq!(send.hash, signed[2]);
    let earlier = send.earlier.iter().map(|(hash, _)| *hash);
    assert!(earlier.skip(1).eq(signed[..2].iter().copied()));
}

/// A node that refused a block can take it later, and its answer can be
/// lost. The block may be out from then on: once the node does not hold it,
/// it is replaced at once.
#[test]
fn a_refused_block_whose_answer_was_lost_may_be_out() {
    let swap = swap();
    alice_may_unlock(&swap);
    let deadline = swap.agreement.alice_unlock_deadline();
    let mut alice = swap.start(Role::Alice).unwrap();
    swap.node.lock().unwrap().refuses = true;
    round(&swap, &mut alice, deadline - 9);
    assert!(noted(&mut alice, "publish refused"));
    {
        let mut node = swap.node.lock().unwrap();
        node.refuses = false;
        (node.loses, node.mute) = (true, true);
    }
    round(&swap, &mut alice, deadline - 8);
    assert!(noted(&mut alice, "publish failed"));
    {
        let mut node = swap.node.lock().unwrap();
        (node.loses, node.mute) = (false, false);
    }
    let first = alice.journal.prepared_sends().last().unwrap().hash;
    round(&swap, &mut alice, deadline - 7);
    let unlock = on_top(&swap, Role::Alice).unwrap();
    assert_ne!(hash_of(&unlock), first);
    assert!(noted(&mut alice, "replaced dropped UnlockShort"));
}

/// Proof of work covers the account and the block below, so a replacement at
/// the same height takes over the nonce it was paid with. It needs no new
/// search, even in a round that has no time left for one.
#[test]
fn a_replacement_reuses_the_work_of_the_dropped_block() {
    // So much work that the nonce is worth nothing at another height.
    let _world = searches(1, 10_000_000);
    let swap = swap();
    alice_may_unlock(&swap);
    {
        let mut node = swap.node.lock().unwrap();
        (node.base, node.fused) = (Some(4_000), Some(0));
    }
    let deadline = swap.agreement.alice_unlock_deadline();
    let mut alice = swap.start(Role::Alice).unwrap();
    round(&swap, &mut alice, deadline - 100);
    let unlock = on_top(&swap, Role::Alice).unwrap();
    assert_ne!(unlock["nonce"], "0000000000000000");
    forget(&swap);
    alice.work_budget = Duration::ZERO;
    round(&swap, &mut alice, deadline);
    let again = on_top(&swap, Role::Alice).unwrap();
    assert_in_place_of(&again, &unlock, &format!("{:?}", alice.take_notes()));
    assert_eq!(again["nonce"], unlock["nonce"]);

    // At another height it does not pay.
    forget(&swap);
    let account = account(&swap, Role::Alice);
    let below = json!({"hash": "5b".repeat(32), "height": 7, "blockType": 3,
        "address": account, "confirmationDetail": null});
    swap.node.lock().unwrap().frontiers.insert(account, below);
    round(&swap, &mut alice, deadline + 1);
    assert!(on_top(&swap, Role::Alice).is_none());
    alice.work_budget = WORK_BUDGET;
    round(&swap, &mut alice, deadline + 2);
    let higher = on_top(&swap, Role::Alice).unwrap();
    assert_eq!(higher["height"], 8);
    assert_ne!(higher["nonce"], unlock["nonce"]);
}

/// The same for a send without a deadline, which waits for all of its work.
#[test]
fn a_dropped_create_s_work_is_used_again() {
    let swap = swap();
    {
        let mut node = swap.node.lock().unwrap();
        (node.base, node.fused, node.depth) = (Some(4), Some(0), Some(1));
    }
    let at = swap.early();
    swap.bob_creates(at);
    let mut bob = swap.start(Role::Bob).unwrap();
    round(&swap, &mut bob, at + 1);
    let create = on_top(&swap, Role::Bob).unwrap();
    assert_ne!(create["nonce"], "0000000000000000");
    assert!(!forget_sends(&swap, Role::Bob).is_empty());
    bob.work_budget = Duration::ZERO;
    round(&swap, &mut bob, at + 2);
    let again = on_top(&swap, Role::Bob).unwrap();
    assert_in_place_of(&again, &create, &format!("{:?}", bob.take_notes()));
    assert_eq!(again["nonce"], create["nonce"]);
}

/// Another node still had the Unlock that Alice's node dropped, and gets it
/// confirmed in place of its replacement. Her session follows it, also at
/// the expiry, when she no longer publishes. A new process reads that from
/// the journal.
#[test]
fn a_replaced_unlock_that_comes_back_is_the_send_again() {
    for at_expiry in [false, true] {
        let swap = swap();
        alice_may_unlock(&swap);
        let (deadline, expiry) = (
            swap.agreement.alice_unlock_deadline(),
            swap.agreement.nom.expiry,
        );
        let mut alice = swap.start(Role::Alice).unwrap();
        round(&swap, &mut alice, deadline - 5);
        let first = on_top(&swap, Role::Alice).unwrap();
        forget(&swap);
        round(&swap, &mut alice, deadline);
        let second = on_top(&swap, Role::Alice).unwrap();
        assert_in_place_of(&second, &first, "");

        comes_back(&swap, Role::Alice, first.clone(), deadline + 1);
        let now = if at_expiry { expiry } else { deadline + 2 };
        round(&swap, &mut alice, now);
        let notes = alice.take_notes();
        let confirmed = |alice: &Runtime<Mailbox>| {
            let sends = alice.journal.prepared_sends().iter();
            let unlock = sends.last().unwrap();
            assert_eq!(unlock.intent, Intent::UnlockShort);
            assert_eq!(unlock.hash, hash_of(&first), "{notes:?}");
            let bytes: Value = serde_json::from_slice(&unlock.signed).unwrap();
            assert_eq!(bytes["hash"], first["hash"]);
            unlock.confirmed
        };
        assert!(confirmed(&alice), "{notes:?}");
        assert!(notes.iter().any(|note| note.contains("after all")));
        drop(alice);
        assert!(confirmed(&swap.start(Role::Alice).unwrap()));
    }
}

/// The entry's id is its Create's hash. So once a replaced Create comes
/// back, its id is the one Bob watches and tells Alice, and he signs no
/// further Create on top of it.
#[test]
fn a_replaced_create_that_comes_back_makes_the_entry() {
    let swap = swap();
    let at = swap.early();
    swap.bob_creates(at);
    swap.node.lock().unwrap().depth = Some(1);
    let mut bob = swap.start(Role::Bob).unwrap();
    round(&swap, &mut bob, at + 1);
    let first = on_top(&swap, Role::Bob).unwrap();
    forget_sends(&swap, Role::Bob);
    round(&swap, &mut bob, at + 2);
    let second = on_top(&swap, Role::Bob).unwrap();
    assert_in_place_of(&second, &first, "");

    comes_back(&swap, Role::Bob, first.clone(), at + 3);
    swap.entry_exists(hash_of(&first), at + 3);
    round(&swap, &mut bob, at + 3);
    let notes = bob.take_notes();
    assert!(swap.alice_told(hash_of(&first)), "{notes:?}");
    assert!(!swap.alice_told(hash_of(&second)));
    assert_eq!(swap.contract_sends(), 1);
    assert_eq!(
        bob.session().summary().short,
        crate::session::LegEnd::Open,
        "{notes:?}"
    );
}

/// The same once the later one has counted and its entry was seen, in a branch that the
/// node has given up. The earlier one has to be as deep as agreed for that.
#[test]
fn a_replaced_create_comes_back_also_once_the_later_one_has_counted() {
    let swap = swap();
    let at = swap.early();
    swap.bob_creates(at);
    swap.node.lock().unwrap().depth = Some(1);
    let mut bob = swap.start(Role::Bob).unwrap();
    round(&swap, &mut bob, at + 1);
    let first = on_top(&swap, Role::Bob).unwrap();
    forget_sends(&swap, Role::Bob);
    round(&swap, &mut bob, at + 2);
    let second = hash_of(&on_top(&swap, Role::Bob).unwrap());
    assert_eq!(bob.session().own_entry(), Some(second));
    swap.node.lock().unwrap().depth = Some(2);
    swap.entry_exists(second, at + 3);
    round(&swap, &mut bob, at + 3);
    assert!(swap.alice_told(second), "{:?}", bob.take_notes());

    comes_back(&swap, Role::Bob, first.clone(), at + 4);
    let hashes = [second, hash_of(&first)].map(|hash| encode::hex(&hash));
    for (depth, own) in [(1, second), (2, hash_of(&first))] {
        {
            let mut node = swap.node.lock().unwrap();
            node.entries.remove(&hashes[0]);
            node.blocks.remove(&hashes[0]);
            // The round comes with one more momentum.
            let height = node.height() + 2 - depth;
            let block = node.blocks.get_mut(&hashes[1]).unwrap();
            block["confirmationDetail"]["momentumHeight"] = json!(height);
        }
        round(&swap, &mut bob, at + 4);
        assert_eq!(bob.session().own_entry(), Some(own), "{depth}");
    }
    assert_eq!(swap.contract_sends(), 1);
}

/// The process stopped, or lost the answer, right after the node took the
/// Unlock, so that is not journaled. A process that starts past the deadline
/// finds the Unlock on the node, in a momentum or in the pool.
#[test]
fn a_restart_finds_that_the_node_took_the_unlock() {
    for pool_only in [false, true] {
        let swap = swap();
        alice_may_unlock(&swap);
        let signed = prepared_unlock(&swap);
        swap.node.lock().unwrap().pool_only = pool_only;
        swap.nom().publish_raw(&signed).unwrap();
        let deadline = swap.agreement.alice_unlock_deadline();
        let mut alice = swap.start(Role::Alice).unwrap();
        assert!(!alice.session().revealed());
        round(&swap, &mut alice, deadline);
        assert!(alice.session().revealed(), "pool only: {pool_only}");
        assert_eq!(forget(&swap), 1);
        round(&swap, &mut alice, deadline + 1);
        assert_eq!(forget(&swap), 1, "{:?}", alice.take_notes());
    }
}

/// No momentum took Alice's Unlock in time, and Bob leaves his entry where it
/// is. She waits only until a momentum from after the expiry is final. No
/// Unlock can take effect after that, also not one that still waits in the
/// pool, or that a later momentum holds. A restart finds it so.
#[test]
fn a_party_leaves_an_entry_once_its_unlock_is_too_late_for_good() {
    for case in ["lost", "in the pool", "in a later momentum", "entry gone"] {
        let swap = swap();
        alice_may_unlock(&swap);
        swap.node.lock().unwrap().pool_only = case == "in the pool";
        let mut alice = swap.start(Role::Alice).unwrap();
        let deadline = swap.agreement.alice_unlock_deadline();
        round(&swap, &mut alice, deadline - 5);
        assert!(alice.session().revealed());
        let mut unlock = None;
        if case != "in the pool" {
            unlock = forget_sends(&swap, Role::Alice).pop();
        }
        if case == "entry gone" {
            swap.node.lock().unwrap().entries.clear();
        }
        let from = swap.agreement.reclaim_from();
        // Of two confirmations, the older momentum is ten seconds older. An
        // entry that is gone tells later how it ended.
        for (now, left) in [(from, false), (from + 9, false), (from + 10, true)] {
            {
                let mut node = swap.node.lock().unwrap();
                node.now = now as u64;
                node.momentum += 1;
                if left && case == "in a later momentum" {
                    node.confirm(unlock.take().unwrap());
                }
            }
            alice.round(now).unwrap();
            let (left, notes) = (left && case != "entry gone", alice.take_notes());
            let expected = if left { LegEnd::LeftOpen } else { LegEnd::Open };
            let short = alice.session().summary().short;
            assert_eq!(short, expected, "{case} at {now}: {notes:?}");
            let told = notes.concat().contains("too late for good");
            assert_eq!(told, left, "{case} at {now}: {notes:?}");
        }
        let session = alice.session().clone();
        drop(alice);
        let alice = swap.start(Role::Alice).unwrap();
        assert_eq!(*alice.session(), session, "{case}");
    }
}

/// A momentum before the expiry held Alice's Unlock, or the block that it
/// replaced. Her node was on a branch without it. It changes to the longer
/// chain at any point of her round, and loses the newest two momentums at any
/// later one, so that the Unlock has fewer confirmations than agreed again.
/// She never takes it for too late. She does if the longer chain has neither,
/// so these rounds do ask.
#[test]
fn an_unlock_in_time_is_not_too_late_while_the_chain_grows_and_shrinks() {
    for taken in ["the Unlock", "the block it replaced", "neither"] {
        let (mut tried, mut too_late) = (0, 0);
        for (calls, later) in (0..20).flat_map(|calls| (0..8).map(move |later| (calls, later))) {
            let mut agreement = bitcoin_agreement();
            agreement.confirmations = 3;
            let swap = Swap::new(agreement);
            swap.node.lock().unwrap().depth = Some(3);
            alice_may_unlock(&swap);
            let mut alice = swap.start(Role::Alice).unwrap();
            let expiry = swap.agreement.nom.expiry;
            round(&swap, &mut alice, expiry - 150);
            let mut unlock = forget_sends(&swap, Role::Alice).remove(0);
            if taken == "the block it replaced" {
                round(&swap, &mut alice, expiry - 140);
                assert_eq!(forget(&swap), 1);
            }
            let hash = unlock["hash"].as_str().unwrap().to_owned();
            let late = swap.agreement.reclaim_from() + 20;
            {
                let shorter = hash.clone();
                let shrinks: Change = Box::new(move |node| {
                    node.momentum -= 2;
                    node.now -= 20;
                    if let Some(unlock) = node.blocks.get_mut(&shorter) {
                        unlock["confirmationDetail"]["numConfirmations"] = json!(2);
                    }
                });
                // The momentum above the Unlock's is the newest final one.
                let grown = hash.clone();
                let grows: Change = Box::new(move |node| {
                    node.momentum += 4;
                    node.now = late as u64;
                    unlock["confirmationDetail"] = json!({"numConfirmations": 4,
                        "momentumHeight": node.height() - 3,
                        "momentumHash": node.momentum_hash(),
                        "momentumTimestamp": expiry - 1});
                    if taken != "neither" {
                        node.blocks.insert(grown, unlock);
                    }
                    node.after_calls = Some((later, shrinks));
                });
                let mut node = swap.node.lock().unwrap();
                // From this momentum on, she asks whether it is too late.
                node.now = expiry as u64;
                node.after_calls = Some((calls, grows));
            }
            let _ = alice.round(late);
            let context = format!("{taken}, after {calls} and {later} calls");
            let notes = alice.take_notes().concat();
            let told = notes.contains("too late for good");
            if taken == "neither" {
                too_late += usize::from(told);
                continue;
            }
            assert!(!told, "{context}: {notes}");
            {
                let mut node = swap.node.lock().unwrap();
                if node.after_calls.is_some() {
                    // The round was over before.
                    continue;
                }
                let unlock = node.blocks.get_mut(&hash).unwrap();
                unlock["confirmationDetail"]["numConfirmations"] = json!(3);
            }
            tried += 1;
            round(&swap, &mut alice, late + 10);
            let sends = alice.journal.prepared_sends();
            assert!(sends.last().unwrap().confirmed, "{context}");
        }
        match taken {
            "neither" => assert!(too_late > 0),
            _ => assert!(tried >= 30, "{taken}: {tried} rounds"),
        }
    }
}

/// A momentum before the expiry held the block that she replaced, and her node says so.
/// But one of its answers in the round fails. Whichever it is, she does not take her
/// Unlock for too late.
#[test]
fn an_unlock_in_time_is_not_too_late_because_a_call_fails() {
    for calls in 0..30 {
        let mut agreement = bitcoin_agreement();
        agreement.confirmations = 3;
        let swap = Swap::new(agreement);
        swap.node.lock().unwrap().depth = Some(3);
        alice_may_unlock(&swap);
        let mut alice = swap.start(Role::Alice).unwrap();
        let expiry = swap.agreement.nom.expiry;
        round(&swap, &mut alice, expiry - 150);
        let mut first = forget_sends(&swap, Role::Alice).remove(0);
        round(&swap, &mut alice, expiry - 140);
        assert_eq!(forget(&swap), 1);
        let late = swap.agreement.reclaim_from() + 20;
        {
            let mut node = swap.node.lock().unwrap();
            node.now = late as u64;
            first["confirmationDetail"] = json!({"numConfirmations": 4,
                "momentumHeight": node.height() - 3, "momentumHash": node.momentum_hash(),
                "momentumTimestamp": expiry - 1});
            let hash = first["hash"].as_str().unwrap().to_owned();
            node.blocks.insert(hash, first);
            node.fails_after = Some(calls);
        }
        let _ = alice.round(late);
        let notes = alice.take_notes().concat();
        assert!(!notes.contains("too late for good"), "{calls}: {notes}");
        swap.node.lock().unwrap().fails_after = None;
        round(&swap, &mut alice, late + 10);
        let sends = alice.journal.prepared_sends();
        assert!(sends.last().unwrap().confirmed, "{calls}");
    }
}

/// Bob first sees Alice's Unlock under fewer confirmations than agreed, in
/// her account or among the blocks the contract received. He learns `t` from
/// it and claims. A reorganization then drops it for good: it must not hold
/// back his Reclaim. One with the agreed confirmations does, for a while.
#[test]
fn a_shallow_unlock_dropped_for_good_does_not_hold_back_the_reclaim() {
    for (in_her_account, depth) in [(false, 1), (true, 1), (false, 2), (true, 2)] {
        let swap = swap();
        let at = swap.early();
        let id = swap.bob_creates(at);
        swap.entry_is_live(id, at + 1, at + 1);
        let alice = Keystore::open(&swap.folders[Role::Alice as usize]).unwrap();
        let scalar = alice.adaptor_scalar().unwrap();
        let data = abi::unlock(&id, abi::PointType::Secp256k1Point, &*scalar).unwrap();
        // He reads her account from where it ended when he started.
        let mut bob = swap.start(Role::Bob).unwrap();
        let _ = bob.round(at + 2);
        assert_eq!(swap.spend_sent(), None);
        let unlock = encode::hex(&[0x55; 32]);
        let account = account(&swap, Role::Alice);
        {
            let mut node = swap.node.lock().unwrap();
            node.now = (at + 2) as u64;
            node.depth = Some(depth);
            let detail = node.detail();
            let contract = encode::address(&PTLC_CONTRACT);
            let block = json!({"hash": unlock, "height": 1, "blockType": 2,
                "address": account, "toAddress": contract, "amount": "0",
                "data": STANDARD.encode(data), "confirmationDetail": detail});
            node.blocks.insert(unlock.clone(), block.clone());
            if in_her_account {
                node.frontiers.insert(account.clone(), block.clone());
                node.pool.push(block);
            } else {
                node.contract = vec![json!({"hash": encode::hex(&[0x56; 32]), "height": 6,
                    "blockType": 5, "address": contract, "toAddress": contract,
                    "amount": "0", "fromBlockHash": unlock, "confirmationDetail": detail})];
            }
        }
        let _ = bob.round(at + 3);
        assert_eq!(swap.spend_sent(), Some(0), "{:?}", bob.take_notes());
        forget(&swap);
        swap.node.lock().unwrap().contract.clear();
        let before = swap.contract_sends();
        let anyway = swap.agreement.bob_reclaims_anyway_from();
        for (now, reclaims) in [(anyway - 1, depth == 1), (anyway, true)] {
            swap.node.lock().unwrap().now = now as u64;
            let _ = bob.round(now);
            let sent = swap.contract_sends() > before;
            let notes = bob.take_notes();
            assert_eq!(sent, reclaims, "{in_her_account} {depth} {now}: {notes:?}");
        }
    }
}

/// A reorganization deeper than the agreement's confirmations drops Alice's
/// Unlock. She sends it again if `t` is out. If her node has only refused it
/// so far, she keeps `t`: Bob's entry may be gone for good as well.
#[test]
fn after_a_deeper_reorganization_only_a_revealed_unlock_goes_on() {
    for refused in [false, true] {
        let swap = swap();
        alice_may_unlock(&swap);
        let deadline = swap.agreement.alice_unlock_deadline();
        swap.node.lock().unwrap().refuses = refused;
        let mut alice = swap.start(Role::Alice).unwrap();
        round(&swap, &mut alice, deadline - 9);
        assert_eq!(alice.session().revealed(), !refused);
        assert_eq!(forget(&swap), usize::from(!refused));
        {
            let mut node = swap.node.lock().unwrap();
            node.refuses = false;
            node.forked = true;
        }
        for second in (4..9).rev() {
            round(&swap, &mut alice, deadline - second);
            let notes = alice.take_notes().concat();
            assert_eq!(notes.contains("holding UnlockShort"), refused, "{notes}");
            assert_eq!(on_top(&swap, Role::Alice).is_none(), refused, "{notes}");
        }
    }
}

/// The momentum that held Alice's Create is gone: the chain is less final
/// than agreed. Bob does not lock his funds, and does not lock them again
/// when the reorganization drops his Create. Past the entry's expiry the
/// contract pays such a Create back, so it goes out then and ends his leg.
#[test]
fn no_create_goes_out_after_a_deeper_reorganization() {
    for journaled in [false, true] {
        let node = Arc::new(Mutex::new(Node {
            now: now() as u64,
            ..Node::default()
        }));
        let url = serve(node.clone());
        let (mut alice, mut bob) = parties(&node, &url, 1);
        let Terms::V1a(agreement) = bob.terms.clone() else {
            unreachable!()
        };
        let account = encode::address(&agreement.bob.account);
        let at = now();
        let create = Publish::Create { leg: LegId::Short };
        bob.withhold(Intent::CreateShort);
        run_until((&mut alice, &mut bob), at, |_, bob| {
            bob.session().actions().contains(&Action::Publish(create))
        });
        bob.withheld.clear();
        if journaled {
            let (block, signed) = bob.build_block(create).unwrap();
            let prepared = Event::Prepared {
                intent: Intent::CreateShort,
                hash: block.hash(),
                signed,
            };
            assert!(bob.record(prepared, at).unwrap());
        }
        node.lock().unwrap().forked = true;
        for second in 1..5 {
            node.lock().unwrap().now = (at + second) as u64;
            let _ = bob.round(at + second);
            assert!(noted(&mut bob, "holding CreateShort: "), "{journaled}");
            assert!(!node.lock().unwrap().frontiers.contains_key(&account));
        }

        for second in 0..2 {
            let expired = agreement.short.expiry + second;
            node.lock().unwrap().now = expired as u64;
            let _ = bob.round(expired);
        }
        let notes = bob.take_notes();
        let sent = node.lock().unwrap().frontiers.contains_key(&account);
        assert_eq!(sent, journaled, "{notes:?}");
        assert_eq!(bob.session().summary().short, LegEnd::NotFunded);
    }
}

/// Rounds of Alice, a second apart, until her node holds a call of hers or the
/// time is over.
fn goes_out(swap: &Swap, alice: &mut Runtime<Mailbox>, from: i64, to: i64) -> bool {
    (from..to).any(|now| {
        {
            let mut node = swap.node.lock().unwrap();
            node.now = now as u64;
            node.momentum += 1;
        }
        let _ = alice.round(now);
        on_top(swap, Role::Alice).is_some()
    })
}

/// `t` is out, and her disk is full. Her node starts again and has lost her
/// Unlock. The one in its place cannot be journaled, so the old one goes out.
#[test]
fn an_unlock_goes_out_again_from_a_full_disk() {
    let swap = swap();
    alice_may_unlock(&swap);
    let deadline = swap.agreement.alice_unlock_deadline();
    let mut alice = swap.start(Role::Alice).unwrap();
    round(&swap, &mut alice, deadline - 30);
    let unlock = on_top(&swap, Role::Alice).unwrap();
    crate::simulated::fill_the_disk(true);
    assert_eq!(forget(&swap), 1);
    assert!(goes_out(&swap, &mut alice, deadline - 29, deadline - 25));
    let again = on_top(&swap, Role::Alice).unwrap();
    assert_eq!(again["hash"], unlock["hash"]);
}

/// Her node takes the Unlock, and the disk is full before that is journaled. The
/// node loses the block, and her deadline passes. `t` is out all the same, so
/// another one goes out once there is room.
#[test]
fn an_unlock_that_is_out_counts_as_such_after_a_failed_write() {
    for is_full in [false, true] {
        let swap = swap();
        alice_may_unlock(&swap);
        let deadline = swap.agreement.alice_unlock_deadline();
        let mut alice = swap.start(Role::Alice).unwrap();
        {
            let mut node = swap.node.lock().unwrap();
            node.now = deadline as u64 - 5;
            node.momentum += 1;
            node.fills_the_disk = is_full;
        }
        assert_eq!(alice.round(deadline - 5).is_err(), is_full);
        assert_eq!(alice.session().revealed(), !is_full);
        assert_eq!(forget(&swap), 1);
        swap.node.lock().unwrap().fills_the_disk = false;
        crate::simulated::fill_the_disk(false);
        let expiry = swap.agreement.nom.expiry;
        assert!(goes_out(&swap, &mut alice, deadline, expiry), "{is_full}");
    }
}

/// The disk is full from her Unlock on, and stays so past her deadline. Her node
/// loses the block. `t` is out, although the journal cannot say so, and the block
/// goes out again until the expiry.
#[test]
fn an_unlock_that_is_out_needs_no_write_to_go_out_again() {
    let swap = swap();
    alice_may_unlock(&swap);
    let deadline = swap.agreement.alice_unlock_deadline();
    let mut alice = swap.start(Role::Alice).unwrap();
    // What there is to note of the chains is noted before the disk is full.
    alice.withhold(Intent::UnlockShort);
    round(&swap, &mut alice, deadline - 45);
    round(&swap, &mut alice, deadline - 44);
    alice.withheld.clear();
    {
        let mut node = swap.node.lock().unwrap();
        node.now = deadline as u64 - 40;
        node.momentum += 1;
        // No momentum takes it, so there is nothing to note of the chain.
        node.pool_only = true;
        node.fills_the_disk = true;
    }
    assert!(alice.round(deadline - 40).is_err());
    assert!(!alice.session().revealed());
    for from in [deadline - 39, deadline + 1] {
        assert_eq!(forget(&swap), 1);
        assert!(goes_out(&swap, &mut alice, from, from + 5), "{from}");
    }
}

/// The node dropped her Unlock, and one round found the disk full. The old block
/// goes out again, and may wait in this node alone. It holds up the one in its
/// place by no more than a momentum or two.
#[test]
fn a_failed_write_holds_up_no_replacement() {
    let swap = swap();
    alice_may_unlock(&swap);
    swap.node.lock().unwrap().pool_only = true;
    let from = swap.agreement.alice_unlock_deadline() - 60;
    let mut alice = swap.start(Role::Alice).unwrap();
    round(&swap, &mut alice, from);
    let hash = |alice: &Runtime<Mailbox>| alice.journal.prepared_sends().last().unwrap().hash;
    let first = hash(&alice);
    assert_eq!(forget(&swap), 1);
    let replaced = (1..20).find(|second| {
        crate::simulated::fill_the_disk(*second == 1);
        {
            let mut node = swap.node.lock().unwrap();
            node.now = (from + second) as u64;
            node.momentum += 1;
        }
        let _ = alice.round(from + second);
        hash(&alice) != first
    });
    assert!(matches!(replaced, Some(2 | 3)), "{replaced:?}");
}
