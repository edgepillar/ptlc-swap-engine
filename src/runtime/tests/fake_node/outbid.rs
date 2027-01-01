//! A send that waits in the pool while the momentums pass it over, because
//! other blocks pay more.

use super::{
    dropped::{
        account, alice_may_unlock, assert_in_place_of, built_on, chain_of, forget_sends, hash_of,
        on_top, round, searches, swap,
    },
    outage::{Swap, V1a, noted},
    *,
};
use crate::{
    nom::{Hash, block::Position, plasma::Payment, pow},
    runtime::{
        Loose, WORK_BUDGET,
        outbid::{Hurry, Wait, Why, patience},
    },
    session::{
        Action, Event, agreement::COUNTS_FOR, journal::PreparedSend,
        tests::bitcoin_swap::bitcoin_agreement,
    },
};

/// Bob's Create is in his node's pool, and the momentums pass it over from
/// now on. Returns his runtime and the time.
fn create_waits(swap: &Swap) -> (Runtime<Mailbox>, i64) {
    let at = swap.early();
    swap.bob_creates(at);
    swap.node.lock().unwrap().pool_only = true;
    let mut bob = swap.start(Role::Bob).unwrap();
    round(swap, &mut bob, at);
    assert!(on_top(swap, Role::Bob).is_some());
    (bob, at)
}

/// The momentums are full from now on, as the prices show.
fn momentums_fill(swap: &Swap) {
    swap.node.lock().unwrap().prices = Some((1_001, 1_000));
}

/// The same for Alice's Unlock.
fn unlock_waits(swap: &Swap) -> (Runtime<Mailbox>, i64) {
    unlock_waits_from(swap, 200)
}

/// The same, so many seconds before her deadline.
fn unlock_waits_from(swap: &Swap, before: i64) -> (Runtime<Mailbox>, i64) {
    alice_may_unlock(swap);
    swap.node.lock().unwrap().pool_only = true;
    let at = swap.agreement.alice_unlock_deadline() - before;
    let mut alice = swap.start(Role::Alice).unwrap();
    round(swap, &mut alice, at);
    assert!(on_top(swap, Role::Alice).is_some());
    (alice, at)
}

/// Alice's Unlock waits on top of the other blocks of her account, where a
/// replacement of a dropped one goes. Returns her runtime and the time.
fn unlock_waits_on_top(swap: &Swap) -> (Runtime<Mailbox>, i64) {
    alice_may_unlock(swap);
    swap.node.lock().unwrap().pool_only = true;
    let at = swap.agreement.alice_unlock_deadline() - 200;
    let mut alice = swap.start(Role::Alice).unwrap();
    alice.withhold(Intent::UnlockShort);
    round(swap, &mut alice, at);
    alice.withheld.clear();
    send_on_top(&mut alice, Intent::UnlockShort, at);
    alice.round(at).unwrap();
    (alice, at)
}

/// `party` sends its first block for `intent` on top of what waits.
fn send_on_top(party: &mut Runtime<Mailbox>, intent: Intent, at: i64) {
    let actions = party.session().actions();
    let mut asked = actions.iter().filter_map(|action| match action {
        Action::Publish(publish) => Some(*publish),
        _ => None,
    });
    let publish = asked.find(|publish| publish.intent() == intent).unwrap();
    let (block, signed) = party.build_block(publish).unwrap();
    let hash = block.hash();
    let prepared = Event::Prepared {
        intent,
        hash,
        signed: signed.clone(),
    };
    assert!(party.record(prepared, at).unwrap());
    party.submit_new(intent, hash, &signed, at).unwrap();
}

fn last_send(party: &Runtime<Mailbox>) -> PreparedSend {
    party.journal.prepared_sends().last().unwrap().clone()
}

fn fused(block: &Value) -> u64 {
    block["fusedPlasma"].as_u64().unwrap()
}

fn difficulty(block: &Value) -> u64 {
    block["difficulty"].as_u64().unwrap()
}

/// The nonce of `block`, sent by `party`, and what it is found for.
fn work(party: &Runtime<Mailbox>, block: &Value) -> ([u8; 8], Hash) {
    let hex = |field: &str| block[field].as_str().unwrap().to_owned();
    let previous = crate::rpc::as_hex(&hex("previousHash")).unwrap();
    let nonce = crate::rpc::as_hex(&hex("nonce")).unwrap();
    let data = pow::data_hash(&party.keys.account().address(), &previous);
    (nonce, data)
}

/// Whether the nonce of `block`, sent by `party`, meets its difficulty.
fn meets(party: &Runtime<Mailbox>, block: &Value) -> bool {
    let (nonce, data) = work(party, block);
    pow::meets(&nonce, &data, difficulty(block))
}

/// What the nonce of `block`, sent by `party`, is worth. The block names less.
fn worth(party: &Runtime<Mailbox>, block: &Value) -> u64 {
    let (nonce, data) = work(party, block);
    pow::Work::on(nonce, &data).difficulty
}

/// Each block that three full momentums pass over is replaced by one that pays
/// twice as much, for the same call at the same place. Once a momentum has
/// one, it stays, also while it is not deep enough yet.
#[test]
fn a_send_that_waits_pays_more_until_a_momentum_takes_it() {
    let swap = swap();
    let (mut bob, at) = create_waits(&swap);
    momentums_fill(&swap);
    let first = on_top(&swap, Role::Bob).unwrap();
    let mut paid = vec![fused(&first)];
    for second in 1..=10 {
        round(&swap, &mut bob, at + second);
        let create = on_top(&swap, Role::Bob).unwrap();
        if fused(&create) == paid[paid.len() - 1] {
            continue;
        }
        assert_eq!(second % 3, 0, "{:?}", bob.take_notes());
        assert_in_place_of(&create, &first, &format!("{second}"));
        assert_eq!(last_send(&bob).hash, hash_of(&create));
        paid.push(fused(&create));
    }
    assert_eq!(paid, [42_000, 84_000, 168_000, 336_000]);
    assert_eq!(chain_of(&swap.node, &account(&swap, Role::Bob)).len(), 1);

    let last = last_send(&bob);
    for (depth, confirmed) in [(1, false), (2, true)] {
        {
            let mut node = swap.node.lock().unwrap();
            node.depth = Some(depth);
            let held: Vec<Value> = node.blocks.drain().map(|(_, block)| block).collect();
            node.pool.extend(held);
            node.confirm_pool();
        }
        for second in 11..20 {
            round(&swap, &mut bob, at + second);
        }
        let send = last_send(&bob);
        assert_eq!((send.hash, send.confirmed), (last.hash, confirmed));
    }
}

/// An Unlock pays with all the fused plasma of its account but what one more
/// block takes: at once, and again once someone has fused more QSR for the
/// account.
#[test]
fn an_unlock_pays_nearly_all_the_account_has() {
    let swap = swap();
    swap.node.lock().unwrap().fused = Some(1_000_000);
    let (mut alice, at) = unlock_waits(&swap);
    let first = on_top(&swap, Role::Alice).unwrap();
    assert_eq!(fused(&first), 958_000);
    swap.node.lock().unwrap().fused = Some(3_000_000);
    for second in 1..=3 {
        assert_eq!(on_top(&swap, Role::Alice).unwrap(), first);
        round(&swap, &mut alice, at + second);
    }
    let bid = on_top(&swap, Role::Alice).unwrap();
    assert_in_place_of(&bid, &first, &format!("{:?}", alice.take_notes()));
    assert_eq!((fused(&bid), &bid["difficulty"]), (2_958_000, &json!(0)));
}

/// Where the account's fused plasma alone pays the price but not twice, the
/// first Unlock adds proof of work. An Unlock on the edge of the price would
/// be the easiest to hold back. The first block that shows `t` pays that, not
/// only the bid that would follow it.
#[test]
fn an_unlock_pays_twice_the_price_from_the_start() {
    let swap = swap();
    {
        let mut node = swap.node.lock().unwrap();
        (node.base, node.fused, node.prices) = (Some(1), Some(4), Some((3_000, 1_000)));
    }
    let (alice, _) = unlock_waits(&swap);
    let unlock = on_top(&swap, Role::Alice).unwrap();
    assert_eq!(fused(&unlock), 4);
    assert!(difficulty(&unlock) >= 1_500);
    assert!(last_send(&alice).earlier.is_empty());
}

/// Alice's first Unlock shows `t`, so it waits for the proof of work that it
/// lacks for twice the price. Once her node took it, `t` is out. When the
/// node has dropped it, another one goes out although a round finds no proof
/// of work for its new place, since fused plasma alone pays the price.
#[test]
fn only_a_first_unlock_waits_for_its_proof_of_work() {
    let swap = swap();
    alice_may_unlock(&swap);
    {
        let mut node = swap.node.lock().unwrap();
        (node.base, node.fused) = (Some(100), Some(150));
    }
    let at = swap.agreement.alice_unlock_deadline() - 100;
    let mut alice = swap.start(Role::Alice).unwrap();
    alice.work_budget = Duration::ZERO;
    round(&swap, &mut alice, at);
    assert!(on_top(&swap, Role::Alice).is_none());
    alice.work_budget = WORK_BUDGET;
    round(&swap, &mut alice, at + 1);
    let first = on_top(&swap, Role::Alice).unwrap();
    assert_eq!(fused(&first), 150);
    assert!(difficulty(&first) >= 75_000);

    forget_sends(&swap, Role::Alice);
    let account = account(&swap, Role::Alice);
    let below = json!({"hash": "5b".repeat(32), "height": 7, "blockType": 3,
        "address": account, "confirmationDetail": null});
    swap.node.lock().unwrap().frontiers.insert(account, below);
    alice.work_budget = Duration::ZERO;
    round(&swap, &mut alice, at + 2);
    let notes = format!("{:?}", alice.take_notes());
    let again = on_top(&swap, Role::Alice).expect(&notes);
    assert_eq!(fused(&again), 150);
}

/// The account of `role` has 1,000,000 plasma. A receive that pays `pays`
/// waits on top of its newest confirmed block. Returns the hash of that one.
fn receive_waits(swap: &Swap, role: Role, pays: u64) -> String {
    let own = account(swap, role);
    let [below, hash] = ["5a", "5b"].map(|byte| byte.repeat(32));
    let confirmed = json!({"hash": below, "height": 4, "blockType": 3, "address": own,
        "previousHash": "59".repeat(32), "fusedPlasma": 42_000, "difficulty": 0,
        "basePlasma": 21_000, "confirmationDetail": {"numConfirmations": 9,
        "momentumHeight": 90, "momentumHash": "ab".repeat(32), "momentumTimestamp": 5}});
    let receive = json!({"hash": hash, "height": 5, "blockType": 3, "address": own,
        "previousHash": below, "fusedPlasma": pays, "difficulty": 0, "basePlasma": 21_000,
        "toAddress": own, "fromBlockHash": "5c".repeat(32), "confirmationDetail": null});
    let mut node = swap.node.lock().unwrap();
    node.fused = Some(1_000_000);
    node.blocks.insert(below.clone(), confirmed);
    node.frontiers.insert(own, receive.clone());
    node.pool.push(receive);
    below
}

/// A pillar takes an account's blocks in their order. So the bid takes the
/// place of the lowest one that waits, here a receive below the send, and
/// pays more than that one. The plasma of both is there for it, and an
/// Unlock takes nearly all of it.
#[test]
fn a_bid_takes_the_place_of_the_lowest_block_that_waits() {
    for (role, momentums, pays) in [(Role::Bob, 3, 90_000), (Role::Alice, 1, 958_000)] {
        let swap = swap();
        let own = account(&swap, role);
        let confirmed = receive_waits(&swap, role, 45_000);
        let (mut party, at) = match role {
            Role::Alice => unlock_waits_on_top(&swap),
            Role::Bob => create_waits(&swap),
        };
        momentums_fill(&swap);
        assert_eq!(on_top(&swap, role).unwrap()["height"], 6);
        for second in 1..=momentums {
            round(&swap, &mut party, at + second);
        }
        let chain = chain_of(&swap.node, &own);
        let heights: Vec<_> = chain.iter().map(|block| &block["height"]).collect();
        assert_eq!(heights, [4, 5], "{:?}", party.take_notes());
        let bid = &chain[1];
        assert_eq!(bid["previousHash"], confirmed);
        assert_eq!(hash_of(bid), last_send(&party).hash);
        assert_eq!((fused(bid), &bid["difficulty"]), (pays, &json!(0)));
    }
}

/// The receive below a send that the session wants is not signed again: a bid
/// for the send takes its place.
#[test]
fn a_receive_leaves_the_lowest_place_to_a_send_that_is_wanted() {
    let swap = swap();
    let own = account(&swap, Role::Bob);
    receive_waits(&swap, Role::Bob, 45_000);
    let (mut bob, at) = create_waits(&swap);
    let before = chain_of(&swap.node, &own);
    assert_eq!(before.len(), 3);
    let mut receive = Loose {
        held_at: Some(50),
        ..Loose::new([0x5b; 32])
    };
    bob.again(&mut receive, "receive", at + 1).unwrap();
    assert_eq!(chain_of(&swap.node, &own), before);
    // It is, once the send is not there.
    {
        let mut node = swap.node.lock().unwrap();
        node.pool.pop();
        node.frontiers.insert(own.clone(), before[1].clone());
    }
    bob.again(&mut receive, "receive", at + 1).unwrap();
    let after = chain_of(&swap.node, &own);
    assert_eq!((after.len(), &after[1]["blockType"]), (2, &json!(3)));
    assert_eq!(hash_of(&after[1]), receive.hash);
    assert_ne!(receive.hash, [0x5b; 32]);
}

/// While the session runs, a receive that momentums pass over pays more only
/// if that takes no proof of work.
#[test]
fn a_receive_asks_for_no_work_while_the_session_runs() {
    for (fused, again) in [(45_000, false), (80_000, true)] {
        let swap = swap();
        let own = account(&swap, Role::Bob);
        receive_waits(&swap, Role::Bob, 45_000);
        momentums_fill(&swap);
        {
            let mut node = swap.node.lock().unwrap();
            (node.fused, node.pool_only) = (Some(fused), true);
            node.now = swap.early() as u64;
        }
        let mut bob = swap.start(Role::Bob).unwrap();
        let mut receive = Loose {
            held_at: Some(50),
            ..Loose::new([0x5b; 32])
        };
        bob.again(&mut receive, "receive", swap.early()).unwrap();
        assert_eq!(receive.hash != [0x5b; 32], again);
        let top = chain_of(&swap.node, &own).pop().unwrap();
        assert_eq!((hash_of(&top), difficulty(&top)), (receive.hash, 0));
    }
}

/// An Unlock's first block takes the lowest place at once. On top of what
/// waits it would be passed over with that, and would lack its plasma.
#[test]
fn a_first_unlock_is_built_below_what_waits() {
    let swap = swap();
    let own = account(&swap, Role::Alice);
    let confirmed = receive_waits(&swap, Role::Alice, 45_000);
    let (alice, _) = unlock_waits(&swap);
    let chain = chain_of(&swap.node, &own);
    let [below, unlock] = &chain[..] else {
        panic!("{chain:?}")
    };
    assert_eq!(below["hash"], confirmed);
    assert_eq!(unlock["previousHash"], confirmed);
    assert_eq!(hash_of(unlock), last_send(&alice).hash);
    assert_eq!((fused(unlock), difficulty(unlock)), (958_000, 0));
}

/// What a block pays, for each question to the node that a momentum can come
/// before and take the lowest block of the account. `ready` returns a party
/// whose next round builds one, and the time of that round. `None` where the
/// node refuses it, since the momentum came after the last check.
fn paid_across_a_momentum(
    role: Role,
    receive: u64,
    ready: impl Fn(&Swap) -> (Runtime<Mailbox>, i64),
) -> Vec<Option<u64>> {
    let mut paid = Vec::new();
    for calls in 0.. {
        let swap = swap();
        receive_waits(&swap, role, receive);
        let (mut party, at) = ready(&swap);
        let _ = party.take_notes();
        let momentum: Change = Box::new(|node| {
            node.momentum += 1;
            let lowest = node.pool.remove(0);
            node.confirm(lowest);
        });
        swap.node.lock().unwrap().after_calls = Some((calls, momentum));
        round(&swap, &mut party, at);
        if swap.node.lock().unwrap().after_calls.is_some() {
            break;
        }
        let notes = format!("{calls}: {:?}", party.take_notes());
        assert!(!notes.contains("not enough fused plasma"), "{notes}");
        let sent = on_top(&swap, role);
        assert!(
            sent.is_some() || notes.contains("publish refused"),
            "{notes}"
        );
        paid.push(sent.as_ref().map(fused));
    }
    paid.dedup();
    paid
}

/// A momentum can come between any two questions to the node and take a
/// block of the account. The account has the plasma of that block back, but a
/// new block that acknowledges an older momentum has not, and the node
/// refuses it if it pays with more. So a block on top pays with that plasma
/// if the momentum came early enough, and without it otherwise. One in the
/// lowest place has it either way, also from QSR fused since, and a bid that
/// the momentum overtakes is not made.
#[test]
fn a_block_pays_with_the_plasma_of_the_momentum_it_acknowledges() {
    let create = paid_across_a_momentum(Role::Bob, 965_000, |swap| {
        let at = swap.early();
        swap.bob_creates(at);
        swap.node.lock().unwrap().pool_only = true;
        (swap.start(Role::Bob).unwrap(), at)
    });
    assert_eq!(create, [Some(42_000), Some(35_000)]);

    let unlock = paid_across_a_momentum(Role::Alice, 400_000, |swap| {
        alice_may_unlock(swap);
        swap.node.lock().unwrap().pool_only = true;
        let at = swap.agreement.alice_unlock_deadline() - 200;
        (swap.start(Role::Alice).unwrap(), at)
    });
    assert_eq!(unlock, [Some(958_000), None, Some(958_000)]);

    let bid = paid_across_a_momentum(Role::Alice, 400_000, |swap| {
        let (mut alice, at) = unlock_waits_on_top(swap);
        alice.work_budget = Duration::ZERO;
        for second in 1..3 {
            round(swap, &mut alice, at + second);
        }
        swap.node.lock().unwrap().fused = Some(3_000_000);
        (alice, at + 3)
    });
    assert_eq!(bid, [Some(2_958_000), Some(558_000), Some(2_958_000)]);
}

/// Where the momentum's price has risen past twice what the block paid, the
/// bid pays twice the price.
#[test]
fn a_bid_pays_twice_the_momentum_s_price() {
    let swap = swap();
    let (mut bob, at) = create_waits(&swap);
    swap.node.lock().unwrap().prices = Some((5_000, 1_000));
    for second in 1..=3 {
        round(&swap, &mut bob, at + second);
    }
    assert_eq!(fused(&on_top(&swap, Role::Bob).unwrap()), 210_000);
}

/// What the account's fused plasma does not pay, proof of work does. A
/// search that does not finish goes on in the next round. An account that
/// cannot pay more leaves the block as it is.
#[test]
fn a_bid_adds_proof_of_work_when_fused_plasma_falls_short() {
    let swap = swap();
    {
        let mut node = swap.node.lock().unwrap();
        (node.base, node.fused) = (Some(1), Some(3));
    }
    let (mut bob, at) = create_waits(&swap);
    momentums_fill(&swap);
    let first = on_top(&swap, Role::Bob).unwrap();
    assert_eq!(fused(&first), 2);
    bob.work_budget = Duration::ZERO;
    for second in 1..=3 {
        round(&swap, &mut bob, at + second);
    }
    assert_eq!(on_top(&swap, Role::Bob).unwrap(), first);
    bob.work_budget = WORK_BUDGET;
    round(&swap, &mut bob, at + 4);
    let bid = on_top(&swap, Role::Bob).unwrap();
    assert_in_place_of(&bid, &first, &format!("{:?}", bob.take_notes()));
    assert_eq!(fused(&bid), 3);
    assert!(difficulty(&bid) >= 1_500 && meets(&bob, &bid));

    swap.node.lock().unwrap().pool[0]["difficulty"] = json!(pow::MAX_DIFFICULTY);
    for second in 5..=8 {
        round(&swap, &mut bob, at + second);
    }
    assert_eq!(last_send(&bob).hash, hash_of(&bid));
    let notes = bob.take_notes();
    let said = |note: &&String| note.contains("the account cannot pay more for it");
    assert_eq!(notes.iter().filter(said).count(), 1, "{notes:?}");
}

/// A momentum has the Create, and a receive waits above it. A bid in the
/// place of that receive would be a second Create on top of the first.
#[test]
fn a_bid_is_not_built_on_a_block_of_the_same_send() {
    let swap = swap();
    let (mut bob, at) = create_waits(&swap);
    let create = on_top(&swap, Role::Bob).unwrap();
    let mut receive = built_on(&create);
    for field in ["fusedPlasma", "difficulty", "basePlasma"] {
        receive[field] = create[field].clone();
    }
    {
        let mut node = swap.node.lock().unwrap();
        node.depth = Some(1);
        node.confirm_pool();
        let bob_s = account(&swap, Role::Bob);
        node.frontiers.insert(bob_s, receive.clone());
        node.pool.push(receive.clone());
    }
    let before = last_send(&bob);
    for second in 1..=8 {
        round(&swap, &mut bob, at + second);
    }
    let send = last_send(&bob);
    assert_eq!(
        (send.hash, send.earlier.len()),
        (hash_of(&create), before.earlier.len())
    );
    assert_eq!(swap.node.lock().unwrap().pool, [receive]);
}

/// A reorganization takes the chain back below the height at which the node
/// first had the block. The momentums count from the new top.
#[test]
fn momentums_that_were_rolled_back_do_not_count() {
    let swap = swap();
    let (mut bob, at) = create_waits(&swap);
    let first = last_send(&bob).hash;
    swap.node.lock().unwrap().momentum -= 1;
    let mut bids = Vec::new();
    for second in 1..=4 {
        // The first of these rounds has the height before the Create's.
        if second > 1 {
            swap.node.lock().unwrap().momentum += 1;
        }
        swap.node.lock().unwrap().now = (at + second) as u64;
        bob.pace = None;
        bob.round(at + second).unwrap();
        bids.push(last_send(&bob).hash != first);
    }
    assert_eq!(bids, [false, false, false, true]);
}

/// A node that is far behind does not know which momentum has the block. Only
/// the momentums after it is back count.
#[test]
fn a_node_that_is_behind_starts_no_bid() {
    let swap = swap();
    let (mut alice, at) = unlock_waits_from(&swap, 500);
    swap.node.lock().unwrap().fused = Some(100_000_000);
    let first = last_send(&alice).hash;
    let lag = COUNTS_FOR;
    // Enough momentums for a bid come before each round, also before the first
    // one in which the node is behind.
    for second in 1..=10 {
        swap.node.lock().unwrap().momentum += 3;
        alice.round(at + lag + second).unwrap();
        assert_eq!(last_send(&alice).hash, first, "{second}");
    }
    let back = at + lag + 11;
    for (second, bids) in [(0, false), (1, false), (2, false), (3, true)] {
        round(&swap, &mut alice, back + second);
        assert_eq!(last_send(&alice).hash != first, bids, "{second}");
    }
}

/// After how many momentums each send gets a better block, and why. An Unlock
/// whose `t` is out does not wait for three of them if one was full, nor for
/// any while it pays too little. A bid that the node refused, and one that
/// paid only a little more, make the wait twice as long, but not past a part of
/// the time that is left for such an Unlock.
#[test]
fn the_wait_for_a_bid_depends_on_the_send_and_on_the_bids_before() {
    use Why::{Outpaid, Stuck, Weak};
    let quiet = Wait {
        urgent: false,
        passed: 0,
        risen: false,
        weak: false,
        refused: 0,
        offers: 0,
        left: u64::MAX,
    };
    let first = |wait: Wait| {
        let mut waits = (0..200).map(|passed| (passed, Wait { passed, ..wait }.over()));
        waits.find_map(|(passed, why)| Some((passed, why?)))
    };
    let full = Wait {
        risen: true,
        ..quiet
    };
    let urgent = Wait {
        urgent: true,
        ..quiet
    };
    let urgent_full = Wait {
        urgent: true,
        ..full
    };
    assert_eq!(first(quiet), Some((3, Stuck)));
    assert_eq!(first(full), Some((3, Outpaid)));
    assert_eq!(first(urgent), Some((3, Stuck)));
    assert_eq!(first(urgent_full), Some((1, Outpaid)));
    for wait in [urgent, urgent_full] {
        assert_eq!(first(Wait { weak: true, ..wait }), Some((0, Weak)));
    }
    let long = Wait {
        passed: 3,
        ..urgent_full
    };
    assert_eq!(long.over(), Some(Stuck));

    let refused = |wait, refused| first(Wait { refused, ..wait });
    // The first three offers follow each other soon.
    let offers = |wait, offers| first(Wait { offers, ..wait });
    for few in 0..3 {
        assert_eq!(offers(quiet, few), Some((3, Stuck)));
        assert_eq!(offers(urgent, few), Some((3, Stuck)));
    }
    let offers = |wait, times| offers(wait, times + 2);
    for times in 1..8 {
        let twice = 1 << times.min(5);
        assert_eq!(refused(quiet, times), Some((3 * twice, Stuck)));
        assert_eq!(refused(full, times), Some((3 * twice, Outpaid)));
        let short = 1 << (times - 1).min(5);
        assert_eq!(refused(urgent, times).unwrap().0, short);
        assert_eq!(refused(urgent_full, times).unwrap().0, short);
        assert_eq!(offers(quiet, times), Some((3 * twice, Stuck)));
        assert_eq!(offers(urgent, times), Some((3 * twice, Stuck)));
        // They hold back no other bid.
        assert_eq!(offers(full, times), Some((3, Outpaid)));
        assert_eq!(offers(urgent_full, times), Some((1, Outpaid)));
        // An Unlock that has to be in time goes by the time that is left.
        for (left, most) in [(0, 3), (127, 3), (128, 4), (1_000, 31), (100_000, 96)] {
            let wait = Wait { left, ..urgent };
            assert_eq!(offers(wait, times), Some(((3 * twice).min(most), Stuck)));
            assert_eq!(refused(wait, times), Some((short.min(most), Stuck)));
        }
    }
}

/// The node refuses each bid. The block it holds is the send again, and the
/// next bid waits twice as long, so that the journal does not fill. Once the
/// node takes one, the wait is short again.
#[test]
fn a_refused_bid_is_taken_back_and_the_next_one_waits_longer() {
    let swap = swap();
    let (mut bob, at) = create_waits(&swap);
    momentums_fill(&swap);
    let first = last_send(&bob).hash;
    swap.node.lock().unwrap().refuses = true;
    let mut bids = Vec::new();
    for second in 1..=51 {
        if second == 25 {
            swap.node.lock().unwrap().refuses = false;
        }
        let before = last_send(&bob).earlier.len();
        round(&swap, &mut bob, at + second);
        let send = last_send(&bob);
        if send.earlier.len() > before {
            bids.push(second);
        } else if second < 25 {
            assert_eq!(send.hash, first, "{second}: {:?}", bob.take_notes());
        }
    }
    assert_eq!(bids, [3, 9, 21, 45, 48, 51]);
    let top = on_top(&swap, Role::Bob).unwrap();
    assert_eq!(last_send(&bob).hash, hash_of(&top));
}

/// While a bid is built, a momentum takes the block, or the chain reaches the
/// deadline of the send. The bid is dropped.
#[test]
fn a_bid_that_comes_too_late_is_dropped() {
    for (confirmed, why) in [
        (true, "the account changed while"),
        (false, "dropped a block that pays"),
    ] {
        let swap = swap();
        let (mut bob, at) = create_waits(&swap);
        let first = last_send(&bob);
        for second in 1..=2 {
            round(&swap, &mut bob, at + second);
        }
        let deadline = swap.agreement.bob_fund_deadline() as u64;
        swap.node.lock().unwrap().after_quote = Some(Box::new(move |node| {
            if confirmed {
                node.confirm_pool();
            } else {
                node.now = deadline;
            }
        }));
        round(&swap, &mut bob, at + 3);
        assert!(noted(&mut bob, why), "{why}");
        let send = last_send(&bob);
        assert_eq!(send.hash, first.hash);
        assert_eq!(send.earlier.len(), first.earlier.len());
    }
}

/// Bob in v1a, whose entry is live, once the node has dropped Alice's Unlock
/// of it for good.
struct Answer {
    node: Arc<Mutex<Node>>,
    bob: Runtime<Mailbox>,
    /// From when on he may reclaim his entry.
    reclaims: i64,
    /// How he reads her Unlock, which shows him `t`.
    unlock: Event,
}

impl Answer {
    fn new() -> Self {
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
        let unlock = last_send(&alice);
        assert_eq!(unlock.intent, Intent::UnlockShort);
        let data: Value = serde_json::from_slice(&unlock.signed).unwrap();
        let hash = encode::hex(&unlock.hash);
        node.lock().unwrap().blocks.remove(&hash).unwrap();
        Self {
            node,
            bob,
            reclaims: agreement.reclaim_from(LegId::Short),
            unlock: Event::UnlockSend {
                leg: LegId::Short,
                hash: unlock.hash,
                sender: agreement.alice.account,
                amount: [0; 32],
                data: STANDARD.decode(data["data"].as_str().unwrap()).unwrap(),
                confirmed_at: None,
            },
        }
    }

    /// The same once he has read her Unlock. A block has base plasma `base`,
    /// and his account has `fuses`. No momentum takes what he sends.
    fn unlocks(base: u64, fuses: u64) -> Self {
        let mut answer = Self::new();
        {
            let mut node = answer.node.lock().unwrap();
            (node.base, node.fused, node.pool_only) = (Some(base), Some(fuses), true);
        }
        let before = answer.reclaims - 50;
        assert!(answer.bob.record(answer.unlock.clone(), before).unwrap());
        answer
    }

    /// The sends in `pool`, the lowest first.
    fn intents(&self, pool: &[Value]) -> Vec<Intent> {
        let sends = self.bob.journal.prepared_sends();
        let sent = |block| sends.iter().find(|send| send.hash == hash_of(block));
        pool.iter()
            .map(|block| sent(block).unwrap().intent)
            .collect()
    }

    /// One round at `now`, under a new momentum. Returns the blocks in the
    /// pool, and Bob's notes.
    fn momentum(&mut self, now: i64) -> (Vec<Value>, String) {
        {
            let mut node = self.node.lock().unwrap();
            node.now = now as u64;
            node.momentum += 1;
        }
        self.bob.pace = None;
        let _ = self.bob.round(now);
        let notes = format!("{now}: {:?}", self.bob.take_notes());
        (self.node.lock().unwrap().pool.clone(), notes)
    }
}

/// Bob's Unlock of the long leg waits, and so does the Reclaim of his own
/// entry on top of it. The Unlock pays more first, also where refused bids
/// make it wait longer: a bid for the Reclaim would take its place. The
/// Reclaim is then built on the new one.
#[test]
fn a_send_leaves_the_place_of_another_one_below_it() {
    let mut answer = Answer::new();
    let node = answer.node.clone();
    node.lock().unwrap().pool_only = true;
    let start = answer.reclaims - 12;
    assert!(answer.bob.record(answer.unlock.clone(), start).unwrap());
    // The waits after them are one, two, four and eight momentums.
    let refused = [3, 4, 6, 10];
    let mut momentum = |second: i64| {
        answer.node.lock().unwrap().refuses = refused.contains(&second);
        answer.momentum(start + second)
    };
    let (pool, notes) = momentum(0);
    let [first] = &pool[..] else {
        panic!("{notes}")
    };
    assert_eq!(fused(first), 9_958_000);
    node.lock().unwrap().fused = Some(50_000_000);
    for second in 1..=11 {
        let (pool, notes) = momentum(second);
        assert_eq!(pool, std::slice::from_ref(first), "{notes}");
        let bids = notes.contains("over: paying more");
        assert_eq!(bids, refused.contains(&second), "{notes}");
    }
    // A bid for the Reclaim would be due at 15, and one for the Unlock is at
    // 18.
    let (both, notes) = momentum(12);
    assert_eq!((both.len(), &both[0]), (2, first), "{notes}");
    for second in 13..=17 {
        let (pool, notes) = momentum(second);
        assert_eq!(pool, both, "{notes}");
    }
    let (_, notes) = momentum(18);
    let (pool, _) = momentum(19);
    let [bid, reclaim] = &pool[..] else {
        panic!("{notes}")
    };
    assert_in_place_of(bid, first, &notes);
    assert!(fused(bid) > fused(first), "{notes}");
    assert_eq!(reclaim["previousHash"], bid["hash"]);
    assert_eq!(reclaim["data"], both[1]["data"]);
}

/// The other way round: Bob saw Alice's Unlock only when his Reclaim was out.
/// His Unlock of the long leg has a deadline and takes the lowest place at
/// once, and the Reclaim is built on it.
#[test]
fn an_unlock_takes_the_place_of_a_reclaim_that_waits() {
    let mut answer = Answer::new();
    let start = answer.reclaims;
    answer.node.lock().unwrap().pool_only = true;
    let (pool, notes) = answer.momentum(start);
    let [reclaim] = &pool[..] else {
        panic!("{notes}")
    };
    assert!(answer.bob.record(answer.unlock.clone(), start).unwrap());
    let (pool, notes) = answer.momentum(start + 1);
    let [unlock, after] = &pool[..] else {
        panic!("{notes}")
    };
    assert_eq!(unlock["previousHash"], reclaim["previousHash"], "{notes}");
    assert_eq!((fused(unlock), fused(after)), (9_958_000, 42_000));
    assert_eq!(after["data"], reclaim["data"]);
    assert_eq!(after["previousHash"], unlock["hash"]);
}

/// The Unlock waits on top of the Reclaim all the same, as a replacement of a
/// dropped one can. Once momentums have passed over both, the bid is for the
/// Unlock. Each bid for the Reclaim would have dropped it.
#[test]
fn a_bid_for_an_unlock_takes_the_place_of_a_reclaim_below_it() {
    let mut answer = Answer::new();
    let start = answer.reclaims;
    answer.node.lock().unwrap().pool_only = true;
    let (pool, notes) = answer.momentum(start);
    assert_eq!(pool.len(), 1, "{notes}");
    assert!(answer.bob.record(answer.unlock.clone(), start).unwrap());
    send_on_top(&mut answer.bob, Intent::UnlockLong, start);
    let (both, notes) = answer.momentum(start + 1);
    let [reclaim, unlock] = &both[..] else {
        panic!("{notes}")
    };
    assert_eq!((fused(reclaim), fused(unlock)), (42_000, 9_916_000));
    answer.node.lock().unwrap().fused = Some(50_000_000);
    for second in 2..=3 {
        let (pool, notes) = answer.momentum(start + second);
        assert_eq!(pool, both, "{notes}");
    }
    let (_, notes) = answer.momentum(start + 4);
    let (pool, _) = answer.momentum(start + 5);
    let [bid, after] = &pool[..] else {
        panic!("{notes}")
    };
    assert_eq!(bid["data"], unlock["data"], "{notes}");
    assert_eq!(bid["previousHash"], reclaim["previousHash"]);
    assert_eq!(fused(bid), 49_958_000);
    assert_eq!(after["data"], reclaim["data"]);
    assert_eq!(after["previousHash"], bid["hash"]);
}

/// His node has dropped that Reclaim when he sees her Unlock. His Unlock does
/// not wait until it is back, which can take a search for proof of work. The
/// Unlock takes its place, and the Reclaim goes out again on top.
#[test]
fn an_unlock_does_not_wait_for_a_reclaim_that_the_node_dropped() {
    let mut answer = Answer::new();
    let start = answer.reclaims;
    let node = answer.node.clone();
    let bob = encode::address(&answer.bob.keys.account().address());
    let below = node.lock().unwrap().frontiers.get(&bob).cloned();
    node.lock().unwrap().pool_only = true;
    let (pool, notes) = answer.momentum(start);
    let [reclaim] = &pool[..] else {
        panic!("{notes}")
    };
    {
        let mut node = node.lock().unwrap();
        node.pool.clear();
        node.frontiers.insert(bob, below.unwrap());
    }
    assert!(answer.bob.record(answer.unlock.clone(), start).unwrap());
    let (pool, notes) = answer.momentum(start + 1);
    let [unlock, after] = &pool[..] else {
        panic!("{notes}")
    };
    assert_eq!(unlock["previousHash"], reclaim["previousHash"], "{notes}");
    assert_eq!(fused(unlock), 9_958_000);
    assert_eq!(after["data"], reclaim["data"]);
    assert_eq!(after["previousHash"], unlock["hash"]);
}

/// Bob answers Alice's Unlock, and `t` is out already. His own does not wait
/// for proof of work that a round did not find if fused plasma alone pays the
/// price, also the one at the end of the search.
#[test]
fn bob_s_unlock_does_not_wait_for_its_proof_of_work() {
    for (fuses, price, out) in [
        (150_000, 1_500, true),
        (150_000, 1_510, false),
        (100_000, 1_000, true),
        (99_000, 1_000, false),
    ] {
        let mut answer = Answer::unlocks(100_000, fuses);
        answer.bob.work_budget = Duration::ZERO;
        answer.node.lock().unwrap().after_quote =
            Some(Box::new(move |node| node.prices = Some((price, 1_000))));
        let (pool, notes) = answer.momentum(answer.reclaims - 10);
        let paid: Vec<_> = pool.iter().map(fused).collect();
        assert_eq!(paid, if out { vec![fuses] } else { vec![] }, "{notes}");
    }
}

/// His account lacks one unit of plasma for the price. The first Unlock pays
/// that with a little work, and a search for twice the price ends before it has
/// found that. The most work that it found is enough for a better Unlock.
///
/// A search is a matter of luck: of 40, about 39 find a twentieth, and 7 all.
#[test]
fn bob_s_unlock_pays_with_the_most_work_that_a_search_found() {
    let (mut better, mut all) = (0, 0);
    for seed in 1..=40 {
        let _world = searches(seed, 150_000);
        let mut answer = Answer::unlocks(1_000, 999);
        answer.bob.work_budget = Duration::from_secs(2);
        let (pool, notes) = answer.momentum(answer.reclaims - 10);
        let [unlock] = &pool[..] else {
            panic!("{notes}")
        };
        assert_eq!(fused(unlock), 999);
        assert!(difficulty(unlock) >= 1_500, "{notes}");
        assert!(meets(&answer.bob, unlock), "{notes}");
        // A twentieth more is worth another block, and twice as much was asked.
        better += i32::from(difficulty(unlock) >= 50 * 1_500);
        all += i32::from(difficulty(unlock) >= 1_001 * 1_500);
    }
    assert!(better >= 30 && all <= 24, "{better} {all}");
}

/// While an Unlock pays less than twice the price, each round searches on for
/// that, without waiting for a momentum to pass over it. One that pays twice
/// the price waits until a full one has. After a bid that the node refused it
/// waits longer, or refused ones would fill the journal.
#[test]
fn a_search_goes_on_while_an_unlock_pays_less_than_twice_the_price() {
    let mut answer = Answer::unlocks(10, 10);
    let start = answer.reclaims - 50;
    let node = answer.node.clone();
    // The units of plasma that its work is worth, and the blocks before it.
    let mut paid = |second: i64, budget: Duration| {
        answer.bob.work_budget = budget;
        let (pool, notes) = answer.momentum(start + second);
        let [unlock] = &pool[..] else {
            panic!("{notes}")
        };
        assert_eq!(fused(unlock), 10, "{notes}");
        assert!(difficulty(unlock) == 0 || meets(&answer.bob, unlock));
        let blocks = last_send(&answer.bob).earlier.len();
        (difficulty(unlock) / 1_500, blocks)
    };
    assert_eq!(paid(0, Duration::ZERO), (0, 0));
    assert_eq!(paid(1, Duration::ZERO), (0, 0));
    let (twice, blocks) = paid(2, WORK_BUDGET);
    assert!(twice >= 10 && blocks == 1, "{twice} {blocks}");
    assert_eq!(paid(3, WORK_BUDGET), (twice, 1));
    assert_eq!(paid(4, WORK_BUDGET), (twice, 1));

    node.lock().unwrap().prices = Some((1_001, 1_000));
    let (more, blocks) = paid(5, WORK_BUDGET);
    assert!(more > twice && blocks == 2, "{more} {blocks}");
    node.lock().unwrap().refuses = true;
    assert_eq!(paid(6, WORK_BUDGET), (more, 3));
    node.lock().unwrap().refuses = false;
    let (most, blocks) = paid(7, WORK_BUDGET);
    assert!(most > more && blocks == 4, "{most} {blocks}");
}

/// An Unlock that pays one and a half times the price asks for the other half,
/// and not for twice what it pays: no momentum has passed over it, and that is
/// found sooner.
#[test]
fn an_unlock_that_pays_too_little_asks_for_twice_the_price() {
    let _world = searches(1, 20_000);
    let mut answer = Answer::unlocks(1_000_000, 1_500_000);
    answer.bob.work_budget = Duration::from_millis(100);
    let (pool, notes) = answer.momentum(answer.reclaims - 50);
    assert_eq!((fused(&pool[0]), difficulty(&pool[0])), (1_500_000, 0));
    let asks = "no proof of work for difficulty 750000000 ";
    assert!(notes.contains(asks), "{notes}");
}

/// More QSR is fused for the account by now, so an Unlock could do without
/// proof of work. It names that of the block before it all the same, which
/// makes it pay more at no cost.
#[test]
fn an_unlock_with_enough_fused_plasma_still_names_the_work_it_has() {
    // A nonce is worth a random amount. About one in a thousand is worth so much
    // that the next Unlock has to pay all the plasma that there is.
    let (mut answer, start, first) = loop {
        let mut answer = Answer::unlocks(50, 50);
        let start = answer.reclaims - 50;
        let (first, notes) = answer.momentum(start);
        assert!(difficulty(&first[0]) >= 50 * 1_500, "{notes}");
        if difficulty(&first[0]) < 50_000 * 1_500 {
            break (answer, start, first);
        }
    };
    {
        let mut node = answer.node.lock().unwrap();
        (node.fused, node.prices) = (Some(100_000), Some((1_001, 1_000)));
    }
    answer.bob.work_budget = Duration::ZERO;
    let (pool, notes) = answer.momentum(start + 1);
    assert_in_place_of(&pool[0], &first[0], &notes);
    assert_eq!(fused(&pool[0]), 99_900, "{notes}");
    assert_eq!(pool[0]["nonce"], first[0]["nonce"], "{notes}");
    assert!(difficulty(&pool[0]) >= 34 * 1_500, "{notes}");
}

/// The node refuses each bid for an Unlock that pays less than twice the
/// price, or none arrives. The next one waits for one momentum, then two, four
/// and so on, although the search goes on: a node like that would fill the
/// journal.
#[test]
fn a_refused_bid_makes_an_unlock_wait_that_pays_too_little() {
    for deaf in [false, true] {
        let mut answer = Answer::unlocks(10, 10);
        let start = answer.reclaims - 50;
        answer.bob.work_budget = Duration::ZERO;
        let (first, _) = answer.momentum(start);
        answer.bob.work_budget = WORK_BUDGET;
        {
            let mut node = answer.node.lock().unwrap();
            (node.refuses, node.deaf) = (!deaf, deaf);
        }
        let mut bids = Vec::new();
        for second in 1..=16 {
            let before = last_send(&answer.bob).earlier.len();
            let (pool, notes) = answer.momentum(start + second);
            assert_eq!(pool, first, "{notes}");
            if last_send(&answer.bob).earlier.len() > before {
                bids.push(second);
            }
        }
        assert_eq!(bids, [1, 2, 4, 8, 16], "{deaf}");
    }
}

/// A bid is journaled, and then its publication gets no answer, or the
/// process stops before it. The node holds the block before it, and with the
/// same work under the same momentum the next bid is that block again. The
/// session takes no block twice, so it is only published again.
#[test]
fn a_bid_that_never_arrived_is_published_again() {
    let mut answer = Answer::unlocks(10, 10);
    let at = answer.reclaims - 50;
    answer.bob.work_budget = Duration::ZERO;
    let (first, _) = answer.momentum(at);
    answer.bob.work_budget = WORK_BUDGET;
    answer.node.lock().unwrap().deaf = true;
    let _ = answer.bob.round(at);
    assert_eq!(answer.node.lock().unwrap().pool, first);
    let sent = last_send(&answer.bob);
    assert_eq!(sent.hash, hash_of(&first[0]));
    let [(bid, _)] = &sent.earlier[..] else {
        panic!("{:?}", answer.bob.take_notes())
    };

    answer.node.lock().unwrap().deaf = false;
    // As after a restart.
    answer.bob.attempts.clear();
    for _ in 0..2 {
        let ended = answer.bob.round(at).err();
        let ends = ended
            .as_ref()
            .is_some_and(|error| !error.fails_one_action());
        assert!(!ends, "{ended:?}");
    }
    let notes = answer.bob.take_notes();
    let pool = answer.node.lock().unwrap().pool.clone();
    assert_eq!(hash_of(&pool[0]), *bid, "{notes:?}");
    let sent = last_send(&answer.bob);
    assert_eq!((sent.hash, sent.earlier.len()), (*bid, 1), "{notes:?}");
}

/// A node that is far behind may not know the momentum that has a block, so its
/// momentums do not count. An Unlock that pays less than twice the price
/// searches on all the same.
#[test]
fn an_unlock_that_pays_too_little_searches_on_with_a_node_that_is_behind() {
    let mut answer = Answer::unlocks(10, 10);
    let at = answer.reclaims - 50;
    answer.bob.work_budget = Duration::ZERO;
    let (first, _) = answer.momentum(at);
    assert_eq!(difficulty(&first[0]), 0);
    answer.bob.work_budget = WORK_BUDGET;
    let lag = COUNTS_FOR;
    for second in 1..=5 {
        answer.node.lock().unwrap().momentum += 1;
        let _ = answer.bob.round(at + lag + second);
    }
    let notes = answer.bob.take_notes();
    let pool = answer.node.lock().unwrap().pool.clone();
    assert!(difficulty(&pool[0]) >= 10 * 1_500, "{notes:?}");
    assert_eq!(last_send(&answer.bob).earlier.len(), 1, "{notes:?}");
}

/// When the offers for a send come that no full momentum has passed over, in
/// momentums after its first block: from the fourth on, the wait is twice as long
/// each time.
const OFFERS: [i64; 6] = [3, 6, 9, 15, 27, 51];

/// The same for an Unlock whose `t` is out, with about 360 momentums until its
/// entry expires: it never waits for more than one in 32 of them.
const HURRIED: [i64; 6] = [3, 6, 9, 15, 26, 37];

/// How many of them have come by then.
fn offers(due: [i64; 6], second: i64) -> u64 {
    due.iter().filter(|due| second >= **due).count() as u64
}

/// No momentum is full, and the Unlock waits all the same: perhaps only
/// Bob's node has it. Its peers take a block that they do not know. So one
/// that pays a little more is enough, and leaves his Reclaim its plasma. The
/// work that its nonce is worth has something left for that.
#[test]
fn an_unlock_that_waits_for_no_reason_is_offered_again() {
    let mut answer = Answer::unlocks(21_000, 10_000_000);
    answer.bob.work_budget = Duration::from_millis(5);
    let start = answer.reclaims - 50;
    for second in 0..=46 {
        let (pool, notes) = answer.momentum(start + second);
        let paid = (fused(&pool[0]), difficulty(&pool[0]));
        let more = offers(HURRIED, second);
        assert_eq!(paid, (9_958_000 + more, 0), "{notes}");
        // It does not look for work to pay twice as much.
        assert!(!notes.contains("proof of work for"), "{notes}");
    }

    // One nonce in four leaves too little for six offers.
    let lucky = (0..20).find_map(|_| {
        let mut answer = Answer::unlocks(20, 20);
        let (pool, notes) = answer.momentum(start);
        assert!(difficulty(&pool[0]) >= 20 * 1_500, "{notes}");
        let (nonce, data) = work(&answer.bob, &pool[0]);
        let worth = pow::Work::on(nonce, &data).difficulty;
        let enough = worth >= difficulty(&pool[0]) + 6 * 1_500;
        enough.then_some((answer, pool))
    });
    let (mut answer, first) = lucky.expect("a block keeps back some of its work");
    answer.bob.work_budget = Duration::ZERO;
    for second in 1..=46 {
        let (pool, notes) = answer.momentum(start + second);
        let paid = (fused(&pool[0]), difficulty(&pool[0]));
        let work = difficulty(&first[0]) + offers(HURRIED, second) * 1_500;
        assert_eq!(paid, (20, work), "{notes}");
        assert_eq!(pool[0]["nonce"], first[0]["nonce"], "{notes}");
    }
}

/// The node drops one block after the other, and Bob has signed his Create again
/// once already. So the next one waits until a momentum is near, but for two of
/// them at most: here they come faster than one in ten seconds.
#[test]
fn a_block_waits_for_two_momentums_at_most_after_a_drop() {
    let swap = swap();
    let (mut bob, at) = create_waits(&swap);
    let mut waits = Vec::new();
    let mut second = 0;
    for _ in 0..3 {
        forget_sends(&swap, Role::Bob);
        let before = last_send(&bob).hash;
        let since = second;
        while last_send(&bob).hash == before {
            assert!(second - since < 10, "{:?}", bob.take_notes());
            second += 1;
            {
                let mut node = swap.node.lock().unwrap();
                node.now = (at + second) as u64;
                node.momentum += 1;
            }
            bob.round(at + second).unwrap();
        }
        waits.push(second - since);
        // It is there, so the next drop is the first in a row.
        bob.round(at + second).unwrap();
    }
    assert_eq!(waits, [3, 3, 3], "{:?}", bob.take_notes());
}

/// The contract goes by the time of the momentums. Bob's clock is a quarter of an
/// hour behind that, and his Unlock does not wait for longer because of it.
#[test]
fn an_unlock_goes_by_the_time_that_the_chain_has_left() {
    let mut answer = Answer::unlocks(21_000, 10_000_000);
    let start = answer.reclaims - 50;
    for second in 0..=46 {
        {
            let mut node = answer.node.lock().unwrap();
            node.now = (start + second) as u64;
            node.momentum += 1;
        }
        answer.bob.pace = None;
        let _ = answer.bob.round(start + second - 900);
        let paid = fused(&answer.node.lock().unwrap().pool[0]);
        let notes = answer.bob.take_notes();
        assert_eq!(paid, 9_958_000 + offers(HURRIED, second), "{notes:?}");
    }
}

/// The same for a Create, which takes no more plasma than it needs. An offer
/// that the node refuses counts too. After the node has dropped the block, the
/// count starts again: the new one goes to every peer.
#[test]
fn a_create_that_waits_for_no_reason_is_offered_again() {
    let swap = swap();
    let (mut bob, at) = create_waits(&swap);
    let paid = |second: i64, bob: &mut Runtime<Mailbox>| {
        round(&swap, bob, at + second);
        let create = on_top(&swap, Role::Bob).unwrap();
        assert_eq!(difficulty(&create), 0);
        fused(&create) - 42_000
    };
    for second in 1..=30 {
        swap.node.lock().unwrap().refuses = second == 15;
        let refused = u64::from(second >= 15);
        let due = offers(OFFERS, second);
        assert_eq!(paid(second, &mut bob), due - refused, "{second}");
    }
    forget_sends(&swap, Role::Bob);
    let after: Vec<_> = (31..=38).map(|second| paid(second, &mut bob)).collect();
    assert_eq!(after, [0, 0, 0, 1, 1, 1, 2, 2], "{:?}", bob.take_notes());
}

/// A Create names what its nonce is worth, since that costs nothing. An Unlock
/// has to pay more than a Reclaim that waits below it, so that one names only
/// what it asked for.
#[test]
fn a_reclaim_names_only_the_work_that_it_asked_for() {
    let asked = 40 * 1_500;
    let lucky = || {
        let swap = swap();
        {
            let mut node = swap.node.lock().unwrap();
            (node.base, node.fused) = (Some(20), Some(0));
        }
        let (bob, _) = create_waits(&swap);
        let create = on_top(&swap, Role::Bob).unwrap();
        assert!(difficulty(&create) >= asked && meets(&bob, &create));
        difficulty(&create) > asked
    };
    // Two nonces in three are worth enough more than that.
    assert!((0..20).any(|_| lucky()));

    for _ in 0..4 {
        let mut answer = Answer::new();
        {
            let mut node = answer.node.lock().unwrap();
            (node.base, node.fused, node.pool_only) = (Some(20), Some(0), true);
        }
        let (pool, notes) = answer.momentum(answer.reclaims);
        assert_eq!(answer.intents(&pool), [Intent::ReclaimShort], "{notes}");
        assert_eq!(difficulty(&pool[0]), asked, "{notes}");
        assert!(meets(&answer.bob, &pool[0]), "{notes}");
    }
}

/// The momentums are full, and what a round found makes an Unlock pay less
/// than a twentieth more. That is not worth another block, until so many have
/// passed over it that other nodes may not have it.
#[test]
fn a_bid_that_gains_little_waits() {
    let mut answer = Answer::unlocks(1_000, 140_000_000);
    answer.bob.work_budget = Duration::from_millis(500);
    let start = answer.reclaims - 50;
    answer.node.lock().unwrap().prices = Some((1_001, 1_000));
    let (first, _) = answer.momentum(start);
    for second in 1..=2 {
        let (pool, notes) = answer.momentum(start + second);
        assert_eq!(pool, first, "{notes}");
        assert!(notes.contains("no proof of work for"), "{notes}");
    }
    let (pool, notes) = answer.momentum(start + 3);
    assert_in_place_of(&pool[0], &first[0], &notes);
    // It aims at twice as much, not only at a little more.
    assert_eq!(fused(&pool[0]), 140_000_000, "{notes}");
}

/// A search ends at the first nonce that is worth what was asked for. A block
/// that names less than that would pay less than twice the price, and the next
/// round would search again.
#[test]
fn a_block_names_no_less_work_than_was_asked_for() {
    let mut answer = Answer::unlocks(2, 0);
    let twice_the_price = Payment {
        fused: 0,
        difficulty: 4 * 1_500,
    };
    let hurry = Hurry {
        base: 2,
        rival: None,
        limit: Some(WORK_BUDGET),
    };
    for place in 0..12 {
        answer.bob.work_left = WORK_BUDGET;
        let position = Position {
            chain_id: 69,
            previous_hash: [place; 32],
            height: 2,
            momentum_hash: [1; 32],
            momentum_height: 100,
        };
        let work = answer
            .bob
            .work(&position, twice_the_price, true, Some(hurry));
        assert!(work.unwrap().difficulty >= twice_the_price.difficulty);
    }
}

/// Proof of work is so dear that an Unlock asks for more of it than the
/// engine waits for with any other block. It searches all the same, for as
/// long as there is time.
#[test]
fn an_unlock_searches_for_as_much_work_as_it_needs() {
    let _world = searches(1, 20_000);
    let mut answer = Answer::unlocks(1_000_000, 0);
    answer.bob.work_budget = Duration::from_millis(200);
    let (pool, notes) = answer.momentum(answer.reclaims - 50);
    assert!(pool.is_empty(), "{notes}");
    let asks = "no proof of work for difficulty 1500000000 ";
    assert!(notes.contains(asks), "{notes}");
}

/// By Bob's clock, the entry expires now, so that no time is left to look for
/// twice the price. A search for what lets the Unlock go out at all has the
/// whole round.
#[test]
fn a_search_goes_on_until_an_unlock_can_go_out() {
    let mut answer = Answer::unlocks(600_000, 599_999);
    let Terms::V1a(agreement) = answer.bob.terms.clone() else {
        unreachable!()
    };
    // By his clock, no time is left.
    let expiry = agreement.leg(LegId::Long).expiry;
    answer.node.lock().unwrap().now = expiry as u64 - 1;
    let _ = answer.bob.round(expiry);
    let notes = answer.bob.take_notes();
    let pool = answer.node.lock().unwrap().pool.clone();
    let [unlock] = &pool[..] else {
        panic!("{notes:?}")
    };
    assert!(difficulty(unlock) >= 1_500, "{notes:?}");
}

/// His Reclaim is out when he reads `t`, and has all the plasma of his
/// account. Proof of work is too dear to pay for his Unlock on top of it. In
/// the place of the Reclaim, the Unlock has that plasma, and needs only the
/// work that it takes to pay more than the Reclaim.
#[test]
fn an_unlock_has_the_plasma_of_a_reclaim_that_waits() {
    let mut answer = Answer::new();
    {
        let mut node = answer.node.lock().unwrap();
        (node.base, node.fused, node.pool_only) = (Some(84_380), Some(100_000), true);
        node.prices = Some((1_000, 8_100));
    }
    let start = answer.reclaims;
    let (pool, notes) = answer.momentum(start);
    let [reclaim] = &pool[..] else {
        panic!("{notes}")
    };
    assert_eq!(fused(reclaim), 100_000);
    assert!(answer.bob.record(answer.unlock.clone(), start).unwrap());
    answer.bob.work_budget = Duration::ZERO;
    let (pool, notes) = answer.momentum(start + 1);
    assert_eq!(answer.intents(&pool), [Intent::ReclaimShort], "{notes}");
    assert_eq!(last_send(&answer.bob).intent, Intent::ReclaimShort);
    answer.bob.work_budget = Duration::from_secs(2);
    let (pool, notes) = answer.momentum(start + 2);
    assert_eq!(answer.intents(&pool), [Intent::UnlockLong], "{notes}");
    assert_eq!(pool[0]["previousHash"], reclaim["previousHash"]);
    assert_eq!(fused(&pool[0]), 100_000);
    assert!(meets(&answer.bob, &pool[0]), "{notes}");
}

/// His node drops an Unlock whose work was enough for twice the price, and the
/// price has gone up. That work is not enough for twice the new one, and still
/// pays for an Unlock at the same place.
#[test]
fn a_dropped_unlock_s_work_pays_although_it_asks_for_more() {
    let mut answer = Answer::unlocks(1_000, 1_999);
    let node = answer.node.clone();
    let bob = encode::address(&answer.bob.keys.account().address());
    let below = node.lock().unwrap().frontiers.get(&bob).cloned();
    let start = answer.reclaims - 10;
    let (pool, notes) = answer.momentum(start);
    let [first] = &pool[..] else {
        panic!("{notes}")
    };
    assert_eq!(fused(first), 1_999);
    assert!(difficulty(first) >= 1_500);
    {
        let mut node = node.lock().unwrap();
        node.pool.clear();
        node.frontiers.insert(bob, below.unwrap());
        // What the nonce is worth is a matter of luck. The price takes nearly all
        // of it and of the fused plasma.
        let units = worth(&answer.bob, first) / 1_500 + 1_999;
        let price = units / 1_000 * 1_000;
        assert!(price >= 2_000 && 2 * price > units, "{units}");
        node.prices = Some((price, price));
    }
    answer.bob.work_budget = Duration::ZERO;
    let (pool, notes) = answer.momentum(start + 1);
    let [again] = &pool[..] else {
        panic!("{notes}")
    };
    assert_eq!(again["previousHash"], first["previousHash"]);
    assert_eq!(again["nonce"], first["nonce"], "{notes}");
    assert!(meets(&answer.bob, again), "{notes}");
}

/// Three seconds before the entry expires, a search for the whole round
/// would leave no time for a momentum. Nor does the search for a bid after it
/// take that long.
#[test]
fn a_search_leaves_an_unlock_time_for_a_momentum() {
    assert_eq!([-5, 0].map(patience), [Duration::ZERO; 2]);
    assert_eq!(patience(40), Duration::from_secs(10));
    assert_eq!(patience(3), Duration::from_millis(750));

    let mut answer = Answer::unlocks(600_000, 600_000);
    let Terms::V1a(agreement) = answer.bob.terms.clone() else {
        unreachable!()
    };
    let expiry = agreement.leg(LegId::Long).expiry;
    let started = Instant::now();
    let (pool, notes) = answer.momentum(expiry - 3);
    assert_eq!(
        pool.iter().map(fused).collect::<Vec<_>>(),
        [600_000],
        "{notes}"
    );
    // It takes long to find more than this one has.
    answer.node.lock().unwrap().pool[0]["difficulty"] = json!(600_000_000);
    let (pool, notes) = answer.momentum(expiry - 2);
    assert_eq!(pool.len(), 1, "{notes}");
    assert!(started.elapsed() < WORK_BUDGET / 2, "{notes}");
}

/// A search for a better block for an Unlock could take thirty seconds. It ends
/// after 28, eight seconds after a momentum is due, and not right after one.
#[test]
fn a_search_for_a_better_unlock_ends_in_time_for_a_momentum() {
    let _world = searches(1, 200);
    let mut answer = Answer::unlocks(600_000, 600_000);
    answer.bob.work_budget = WORK_BUDGET;
    let started = simulated::now();
    let (pool, notes) = answer.momentum(answer.reclaims - 50);
    assert_eq!(pool.len(), 1, "{notes}");
    assert_eq!(WORK_BUDGET, Duration::from_secs(30));
    let took = simulated::now() - started;
    assert_eq!(took, Duration::from_secs(28), "{notes}");
}

/// His Unlock is still to come, as while its proof of work is searched for.
/// The Reclaim of his own entry has no deadline. It does not go ahead, where
/// it would have the lower place and take the plasma. Nor does it once his
/// node has dropped both, in whichever order they were journaled.
#[test]
fn a_reclaim_does_not_go_ahead_of_an_unlock_still_to_come() {
    let both = [Intent::UnlockLong, Intent::ReclaimShort];
    for reclaim_first in [false, true] {
        let mut answer = Answer::new();
        let node = answer.node.clone();
        let bob = encode::address(&answer.bob.keys.account().address());
        let below = node.lock().unwrap().frontiers.get(&bob).cloned().unwrap();
        node.lock().unwrap().pool_only = true;
        let start = answer.reclaims;
        if reclaim_first {
            let (pool, notes) = answer.momentum(start);
            assert_eq!(answer.intents(&pool), [Intent::ReclaimShort], "{notes}");
        }
        assert!(answer.bob.record(answer.unlock.clone(), start).unwrap());
        if !reclaim_first {
            answer.bob.withhold(Intent::UnlockLong);
            let (pool, notes) = answer.momentum(start + 1);
            assert_eq!(answer.intents(&pool), [], "{notes}");
            answer.bob.withheld.clear();
        }
        let (pool, notes) = answer.momentum(start + 2);
        assert_eq!(answer.intents(&pool), both, "{notes}");

        {
            let mut node = node.lock().unwrap();
            node.pool.clear();
            node.frontiers.insert(bob, below);
        }
        answer.bob.withhold(Intent::UnlockLong);
        let (pool, notes) = answer.momentum(start + 3);
        assert_eq!(answer.intents(&pool), [], "{notes}");
        answer.bob.withheld.clear();
        let (pool, notes) = answer.momentum(start + 4);
        assert_eq!(answer.intents(&pool), both, "{notes}");
    }
}

/// His Reclaim waits already. A bid for it would take plasma that his Unlock
/// pays with, so there is none while the Unlock is still to come.
#[test]
fn a_reclaim_pays_no_more_while_an_unlock_is_still_to_come() {
    for to_come in [false, true] {
        let mut answer = Answer::new();
        answer.node.lock().unwrap().pool_only = true;
        let start = answer.reclaims;
        let (first, _) = answer.momentum(start);
        if to_come {
            assert!(answer.bob.record(answer.unlock.clone(), start).unwrap());
            answer.bob.withhold(Intent::UnlockLong);
        }
        let mut notes = String::new();
        for second in 1..=4 {
            notes += &answer.momentum(start + second).1;
        }
        let pool = answer.node.lock().unwrap().pool.clone();
        assert_eq!(answer.intents(&pool), [Intent::ReclaimShort], "{notes}");
        assert_eq!(pool == first, to_come, "{notes}");
    }
}

/// Anyone can make the contract pay Bob at any time. A receive pays less than
/// his Unlock, so momentums that would take the Unlock can pass over both if
/// it is built on one. He receives nobody else's payout before his Unlock is
/// confirmed, also not while it waits.
#[test]
fn bob_s_unlock_is_built_on_no_receive_that_someone_else_timed() {
    let mut answer = Answer::new();
    let at = answer.reclaims - 50;
    let own = encode::address(&answer.bob.keys.account().address());
    answer.node.lock().unwrap().payout(&own);
    let receives = |answer: &Answer| answer.node.lock().unwrap().receives;
    for second in 0..5 {
        let (_, notes) = answer.momentum(at + second);
        assert_eq!(receives(&answer), 0, "{notes}");
    }
    answer.node.lock().unwrap().pool_only = true;
    assert!(answer.bob.record(answer.unlock.clone(), at + 5).unwrap());
    for second in 5..8 {
        let (_, notes) = answer.momentum(at + second);
        let unlock = last_send(&answer.bob);
        assert_eq!(unlock.intent, Intent::UnlockLong, "{notes}");
        assert_eq!((unlock.confirmed, receives(&answer)), (false, 0), "{notes}");
    }
    {
        let mut node = answer.node.lock().unwrap();
        node.pool_only = false;
        node.confirm_pool();
    }
    let mut notes = String::new();
    for second in 8..10 {
        notes += &answer.momentum(at + second).1;
    }
    assert!(last_send(&answer.bob).confirmed, "{notes}");
    assert_eq!(receives(&answer), 1, "{notes}");
}

/// Alice's Unlock still waits when its entry has expired, and the Reclaim of
/// her own entry waits on top of it. The contract would refuse the Unlock by
/// now, so a bid for the Reclaim takes its place.
#[test]
fn a_send_takes_the_place_of_one_that_came_too_late() {
    let V1a {
        node,
        mut alice,
        mut bob,
        agreement,
        at,
        ..
    } = V1a::entry_is_live();
    node.lock().unwrap().pool_only = true;
    run_until((&mut alice, &mut bob), at, |alice, _| {
        alice.session().revealed()
    });
    let alice_s = encode::address(&agreement.alice.account);
    let pooled = || {
        let mut pool = node.lock().unwrap().pool.clone();
        pool.retain(|block| block["address"] == *alice_s);
        pool
    };
    let first = pooled();
    assert_eq!(first.len(), 1);
    node.lock().unwrap().fused = Some(50_000_000);
    let start = agreement.reclaim_from(LegId::Long);
    for second in 0..=4 {
        {
            let mut node = node.lock().unwrap();
            node.now = (start + second) as u64;
            node.momentum += 1;
        }
        let _ = alice.round(start + second);
        if second < 3 {
            assert_eq!((pooled().len(), &pooled()[0]), (2, &first[0]));
        }
    }
    let reclaim = last_send(&alice);
    assert_eq!(reclaim.intent, Intent::ReclaimLong);
    let notes = format!("{:?}", alice.take_notes());
    let pool = pooled();
    assert_eq!(pool.len(), 1, "{notes}");
    assert_eq!(hash_of(&pool[0]), reclaim.hash, "{notes}");
    assert_eq!(pool[0]["height"], first[0]["height"], "{notes}");
}

/// Three bids, and then the node drops the block and refuses each new one.
/// Only the refusals in a row make a new block wait longer for the next.
#[test]
fn a_refused_block_does_not_wait_longer_for_the_bids_before_it() {
    let swap = swap();
    let (mut bob, at) = create_waits(&swap);
    momentums_fill(&swap);
    let first = last_send(&bob).earlier.len();
    for second in 1..=9 {
        round(&swap, &mut bob, at + second);
    }
    assert_eq!(last_send(&bob).earlier.len(), first + 3);
    forget_sends(&swap, Role::Bob);
    swap.node.lock().unwrap().refuses = true;
    let mut replaced = Vec::new();
    for second in 1..=25 {
        let before = last_send(&bob).earlier.len();
        round(&swap, &mut bob, at + 9 + second);
        if last_send(&bob).earlier.len() > before {
            replaced.push(second);
        }
    }
    assert_eq!(replaced, [1, 3, 8, 19]);
}

/// The chain proved less final than agreed while Bob's Create waits. He does
/// not pay more to have his funds locked. Once the entry would have expired,
/// the contract pays a Create back, and he pays more to end the leg.
#[test]
fn a_create_is_not_outbid_after_a_deeper_reorganization() {
    let node = Arc::new(Mutex::new(Node {
        now: now() as u64,
        ..Node::default()
    }));
    let url = serve(node.clone());
    let (mut alice, mut bob) = parties(&node, &url, 1);
    let at = now();
    let create = Publish::Create { leg: LegId::Short };
    bob.withhold(Intent::CreateShort);
    run_until((&mut alice, &mut bob), at, |_, bob| {
        bob.session().actions().contains(&Action::Publish(create))
    });
    bob.withheld.clear();
    node.lock().unwrap().pool_only = true;
    let _ = bob.round(at);
    let first = last_send(&bob);
    assert_eq!(first.intent, Intent::CreateShort);
    assert_eq!(first.earlier, []);
    assert_eq!(node.lock().unwrap().pool.len(), 1);
    let _ = bob.take_notes();

    node.lock().unwrap().forked = true;
    let Terms::V1a(agreement) = bob.terms.clone() else {
        unreachable!()
    };
    for (start, bids) in [(at, false), (agreement.short.expiry, true)] {
        for second in 1..=8 {
            {
                let mut node = node.lock().unwrap();
                node.now = (start + second) as u64;
                node.momentum += 1;
            }
            let _ = bob.round(start + second);
        }
        assert_eq!(noted(&mut bob, "holding CreateShort: "), !bids);
        assert_eq!(last_send(&bob).hash != first.hash, bids);
        assert_eq!(node.lock().unwrap().pool.len(), 1);
    }
}

/// An account whose QSR is fused for `fused` plasma, on a node that asks
/// what an Unlock of a v1a swap costs on the devnet.
fn fused_for(fused: u64) -> Arc<Mutex<Node>> {
    Arc::new(Mutex::new(Node {
        now: now() as u64,
        base: Some(84_380),
        fused: Some(fused),
        ..Node::default()
    }))
}

/// A party that asks for an Unlock which its account cannot pay sends
/// neither its first message nor its funds. Its Unlock then pays what the
/// notes said.
#[test]
fn no_party_commits_to_an_unlock_that_pays_too_little() {
    let (short, enough) = (2_109_499, 1_005 * 2_100);
    let node = fused_for(short);
    let url = serve(node.clone());
    let (mut alice, mut bob) = parties(&node, &url, 1);
    let at = now();
    alice.min_unlock_price(22);
    bob.min_unlock_price(23);
    let few = |alice: &mut Runtime<Mailbox>, bob: &mut Runtime<Mailbox>| {
        for _ in 0..3 {
            let _ = alice.round(at);
            let _ = bob.round(at);
        }
    };
    few(&mut alice, &mut bob);
    assert_eq!(
        (alice.journal.sent().len(), bob.journal.sent().len()),
        (1, 0)
    );
    assert!(noted(
        &mut bob,
        "holding Accept: with the QSR fused for this account, its Unlock would pay 22 times the \
         least price, not 23; 1005 fused QSR are enough"
    ));
    assert_eq!(node.lock().unwrap().quoted, 4 + 5 * 32);

    // Enough for both, until Alice's leg is funded.
    node.lock().unwrap().fused = Some(enough);
    run_until((&mut alice, &mut bob), at, |alice, _| {
        !alice.journal.prepared_sends().is_empty()
    });
    node.lock().unwrap().fused = Some(short);
    few(&mut alice, &mut bob);
    assert!(bob.journal.prepared_sends().is_empty());
    let notes = bob.take_notes();
    let count = |text: &str| notes.iter().filter(|note| note.contains(text)).count();
    assert_eq!(count("its Unlock pays 23 times"), 1, "{notes:?}");
    assert!(count("holding CreateShort: with the QSR") > 0, "{notes:?}");

    node.lock().unwrap().fused = Some(enough);
    run_until((&mut alice, &mut bob), at, |_, bob| {
        !bob.journal.prepared_sends().is_empty()
    });
}

/// Whether `party` holds back `step` at `prices`, since its Unlock could not pay
/// enough.
fn too_expensive(
    node: &Arc<Mutex<Node>>,
    party: &mut Runtime<Mailbox>,
    (step, prices): (&str, (u64, u64)),
) -> bool {
    node.lock().unwrap().prices = Some(prices);
    let _ = party.take_notes();
    let _ = party.round(now());
    let notes = party.take_notes();
    let held = |note: &String| note.contains("plasma is expensive now");
    let step = format!("holding {step}: ");
    assert!(
        notes
            .iter()
            .filter(|note| held(note))
            .all(|note| note.starts_with(&step))
    );
    notes.iter().any(held)
}

/// While plasma is so expensive that its Unlock could not pay twice the price,
/// a party sends neither its first message nor its funds, whatever least price
/// it asks for. Bob's funds are the second: Alice waits for them already, so
/// once the price is enough there. Proof of work counts too, as much of it as
/// Alice's first Unlock waits for.
#[test]
fn no_party_commits_while_plasma_is_too_expensive_for_its_unlock() {
    let unlock = 84_380;
    for (fused, more, twice, once, less) in [
        // Fused plasma alone pays the price once or twice.
        (25 * unlock, 12_600, 12_500, 25_100, 25_300),
        (0, 3_951, 3_950, 7_900, 7_901),
    ] {
        let node = fused_for(fused);
        let url = serve(node.clone());
        let (mut alice, mut bob) = parties(&node, &url, 1);
        // The sends themselves are paid with fused plasma, or not at all.
        (alice.work_budget, bob.work_budget) = (Duration::ZERO, Duration::ZERO);
        let at = |price| match fused {
            0 => (1_000, price),
            _ => (price, 1_000_000),
        };
        assert!(too_expensive(&node, &mut alice, ("Offer", at(more))));
        assert!(alice.journal.sent().is_empty());
        assert!(!too_expensive(&node, &mut alice, ("Offer", at(twice))));
        assert_eq!(alice.journal.sent().len(), 1);
        assert!(too_expensive(&node, &mut bob, ("Accept", at(more))));
        assert!(bob.journal.sent().is_empty());
        assert!(!too_expensive(&node, &mut bob, ("Accept", at(twice))));
        assert_eq!(bob.journal.sent().len(), 1);
        assert!(too_expensive(&node, &mut alice, ("CreateLong", at(more))));
        assert!(alice.journal.prepared_sends().is_empty());
        assert!(!too_expensive(&node, &mut alice, ("CreateLong", at(twice))));

        let pays = |fused, prices| {
            let mut node = node.lock().unwrap();
            (node.fused, node.prices) = (Some(fused), prices);
        };
        pays(25 * unlock, None);
        run_until((&mut alice, &mut bob), now(), |alice, _| {
            alice.journal.sent().len() == 2
        });
        pays(fused, None);
        assert!(too_expensive(&node, &mut bob, ("CreateShort", at(less))));
        assert!(bob.journal.prepared_sends().is_empty());
        assert!(!too_expensive(&node, &mut bob, ("CreateShort", at(once))));
    }
}

/// Bob's Create is journaled, and the node has dropped it. A new one is a new
/// commitment, so it waits while his Unlock could not go out.
#[test]
fn a_dropped_create_waits_while_plasma_is_too_expensive() {
    let node = fused_for(25 * 84_380);
    let url = serve(node.clone());
    let (mut alice, mut bob) = parties(&node, &url, 1);
    run_until((&mut alice, &mut bob), now(), |alice, _| {
        alice.journal.sent().len() == 2
    });
    node.lock().unwrap().pool_only = true;
    let _ = bob.round(now());
    let create = last_send(&bob);
    {
        let mut node = node.lock().unwrap();
        node.pool.clear();
        let address = encode::address(&bob.keys.account().address());
        node.frontiers.remove(&address);
        node.momentum += 1;
    }
    let less = ("CreateShort", (25_300, 1_000_000));
    assert!(too_expensive(&node, &mut bob, less));
    assert_eq!(last_send(&bob).hash, create.hash);
    let once = ("CreateShort", (25_000, 1_000_000));
    assert!(!too_expensive(&node, &mut bob, once));
    assert_ne!(last_send(&bob).hash, create.hash);
}

/// In v1b only Alice has an Unlock on NoM, and what she locks is bitcoin.
#[test]
fn alice_locks_no_bitcoin_for_an_unlock_that_pays_too_little() {
    let swap = Swap::new(bitcoin_agreement());
    let at = swap.agreement.alice_fund_deadline() - 300;
    swap.alice_may_fund(at);
    swap.node.lock().unwrap().fused = Some(12 * 21_000 - 1);
    let mut alice = swap.start(Role::Alice).unwrap();
    alice.min_unlock_price(10);
    let _ = alice.round(at + 1);
    assert!(noted(&mut alice, "holding FundBitcoin: with the QSR"));
    assert!(alice.journal.prepared_sends().is_empty());
    assert_eq!(swap.node.lock().unwrap().quoted, 4 + 4 * 32);

    let mut bob = swap.start(Role::Bob).unwrap();
    bob.min_unlock_price(u64::MAX);
    let _ = bob.round(at + 1);
    let _ = bob.round(at + 1);
    assert_eq!(bob.journal.sent().len(), 1, "{:?}", bob.take_notes());

    swap.node.lock().unwrap().fused = Some(12 * 21_000);
    let _ = alice.round(at + 2);
    assert!(swap.broadcast().is_some(), "{:?}", alice.take_notes());
}

/// A party that asks for no least price goes on, and is told what its Unlock
/// pays. With too little fused plasma for twice the least price, that takes
/// proof of work.
#[test]
fn a_party_learns_that_its_unlock_needs_work() {
    for (fused, works) in [(0, true), (168_759, true), (168_760, false)] {
        let node = fused_for(fused);
        let url = serve(node.clone());
        let (mut alice, _) = parties(&node, &url, 1);
        let _ = alice.round(now());
        let notes = alice.take_notes();
        let said = |note: &String| {
            note.contains("its Unlock pays 2 times the least price")
                && note.ends_with("with proof of work") == works
        };
        assert!(notes.iter().any(said), "{fused}: {notes:?}");
        assert_eq!(alice.journal.sent().len(), 1);
    }
}
