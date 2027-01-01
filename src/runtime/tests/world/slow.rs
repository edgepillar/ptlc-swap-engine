//! Fewer than half of the slots have a momentum: the node is on a branch that one
//! pillar makes, or most pillars are down and there is no other chain.
//!
//! On such a branch nothing may end that the chain of the others does not have. But a
//! party that has to answer cannot wait until most pillars are back.

use super::{
    older::{adopts, bob_is_away, copy, from_now_on, go_on_from, refused, sends_to, swap},
    trial::{MINUTE, SETTLED, ended},
    *,
};
use crate::{
    nom::{PTLC_CONTRACT, ZNN, amount_from_u128},
    runtime::create_call,
    session::{LegEnd, LegId, message::Body, v1a::pre_sign},
};

/// From now on, two slots in five have a momentum.
fn thin(run: &Run) {
    let now = run.world.borrow().now();
    thin_from(run, now);
}

fn thin_from(run: &Run, mut at: i64) {
    let mut world = run.world.borrow_mut();
    let end = 1_000 * world.plan.end;
    while at < end {
        world.faults.push((at, at + 30_000, Fault::Quiet, false));
        at += 50_000;
    }
    world.catch_up();
}

/// When her entry expires, in seconds.
fn long_expiry(run: &Run) -> i64 {
    match &run.world.borrow().plan.terms {
        Terms::V1a(agreement) => agreement.long.expiry,
        Terms::V1b(_) => unreachable!("a v1a swap"),
    }
}

/// From now on, until so many minutes later, the node of `role` is on a branch that one
/// of five pillars makes. Returns when that ends.
fn is_alone(run: &Run, role: Role, minutes: i64) -> i64 {
    let mut world = run.world.borrow_mut();
    let now = world.now();
    let until = now + minutes * MINUTE;
    let fault = Fault::OwnBranch(role, 5);
    world.faults.push((now, until, fault, false));
    world.catch_up();
    until
}

fn wait(run: &mut Run, until: i64) {
    let world = Rc::clone(&run.world);
    run.until(|_| world.borrow().now() > until);
}

/// Alice has his entry. He comes back six minutes later with a copy of his
/// directory that has not seen that, or that does not even know his own lock.
#[test]
fn bob_answers_while_most_pillars_are_down() {
    for (v1b, is_adopted) in [(false, false), (false, true), (true, true)] {
        let context = format!("{v1b} {is_adopted}");
        let mut run = swap(v1b);
        let from = ["prepared CreateShort", "sent Accept"][usize::from(is_adopted)];
        assert!(run.until(|run| run.noted(Role::Bob, from)));
        let older = copy(&run, Role::Bob);
        let told = ["sent ShortFunded", "sent NomFunded"][usize::from(v1b)];
        assert!(run.until(|run| run.noted(Role::Bob, told)));
        bob_is_away(&mut run);
        assert!(run.until(|run| run.noted(Role::Alice, "UnlockShort confirmed")));
        thin(&run);
        go_on_from(&mut run, Role::Bob, &older);
        run.processes[1].next = run.world.borrow().now() + 6 * MINUTE;
        if is_adopted {
            assert!(run.until(|run| refused(run, Role::Bob)), "{context}");
            adopts(&mut run, Role::Bob).unwrap();
            run.processes[1].next = run.world.borrow().now();
        }
        run.go();
        let legs = [Role::Alice, Role::Bob].map(|role| run.legs(role));
        assert_eq!(
            legs.map(|legs| legs.reclaimed + legs.open),
            [0, 0],
            "{context}"
        );
        assert!(!run.processes[1].lost, "{context}");
    }
}

/// No pillar makes a momentum for a while, until shortly before her entry expires.
#[test]
fn bob_answers_right_after_the_chain_stood_still() {
    for (stands, left) in [(120, 100), (150, 100), (150, 140), (600, 100)] {
        let mut run = swap(false);
        assert!(run.until(|run| run.noted(Role::Bob, "prepared CreateShort")));
        let older = copy(&run, Role::Bob);
        assert!(run.until(|run| run.noted(Role::Bob, "sent ShortFunded")));
        bob_is_away(&mut run);
        assert!(run.until(|run| run.noted(Role::Alice, "UnlockShort confirmed")));
        let goes_on = 1_000 * (long_expiry(&run) - left);
        let fault = (goes_on - 1_000 * stands, goes_on, Fault::Quiet, false);
        run.world.borrow_mut().faults.push(fault);
        go_on_from(&mut run, Role::Bob, &older);
        run.processes[1].next = goes_on + 12_000;
        run.go();
        let legs = run.legs(Role::Alice);
        assert_eq!((legs.unlocked, legs.reclaimed), (1, 0), "{stands} {left}");
    }
}

/// Nobody takes Alice's offer, and there is nothing that she would wait for.
#[test]
fn a_party_with_nothing_at_stake_ends() {
    for is_alone in [false, true] {
        let mut run = swap(false);
        assert!(run.until(|run| run.noted(Role::Alice, "sent Offer")));
        bob_is_away(&mut run);
        match is_alone {
            true => from_now_on(&run, Fault::OwnBranch(Role::Alice, 5)),
            false => thin(&run),
        }
        run.go();
        let nothing = (LegEnd::NotFunded, LegEnd::NotFunded);
        assert_eq!(ended(&run, Role::Alice), nothing, "{is_alone}");
        let at = run.processes[0].finished_at / 1_000;
        assert!(at < long_expiry(&run), "{is_alone} {at}");
    }
}

/// Alice's Create is not as deep as agreed when most pillars go down. She takes her
/// tokens back all the same once it has expired.
#[test]
fn a_reclaim_goes_out_while_most_pillars_are_down() {
    let mut run = v1a::quiet(12, 2_000);
    assert!(run.until(|run| run.noted(Role::Alice, "prepared CreateLong")));
    bob_is_away(&mut run);
    thin(&run);
    run.go();
    let legs = run.legs(Role::Alice);
    assert_eq!((legs.reclaimed, legs.open), (1, 0));
}

/// The chain stands still right after it has taken her Unlock, or his. The momentums
/// above the end of the entry keep the pace again before those above the Unlock do.
/// The party took the leg all the same.
#[test]
fn a_leg_is_taken_also_if_the_chain_stood_still_right_after() {
    for (role, unlock) in [
        (Role::Alice, "prepared UnlockShort"),
        (Role::Bob, "prepared UnlockLong"),
    ] {
        for after in (0..30_000).step_by(2_500) {
            let mut run = swap(false);
            assert!(run.until(|run| run.noted(role, unlock)));
            {
                let mut world = run.world.borrow_mut();
                let from = world.now() + after;
                let fault = (from, from + 100_000, Fault::Quiet, false);
                world.faults.push(fault);
            }
            run.go();
            for role in PARTIES {
                assert_eq!(ended(&run, role), SETTLED, "{role:?} {after}");
            }
        }
    }
}

/// With every other slot empty, the pace is right often enough for a swap to end.
#[test]
fn a_swap_ends_while_half_of_the_pillars_are_down() {
    for v1b in [false, true] {
        let mut run = swap(v1b);
        assert!(run.until(|run| run.noted(Role::Alice, "prepared UnlockShort")));
        run.world.borrow_mut().nom.missed = 2;
        run.go();
        for role in PARTIES {
            assert_eq!(ended(&run, role), SETTLED, "{v1b} {role:?}");
        }
    }
}

/// Alice's node goes on with a branch of its own at most a minute before she takes
/// her tokens back, for half an hour. She has them on that branch alone then. If she
/// took that for the end, nobody would ever take them back on the chain.
#[test]
fn a_reclaim_on_a_branch_of_its_own_goes_out_again() {
    // Whether she has left her tokens in the contract.
    let leaves = |confirmations: u64, pillars: i64, seed: i64| {
        let mut run = v1a::quiet(confirmations, 2_000);
        assert!(run.until(|run| run.noted(Role::Bob, "sent Accept")));
        bob_is_away(&mut run);
        assert!(run.until(|run| run.noted(Role::Alice, "sent LongFunded")));
        let reclaims = 1_000 * (long_expiry(&run) + v1a::SKEW);
        let from = reclaims - 1_000 * (seed * 7 % 60) + 3_000;
        {
            let mut world = run.world.borrow_mut();
            world.nom.shuffled = Some(seed.cast_unsigned());
            let fault = Fault::OwnBranch(Role::Alice, pillars);
            world.faults.push((from, from + 30 * MINUTE, fault, false));
        }
        run.go();
        run.legs(Role::Alice).open > 0
    };
    let seeds = v1a::number("PTLC_WORLD_BRANCHES", 8).cast_signed();
    let left: usize = std::thread::scope(|scope| {
        let pairs = [(1, 14), (2, 10), (4, 5), (6, 5)];
        let threads = pairs.map(|(confirmations, pillars)| {
            let is_left = move |seed: &i64| leaves(confirmations, pillars, *seed);
            scope.spawn(move || (0..seeds).filter(is_left).count())
        });
        let counts = threads.map(|thread| thread.join().unwrap());
        counts.into_iter().sum()
    });
    assert_eq!(left, 0);
}

/// The peer makes its entry on the branch of the victim's node alone, and the chain has
/// another block of its account in that place. The victim sees the entry as deep as
/// agreed, and holds its own side back while the node is there. Once the node is back,
/// there is no entry, and nothing may be given for it.
#[test]
fn nothing_is_given_for_an_entry_that_only_a_slow_branch_had() {
    for (victim, v1b) in [
        (Role::Bob, false),
        (Role::Alice, false),
        (Role::Alice, true),
    ] {
        let context = format!("{victim:?} {v1b}");
        let mut run = match v1b {
            true => v1b::quiet_with(1, 2),
            false => v1a::quiet_until(2, 2_000, 3_000),
        };
        let (moment, leg, gives) = match (victim, v1b) {
            (Role::Bob, _) => ("sent Accept", LegId::Long, "CreateShort"),
            (_, false) => ("sent LongFunded", LegId::Short, "UnlockShort"),
            (_, true) => ("sent BtcFunded", LegId::Short, "UnlockShort"),
        };
        assert!(run.until(|run| run.noted(victim, moment)), "{context}");
        let peer = victim.peer();
        run.processes[peer as usize].runtime = None;
        run.processes[peer as usize].next = i64::MAX;
        let back = is_alone(&run, victim, 15);
        wait(&mut run, back - 9 * MINUTE);

        let (terms, folder) = {
            let mut world = run.world.borrow_mut();
            (world.plan.terms.clone(), world.party(peer).folder.clone())
        };
        let keys = Keystore::open(&folder).unwrap();
        let account = keys.account().address();
        let call = create_call(&terms, leg).unwrap();
        let entry_id = sends_to(&run, [peer, victim], PTLC_CONTRACT, call);
        let nothing = (amount_from_u128(0), ZNN, vec![1; 8]);
        let other = sends_to(&run, [peer; 2], account, nothing);
        let body = match &terms {
            Terms::V1a(agreement) => {
                let secret = keys.lock_secret();
                let signed = pre_sign(agreement, leg, &entry_id, secret, &terms.digest());
                let pre_signature = signed.unwrap();
                match victim {
                    Role::Bob => Body::LongFunded {
                        entry_id,
                        pre_signature,
                    },
                    Role::Alice => Body::ShortFunded {
                        entry_id,
                        pre_signature,
                    },
                }
            }
            Terms::V1b(_) => Body::NomFunded { entry_id },
        };
        let envelope = Envelope::seal(keys.identity(), &terms, peer, 1, body).unwrap();
        {
            let mut world = run.world.borrow_mut();
            world.posted += 1;
            let place = (world.now() + 1_000, world.posted);
            world.mail.insert(place, (victim, envelope));
        }
        let (held, gives) = (format!("holding {gives}"), format!("prepared {gives}"));
        wait(&mut run, back - 5_000);
        assert!(run.noted(victim, &held), "{context}");
        wait(&mut run, back + 5 * MINUTE);
        {
            let world = run.world.borrow();
            let chain = world.nom.longest().ledger.chain(&account).to_vec();
            assert!(chain.iter().any(|block| block.hash == other), "{context}");
            assert!(chain.iter().all(|block| block.hash != entry_id));
        }
        run.go();
        assert!(!run.noted(victim, &gives), "{context}");
        let legs = run.legs(victim);
        assert_eq!((legs.unlocked, legs.open), (0, 0), "{context}");
    }
}

/// A party's own Create was only ever in a branch of its own node's, which lasted until
/// after the expiry. With two confirmations it counted before the pace showed the
/// branch, and with eight only because it had expired. The chain has nothing of it, so
/// there is nothing to take back, and nothing to wait for.
#[test]
fn a_create_of_a_branch_alone_leaves_no_party_waiting() {
    for (role, v1b, after) in [
        (Role::Alice, false, (Role::Bob, "sent Accept")),
        (Role::Bob, false, (Role::Alice, "sent LongFunded")),
        (Role::Bob, true, (Role::Alice, "sent BtcFunded")),
    ] {
        for confirmations in [2, 8] {
            let context = format!("{role:?} {v1b} {confirmations}");
            let mut run = match v1b {
                true => v1b::quiet_with(1, confirmations),
                false => v1a::quiet(confirmations, 2_000),
            };
            assert!(run.until(|run| run.noted(after.0, after.1)), "{context}");
            let expiry = match (&run.world.borrow().plan.terms, role) {
                (Terms::V1a(agreement), Role::Alice) => agreement.long.expiry,
                (Terms::V1a(agreement), Role::Bob) => agreement.short.expiry,
                (Terms::V1b(agreement), _) => agreement.nom.expiry,
            };
            let left = 1_000 * expiry - run.world.borrow().now();
            is_alone(&run, role, left / MINUTE + 5);
            run.go();
            let confirmed = ["CreateLong confirmed", "CreateShort confirmed"];
            assert!(run.noted(role, confirmed[role as usize]), "{context}");
            let legs = run.legs(role);
            assert_eq!(legs.unlocked + legs.reclaimed + legs.open, 0, "{context}");
            let (long, short) = ended(&run, role);
            let end = [long, short][role as usize];
            assert_eq!(end, LegEnd::NotFunded, "{context}");
        }
    }
}

/// Bob comes back with an older copy while the chain stands still. He sees his entry, and
/// may not tell Alice of it: she has it already, and he does not know that. She takes it
/// right before it expires. Then most pillars stay down, so that no end of an entry is
/// certain in time. He has to read `t` all the same.
#[test]
fn bob_reads_an_unlock_from_right_before_the_expiry() {
    for (confirmations, goes_on, left) in [(6, 30, 25), (6, 60, 50), (2, 20, 15)] {
        let context = format!("{confirmations} {goes_on} {left}");
        let mut run = v1a::quiet_until(confirmations, 2_000, 1_200);
        run.world.borrow_mut().plan.stranger = Some(left);
        assert!(run.until(|run| run.noted(Role::Bob, "prepared CreateShort")));
        let older = copy(&run, Role::Bob);
        assert!(run.until(|run| run.noted(Role::Bob, "sent ShortFunded")));
        bob_is_away(&mut run);
        let world = Rc::clone(&run.world);
        assert!(run.until(|_| world.borrow().witness.is_some()));
        let goes_on = 1_000 * (world.borrow().first_expiry() - goes_on);
        {
            let mut world = world.borrow_mut();
            let stands = (goes_on - 345_000, goes_on, Fault::Quiet, false);
            world.faults.push(stands);
        }
        thin_from(&run, goes_on + 10_000);
        go_on_from(&mut run, Role::Bob, &older);
        run.processes[1].next = goes_on - 12_000;
        run.go();
        assert!(run.noted(Role::Bob, "holding the message"), "{context}");
        let legs = [Role::Alice, Role::Bob].map(|role| run.legs(role));
        assert_eq!(legs.map(|legs| legs.unlocked), [1, 1], "{context}");
    }
}
