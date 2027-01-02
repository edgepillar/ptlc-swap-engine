//! A party whose own clock is wrong for a while.

use super::{
    older::{from_now_on, swap},
    rogue::p2tr,
    trial::{MINUTE, SETTLED, ended},
    *,
};
use crate::{runtime::time::ChainTime, session::LegEnd};

/// What a party has said and done by then, with funds at stake.
const MOMENTS: [(Role, bool, [&str; 2]); 4] = [
    (
        Role::Alice,
        false,
        ["sent LongFunded", "prepared UnlockShort"],
    ),
    (
        Role::Bob,
        false,
        ["sent ShortFunded", "prepared UnlockLong"],
    ),
    (
        Role::Alice,
        true,
        ["sent BtcFunded", "prepared UnlockShort"],
    ),
    (Role::Bob, true, ["sent NomFunded", "prepared ClaimBitcoin"]),
];

const HOUR: i64 = 3_600;

/// The party's clock is so many seconds ahead from now on.
fn set_clock(run: &Run, role: Role, ahead: i64) {
    run.world.borrow_mut().plan.ahead[role as usize] = ahead;
}

fn pass(run: &mut Run, time: i64) {
    let world = Rc::clone(&run.world);
    let until = world.borrow().now() + time;
    run.until(|_| world.borrow().now() > until);
}

fn both_settled(run: &Run) -> bool {
    PARTIES.iter().all(|role| {
        let process = &run.processes[*role as usize];
        let summary = process.finished;
        !process.lost && summary.is_some_and(|summary| (summary.long, summary.short) == SETTLED)
    })
}

/// A computer starts with a clock that is hours off, and sets it once it has
/// asked the network. The party's node may take longer to start than its
/// `run`. A deadline that has only passed by such a clock ends nothing: in v1a,
/// Bob stopped looking for Alice's Unlock for good, and lost his leg.
#[test]
fn a_wrong_clock_at_the_start_ends_no_swap() {
    for (role, v1b, moments) in MOMENTS {
        for moment in moments {
            for (ahead, node_starts) in [(3 * HOUR, 0), (3 * HOUR, 20_000), (-3 * HOUR, 0)] {
                let mut run = swap(v1b);
                assert!(run.until(|run| run.noted(role, moment)));
                {
                    let mut world = run.world.borrow_mut();
                    let start = world.now() + 40_000;
                    let process = &mut run.processes[role as usize];
                    (process.runtime, process.next) = (None, start);
                    let fault = Fault::NodeStops(role);
                    let now = world.now();
                    let ends = start + node_starts;
                    world.faults.push((now, ends, fault, false));
                    world.catch_up();
                }
                set_clock(&run, role, ahead);
                pass(&mut run, 60_000);
                set_clock(&run, role, 0);
                run.go();
                let context = format!("{role:?} {v1b} {moment} {ahead} {node_starts}");
                assert!(both_settled(&run), "{context}");
            }
        }
    }
}

/// The clock stays wrong. Bob gets his leg all the same, since the contract goes
/// by its own. Alice shows no `t` with such a clock, and nobody loses anything.
#[test]
fn a_clock_that_stays_wrong_costs_nobody_a_leg() {
    for (role, v1b, moments) in MOMENTS {
        for ahead in [HOUR, 24 * HOUR] {
            let mut run = swap(v1b);
            assert!(run.until(|run| run.noted(role, moments[0])));
            set_clock(&run, role, ahead);
            run.go();
            let context = format!("{role:?} {v1b} {ahead}");
            let settled = both_settled(&run);
            assert_eq!(settled, role == Role::Bob, "{context}");
            assert!(
                run.processes.iter().all(|process| !process.lost),
                "{context}"
            );
            assert!(settled || ended(&run, Role::Alice).0 == LegEnd::Reclaimed);
        }
    }
}

/// Bob comes back shortly before Alice's entry expires, with a clock that is
/// hours ahead for a few seconds. He may answer until the contract refuses it,
/// and no clock of his takes any of that time from him.
#[test]
fn a_wrong_clock_takes_no_time_from_bob_s_answer() {
    for left in [30, 60, 120, 250] {
        let mut run = margins::swap(1, false, 0);
        assert!(run.until(|run| run.noted(Role::Bob, "sent ShortFunded")));
        let Terms::V1a(agreement) = run.world.borrow().plan.terms.clone() else {
            panic!("another profile");
        };
        let back = 1_000 * (agreement.long.expiry - left);
        let process = &mut run.processes[1];
        (process.runtime, process.next) = (None, back);
        set_clock(&run, Role::Bob, 3 * HOUR);
        let world = Rc::clone(&run.world);
        run.until(|_| world.borrow().now() > back + 8_000);
        set_clock(&run, Role::Bob, 0);
        run.go();
        assert!(both_settled(&run), "{left}: {:?}", ended(&run, Role::Bob));
    }
}

/// The chain's time goes on from the newest momentum, whether the node answers or
/// not. A momentum that comes again does not set it back.
#[test]
fn the_chain_s_time_goes_on_from_its_newest_momentum() {
    let run = swap(false);
    let pass = |seconds: i64| run.world.borrow_mut().pass(1_000 * seconds);
    // The session's own time has the skew in it. A process that starts again
    // and again does not add it each time.
    let mut chain = ChainTime::new(10_000);
    assert_eq!(chain.latest(60), 10_000);
    pass(30);
    assert_eq!(chain.latest(60), 10_030);
    // The clock was wrong when the journal was last written.
    chain.read(5_000);
    assert_eq!(chain.latest(60), 5_060);
    pass(100);
    for seen in [5_000, 4_000] {
        chain.read(seen);
        assert_eq!(chain.latest(60), 5_160);
    }
    chain.read(5_120);
    assert_eq!(chain.latest(0), 5_120);
}

/// With clocks that are right, the journal has the right time, from the first
/// event on.
#[test]
fn the_journal_of_a_quiet_swap_has_the_right_times() {
    for v1b in [false, true] {
        let mut run = swap(v1b);
        let world = Rc::clone(&run.world);
        run.until(|run| {
            for process in &run.processes {
                let last = process.runtime.as_ref().map(|run| run.journal.last_time());
                if let Some(last) = last.filter(|last| *last > 0) {
                    let now = world.borrow().now() / 1_000;
                    // A quiet stretch journals nothing. No event is from before
                    // the swap.
                    assert!((START..=now + 1).contains(&last), "{v1b} {last} {now}");
                }
            }
            false
        });
        assert!(both_settled(&run), "{v1b}");
    }
}

/// Alice has funded, and her NoM node never answers again. Her refund goes by
/// the time of Bitcoin's chain, and goes out as soon as she starts.
#[test]
fn a_refund_of_bitcoin_does_not_wait_for_the_nom_node() {
    let mut run = swap(true);
    assert!(run.until(|run| run.noted(Role::Alice, "sent BtcFunded")));
    let Terms::V1b(agreement) = run.world.borrow().plan.terms.clone() else {
        panic!("another profile");
    };
    from_now_on(&run, Fault::NodeStops(Role::Alice));
    let start = 1_000 * (i64::from(agreement.bitcoin.locktime) + 3 * HOUR);
    run.processes[0].runtime = None;
    run.processes[0].next = start;
    run.processes[1].next = i64::MAX;
    assert!(run.until(|run| run.noted(Role::Alice, "prepared RefundBitcoin")));
    let took = run.world.borrow().now() - start;
    assert!(took < MINUTE, "{took}");
}

/// Her session is hours behind then, and the journal has its time. The refund
/// waits as long as she wants before its first bump, all the same.
#[test]
fn a_session_that_is_behind_brings_no_bump_forward() {
    let mut run = v1b::quiet(1);
    let policy = Bump {
        after: HOUR,
        feerate: 20,
        max_fee_sat: 99_000,
    };
    let locktime = {
        let world = &mut *run.world.borrow_mut();
        world.plan.bitcoin.as_mut().unwrap().bumps = [Some(policy); 2];
        let Terms::V1b(agreement) = &world.plan.terms else {
            panic!("another profile");
        };
        // No block takes her refund.
        let refund = vec![p2tr(&agreement.bitcoin.alice_output_key)];
        world.bitcoin.as_mut().unwrap().shuns = Some((1, refund));
        i64::from(agreement.bitcoin.locktime)
    };
    assert!(run.until(|run| run.noted(Role::Alice, "sent BtcFunded")));
    from_now_on(&run, Fault::NodeStops(Role::Alice));
    let back = 1_000 * (locktime + 3 * HOUR);
    run.processes[0].runtime = None;
    run.processes[0].next = back;
    run.processes[1].next = i64::MAX;
    let world = Rc::clone(&run.world);
    assert!(run.until(|run| run.noted(Role::Alice, "prepared RefundBitcoin")));
    let prepared = world.borrow().now();
    assert!(run.until(|run| run.noted(Role::Alice, "bumped the refund")));
    let took = (world.borrow().now() - prepared) / 1_000;
    assert!((HOUR..HOUR + 600).contains(&took), "{took}");
}

/// Alice's NoM node answers, and has lost its peers before it could show her
/// Bob's entry. She starts `run` again every twenty minutes. Once her bitcoin is
/// back, she needs nothing from that node, and ends.
#[test]
fn a_node_that_is_cut_off_keeps_no_refunded_alice() {
    let mut run = swap(true);
    assert!(run.until(|run| run.noted(Role::Bob, "prepared CreateShort")));
    from_now_on(&run, Fault::NodeCutOff(Role::Alice));
    let world = Rc::clone(&run.world);
    let Terms::V1b(agreement) = world.borrow().plan.terms.clone() else {
        panic!("another profile");
    };
    let limit = 1_000 * (i64::from(agreement.bitcoin.locktime) + 6 * HOUR);
    while run.processes[0].finished.is_none() {
        assert!(world.borrow().now() < limit, "{}", run.processes[0].last);
        run.processes[0].runtime = None;
        let again = world.borrow().now() + 20 * MINUTE;
        run.until(|run| run.processes[0].finished.is_some() || world.borrow().now() > again);
    }
    let summary = run.processes[0].finished.unwrap();
    assert_eq!(summary.long, LegEnd::Reclaimed);
}

/// Bob's computer goes down right after his Create, and starts ten minutes later with
/// a clock that is hours ahead. His node finds no peer. By that clock nobody can unlock
/// his entry any more. Had he told Alice of it then, she could have, and his node would
/// not have shown him that.
#[test]
fn a_wrong_clock_gives_no_entry_away() {
    for v1b in [false, true] {
        let mut run = swap(v1b);
        assert!(run.until(|run| run.noted(Role::Bob, "prepared CreateShort")));
        let bob = &mut run.processes[Role::Bob as usize];
        bob.runtime = None;
        let now = run.world.borrow().now();
        let starts = now + 11 * MINUTE;
        bob.next = starts;
        {
            let mut world = run.world.borrow_mut();
            let until = 1_000 * world.plan.end - 20 * MINUTE;
            let cut_off = Fault::NodeCutOff(Role::Bob);
            world.faults.push((now + MINUTE, until, cut_off, false));
            let wrong = (starts, starts + MINUTE, Role::Bob, 3 * HOUR);
            world.plan.clocks.push(wrong);
        }
        run.go();
        assert!(run.noted(Role::Bob, "holding the message about our entry"));
        assert!(!run.processes[Role::Bob as usize].lost, "{v1b}");
        let legs = run.legs(Role::Bob);
        assert_eq!((legs.unlocked, legs.reclaimed), (0, 1), "{v1b}");
    }
}

/// Bob never funds, and Alice's computer is off until long after the expiry of her
/// entry. The session goes on from the time at which it stopped. But the chain says at
/// once that her clock is right, and she takes the entry back then.
#[test]
fn a_party_that_was_off_goes_by_the_chain_again() {
    let mut run = swap(false);
    assert!(run.until(|run| run.noted(Role::Alice, "CreateLong confirmed")));
    let Terms::V1a(agreement) = run.world.borrow().plan.terms.clone() else {
        unreachable!()
    };
    let starts = 1_000 * (agreement.long.expiry + HOUR / 2);
    run.processes[Role::Bob as usize].next = i64::MAX;
    let alice = &mut run.processes[Role::Alice as usize];
    (alice.runtime, alice.next) = (None, starts);
    assert!(run.until(|run| run.noted(Role::Alice, "prepared ReclaimLong ")));
    let waited = run.world.borrow().now() - starts;
    assert!((0..10_000).contains(&waited), "{waited}");
}

/// Alice's clock is a day ahead when she says that she has funded, and that
/// message is lost. Once the clock is right, it goes out again within a minute, and
/// not only when the clock has caught up.
#[test]
fn a_clock_that_was_ahead_holds_back_no_message() {
    for (v1b, funds, says) in [
        (false, "prepared CreateLong", "sent LongFunded"),
        (true, "prepared FundBitcoin", "sent BtcFunded"),
    ] {
        let mut run = match v1b {
            true => v1b::quiet(1),
            false => v1a::quiet(2, 2_000),
        };
        assert!(run.until(|run| run.noted(Role::Alice, funds)));
        set_clock(&run, Role::Alice, 24 * HOUR);
        run.world.borrow_mut().no_mail = true;
        assert!(run.until(|run| run.noted(Role::Alice, says)));
        pass(&mut run, 2 * MINUTE);
        set_clock(&run, Role::Alice, 0);
        run.world.borrow_mut().no_mail = false;
        run.go();
        assert!(both_settled(&run), "{v1b}");
    }
}
