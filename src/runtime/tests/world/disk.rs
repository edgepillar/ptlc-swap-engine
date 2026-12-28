//! A party whose disk is full, in the world. Nothing that has to be journaled
//! first goes out then, and what a failed write leaves in the file has to go.

use super::{
    older::from_now_on,
    trial::{MINUTE, SETTLED, ended},
    v1a::sweep,
    *,
};

/// What a party has said and done by then, with funds at stake.
const MOMENTS: [(Role, bool, &str); 11] = [
    (Role::Alice, false, "prepared CreateLong"),
    (Role::Alice, false, "sent LongFunded"),
    (Role::Alice, false, "prepared UnlockShort"),
    (Role::Bob, false, "prepared CreateShort"),
    (Role::Bob, false, "sent ShortFunded"),
    (Role::Bob, false, "prepared UnlockLong"),
    (Role::Alice, true, "prepared FundBitcoin"),
    (Role::Alice, true, "sent BtcFunded"),
    (Role::Alice, true, "prepared UnlockShort"),
    (Role::Bob, true, "sent NomFunded"),
    (Role::Bob, true, "prepared ClaimBitcoin"),
];

fn quiet(v1b: bool) -> Run {
    match v1b {
        true => v1b::quiet(1),
        false => v1a::quiet(2, 2_000),
    }
}

/// From now on, for so long.
fn fault(run: &Run, fault: Fault, lasts: i64) {
    let mut world = run.world.borrow_mut();
    let now = world.now();
    world.faults.push((now, now + lasts, fault, false));
    world.catch_up();
}

/// The disk is full for five minutes with funds at stake. Nobody starts `run`
/// again, and nobody has to: the swap goes on as soon as there is room.
#[test]
fn a_disk_that_is_full_for_a_while_ends_no_swap() {
    for (role, v1b, moment) in MOMENTS {
        let mut run = quiet(v1b);
        assert!(run.until(|run| run.noted(role, moment)), "{moment}");
        fault(&run, Fault::DiskFull(role), 5 * MINUTE);
        let rounds = std::cell::Cell::new(0);
        let world = Rc::clone(&run.world);
        let ends = world.borrow().now() + 5 * MINUTE;
        run.until(|run| {
            rounds.set(rounds.get() + 1);
            let stays = run.processes[role as usize].runtime.is_some();
            let is_over = world.borrow().now() >= ends;
            assert!(
                stays || is_over,
                "{moment}: {}",
                run.processes[role as usize].last
            );
            is_over
        });
        assert!(rounds.get() > 10);
        run.go();
        for party in PARTIES {
            assert_eq!(ended(&run, party), SETTLED, "{role:?} {v1b} {moment}");
        }
    }
}

/// Bob's claim is journaled. His Bitcoin node has no peers and then loses its
/// mempool, so no miner has it, and his disk is full from then on. The claim
/// needs no write to go out again. He has much to write down before that: that
/// the entry has gone, and expired.
#[test]
fn a_claim_that_is_journaled_goes_out_from_a_full_disk() {
    let mut run = v1b::quiet(1);
    assert!(run.until(|run| run.noted(Role::Bob, "sent NomFunded")));
    let world = Rc::clone(&run.world);
    let Terms::V1b(agreement) = world.borrow().plan.terms.clone() else {
        panic!("another profile");
    };
    let expiry = 1_000 * trial::expiry(&world.borrow());
    let locktime = 1_000 * i64::from(agreement.bitcoin.locktime);
    let back = expiry + 20 * MINUTE;
    let until_back = |run: &Run, what| {
        let lasts = back - world.borrow().now();
        fault(run, what, lasts);
    };
    until_back(&run, Fault::BitcoinCutOff(Role::Bob));
    assert!(run.until(|run| run.noted(Role::Bob, "prepared ClaimBitcoin")));
    from_now_on(&run, Fault::DiskFull(Role::Bob));
    until_back(&run, Fault::BitcoinStops(Role::Bob));
    let output = v1b::contract_output(&agreement);
    let is_spent = || {
        let world = world.borrow();
        world.bitcoin.as_ref().unwrap().spender(output).is_some()
    };
    run.until(|_| world.borrow().now() >= back - MINUTE);
    assert!(!is_spent());
    assert!(run.until(|_| is_spent()));
    assert!(world.borrow().now() < locktime);
}

/// With nothing at stake, `run` ends and says so.
#[test]
fn a_full_disk_ends_a_run_with_nothing_at_stake() {
    let mut run = quiet(false);
    fault(&run, Fault::DiskFull(Role::Alice), MINUTE);
    let why = "journal: ";
    assert!(run.until(|run| run.processes[0].last.contains(why)));
    assert!(run.processes[0].runtime.is_none());
}

/// Where a call would be slow or a node cut off, the party's disk is full. Where
/// a node would stop, and lose its pool, its disk is full as well: the two often
/// share one.
fn with_full_disks(mut plan: Plan) -> Plan {
    for trouble in &mut plan.troubles {
        let ends = trouble.faults.iter().map(|fault| fault.1).max();
        let mut full = Vec::new();
        for (_, _, fault) in &mut trouble.faults {
            match *fault {
                Fault::NodeCutOff(role) | Fault::Slow(role, _) => *fault = Fault::DiskFull(role),
                Fault::NodeStops(role) | Fault::BitcoinStops(role) => {
                    full.push((0, ends.unwrap(), Fault::DiskFull(role)));
                }
                _ => {}
            }
        }
        trouble.faults.extend(full);
    }
    plan
}

/// Swaps through all that goes wrong, also with disks that are full.
/// `PTLC_WORLD_DISK_RUNS` says how many of each profile.
#[test]
fn whole_swaps_with_disks_that_are_full() {
    let name = "PTLC_WORLD_DISK_RUNS";
    let v1a = |seed, story| v1a::swap_with(seed, story, with_full_disks);
    let v1b = |seed, story| v1b::swap_with(seed, story, with_full_disks);
    sweep(v1a, name, 12);
    sweep(v1b, name, 6);
}

/// Disks fill up, and again and again a party's clock is off for a while, by
/// minutes or by a day.
fn with_wrong_clocks(plan: Plan) -> Plan {
    let mut plan = with_full_disks(plan);
    let seed = plan.terms.digest()[..8].try_into().unwrap();
    let mut rng = Rng::new(u64::from_be_bytes(seed));
    for role in PARTIES {
        let mut at = 1_000 * START;
        loop {
            at += rng.range(1_000, 30 * MINUTE);
            let most = [MINUTE / 2, 5 * MINUTE, 20 * MINUTE][rng.range(0, 2) as usize];
            let ends = at + rng.range(1_000, most);
            // At the end of the world, the clocks are right.
            if ends > 1_000 * plan.end - 60 * MINUTE {
                break;
            }
            let off = match rng.range(0, 3) {
                0 => rng.range(100, 900),
                1 => rng.range(900, 7_200),
                2 => rng.range(7_200, 100_000),
                _ => -rng.range(100, 20_000),
            };
            plan.clocks.push((at, ends, role, off));
            at = ends;
        }
    }
    plan
}

/// The same, with clocks that are wrong as well: the session takes the time for
/// each event from both, also for one that could not be written.
/// `PTLC_WORLD_CLOCK_RUNS` says how many of each profile.
#[test]
fn whole_swaps_with_clocks_that_are_wrong() {
    let name = "PTLC_WORLD_CLOCK_RUNS";
    let v1a = |seed, story| v1a::swap_with(seed, story, with_wrong_clocks);
    let v1b = |seed, story| v1b::swap_with(seed, story, with_wrong_clocks);
    sweep(v1a, name, 40);
    sweep(v1b, name, 6);
}
