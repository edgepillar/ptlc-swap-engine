//! A node that takes every call and answers none, in the world.

use super::{
    trial::{MINUTE, SETTLED, ended},
    v1a::sweep,
    *,
};

fn quiet(v1b: bool) -> Run {
    match v1b {
        true => v1b::quiet(1),
        false => v1a::quiet(2, 2_000),
    }
}

/// From now on the party's NoM node hangs, or its Bitcoin node, for so long.
fn hangs(run: &Run, role: Role, is_bitcoin: bool, lasts: i64) {
    let mut world = run.world.borrow_mut();
    let now = world.now();
    let fault = match is_bitcoin {
        true => Fault::BitcoinHangs(role),
        false => Fault::NodeHangs(role),
    };
    world.faults.push((now, now + lasts, fault, false));
    world.catch_up();
}

/// Whatever a party waits for, a node that hangs costs a round one call that
/// runs out of time, and a simple one after that. Without that, a round took up
/// to four minutes here.
#[test]
fn a_node_that_hangs_costs_a_round_one_call() {
    let steps = [
        (Role::Alice, "sent Offer"),
        (Role::Alice, "sent LongFunded"),
        (Role::Alice, "sent BtcFunded"),
        (Role::Alice, "prepared UnlockShort"),
        (Role::Bob, "sent ShortFunded"),
        (Role::Bob, "sent NomFunded"),
        (Role::Bob, "prepared UnlockLong"),
        (Role::Bob, "prepared ClaimBitcoin"),
    ];
    let (mut longest, mut reached) = (0, 0);
    for (v1b, is_bitcoin) in [(false, false), (true, false), (true, true)] {
        for (role, step) in steps {
            let mut run = quiet(v1b);
            if !run.until(|run| run.noted(role, step)) {
                // The other profile has this step.
                continue;
            }
            reached += 1;
            hangs(&run, role, is_bitcoin, 40 * MINUTE);
            for _ in 0..4 {
                let start = run.world.borrow().now();
                run.turn(role);
                let took = run.world.borrow().now() - start;
                assert!(took < 48_000, "{v1b} {is_bitcoin} {step}: {took}");
                longest = longest.max(took);
            }
        }
    }
    assert!(longest >= 46_000, "{longest}");
    assert_eq!(reached, 15);
}

/// A node that has hung for ten minutes is asked again, and the swap goes on.
#[test]
fn a_node_that_hung_is_asked_again() {
    for (v1b, is_bitcoin) in [(false, false), (true, false), (true, true)] {
        for role in PARTIES {
            let mut run = quiet(v1b);
            assert!(run.until(|run| run.noted(role, "sent ")));
            hangs(&run, role, is_bitcoin, 10 * MINUTE);
            run.go();
            for party in PARTIES {
                assert_eq!(ended(&run, party), SETTLED, "{v1b} {is_bitcoin} {role:?}");
            }
        }
    }
}

/// Bob knows `t`, and needs only his Bitcoin node for the claim. A NoM node that
/// hangs until the end does not keep him from it.
#[test]
fn a_claim_waits_for_no_nom_node_that_hangs() {
    let mut run = v1b::quiet(1);
    assert!(run.until(|run| run.noted(Role::Bob, "prepared ClaimBitcoin")));
    let start = run.world.borrow().now();
    hangs(&run, Role::Bob, false, 6 * 60 * MINUTE);
    let world = Rc::clone(&run.world);
    let agreement = match &world.borrow().plan.terms {
        Terms::V1b(agreement) => agreement.clone(),
        Terms::V1a(_) => unreachable!(),
    };
    let output = v1b::contract_output(&agreement);
    let is_spent = |_: &Run| {
        let world = world.borrow();
        let bitcoin = world.bitcoin.as_ref().unwrap();
        bitcoin.spender(output).is_some()
    };
    assert!(run.until(is_spent));
    let took = world.borrow().now() - start;
    assert!(took < 60 * MINUTE, "{took}");
    run.go();
    assert_eq!(ended(&run, Role::Bob), SETTLED);
}

/// His own node hangs right after he has told Alice of his entry. A further node
/// shows him the Unlock within some minutes, and once his own answers again he
/// has time for his own.
#[test]
fn a_further_node_helps_while_bob_s_own_hangs() {
    for v1b in [false, true] {
        let mut run = quiet(v1b);
        run.world.borrow_mut().plan.further[1] = true;
        let told = ["sent ShortFunded", "sent NomFunded"][usize::from(v1b)];
        assert!(run.until(|run| run.noted(Role::Bob, told)));
        // Bob's runtime began without it.
        run.processes[1].runtime = None;
        assert!(run.until(|run| run.processes[1].runtime.is_some()));
        hangs(&run, Role::Bob, false, 10 * MINUTE);
        assert!(run.until(|run| run.noted(Role::Alice, "UnlockShort confirmed")));
        let start = run.world.borrow().now();
        let shown = "further NoM node 1 has shown the peer's Unlock";
        assert!(run.until(|run| run.noted(Role::Bob, shown)));
        let took = run.world.borrow().now() - start;
        assert!(took < 4 * MINUTE, "{v1b} {took}");
        run.go();
        assert_eq!(ended(&run, Role::Bob), SETTLED, "{v1b}");
    }
}

/// Alice's Bitcoin node hangs while her wallet makes the funding. Once it is back,
/// it carries out what it was sent, in any order. That must not leave a coin locked
/// which her next try needs: she has no other. It may be back while her engine
/// waits for its first answer, or for one some rounds later.
#[test]
fn a_funding_during_a_hang_leaves_no_coin_locked() {
    let methods = [
        "createrawtransaction",
        "fundrawtransaction",
        "signrawtransactionwithwallet",
        "sendrawtransaction",
    ];
    let others = methods.map(|method| (method, 60));
    // The client waits for 30 seconds, and its first question after that for as
    // long. A hang ends at none of these moments.
    let locks = (33..70).step_by(3).chain([15, 28, 85]);
    let locks = locks.map(|lasts| ("lockunspent", lasts));
    for (method, lasts) in others.into_iter().chain(locks) {
        let mut run = v1b::quiet(1);
        run.world.borrow_mut().hangs_at = Some((method, 1_000 * lasts));
        run.go();
        assert!(run.world.borrow().hangs_at.is_none(), "{method}");
        let told = run.noted(Role::Alice, "the wallet may have locked the coins");
        let unknown = method == "lockunspent" && lasts > 30;
        assert_eq!(told, unknown, "{method} {lasts}");
        for party in PARTIES {
            assert_eq!(ended(&run, party), SETTLED, "{method} {lasts} {party:?}");
        }
    }
}

/// Where a node would stop it hangs, and where it would be slow it is so slow
/// that many calls run out of time.
fn with_hanging_nodes(mut plan: Plan) -> Plan {
    let faults = plan.troubles.iter_mut().flat_map(|one| &mut one.faults);
    for (_, _, fault) in faults {
        *fault = match *fault {
            Fault::NodeStops(role) => Fault::NodeHangs(role),
            Fault::Slow(role, most) => Fault::Slow(role, 5 * most),
            Fault::BitcoinStops(role) => Fault::BitcoinHangs(role),
            other => other,
        };
    }
    plan
}

/// Swaps through all that goes wrong, also with nodes that hang.
/// `PTLC_WORLD_HUNG_RUNS` says how many of each profile.
#[test]
fn whole_swaps_with_nodes_that_hang() {
    let name = "PTLC_WORLD_HUNG_RUNS";
    let v1a = |seed, story| v1a::swap_with(seed, story, with_hanging_nodes);
    let v1b = |seed, story| v1b::swap_with(seed, story, with_hanging_nodes);
    sweep(v1a, name, 12);
    sweep(v1b, name, 6);
}
