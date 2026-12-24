//! A party that gives its blocks to one more node, in the world: the one that
//! is no pillar.

use super::{
    trial::{MINUTE, SETTLED, blocks, count, ended, lose_the_pillars, place, trials},
    *,
};

const NOTE: &str = "further NoM node 1 does not take this party's blocks now: ";

/// A quiet swap in which `role` has the further node.
fn quiet(v1b: bool, role: Role) -> Run {
    let run = match v1b {
        true => v1b::quiet(1),
        false => v1a::quiet(2, 2_000),
    };
    run.world.borrow_mut().plan.further[role as usize] = true;
    run
}

/// No pillar is a peer of her node, or of his once he has to unlock, for as
/// long as the swap goes on. The further node has some.
#[test]
fn a_further_node_gets_the_blocks_to_a_pillar() {
    let mut run = quiet(true, Role::Alice);
    let start = run.world.borrow().now();
    lose_the_pillars(&run, Role::Alice, 60 * 60 * MINUTE);
    run.go();
    assert_eq!(ended(&run, Role::Alice), SETTLED);
    assert!(trials(&run) > 0);
    assert_eq!(count(&run, "momentums passed"), 0);
    let took = run.world.borrow().now() - start;
    assert!(took < 60 * 60 * MINUTE, "{took}");

    let mut run = quiet(false, Role::Bob);
    assert!(run.until(|run| run.noted(Role::Bob, "CreateShort confirmed")));
    lose_the_pillars(&run, Role::Bob, 60 * 60 * MINUTE);
    run.go();
    assert_eq!(ended(&run, Role::Bob), SETTLED);
    assert!(!run.noted(Role::Bob, "3 momentums passed"));
}

/// An Unlock that her own node refuses has not shown `t`. No other node gets
/// it.
#[test]
fn a_further_node_gets_only_what_the_party_s_own_node_has() {
    let mut run = quiet(false, Role::Alice);
    assert!(run.until(|run| run.noted(Role::Alice, "sent LongFunded")));
    let alice = run.processes[0].runtime.as_mut().unwrap();
    alice.underpay_next_block();
    assert!(run.until(|run| run.noted(Role::Alice, "prepared UnlockShort")));
    let asked = run.world.borrow().asked;
    assert_eq!(blocks(&run, Role::Alice), 1);
    let world = Rc::clone(&run.world);
    let start = world.borrow().now();
    assert!(run.until(|_| world.borrow().now() > start + 3_000));
    assert_eq!(world.borrow().asked, asked);
    run.go();
    assert_eq!(ended(&run, Role::Alice), SETTLED);
}

/// A further node that does not answer costs a party two seconds a minute, and
/// not the swap. Once it answers, it gets what waits.
#[test]
fn a_further_node_that_does_not_answer_is_left_alone_for_a_minute() {
    let mut run = quiet(true, Role::Alice);
    let world = Rc::clone(&run.world);
    world.borrow_mut().more = More::Hangs;
    let start = world.borrow().now();
    lose_the_pillars(&run, Role::Alice, 60 * 60 * MINUTE);
    assert!(run.until(|_| world.borrow().now() > start + 4 * MINUTE));
    assert_eq!(world.borrow().asked, 4);
    assert!(run.noted(Role::Alice, NOTE));
    assert_eq!(trials(&run), 1);
    world.borrow_mut().more = More::Fine;
    assert!(run.until(|run| run.noted(Role::Alice, "prepared FundBitcoin")));
    let took = world.borrow().now() - start;
    assert!(took < 5 * MINUTE + 30_000, "{took}");
    run.go();
    assert_eq!(ended(&run, Role::Alice), SETTLED);
}

/// One that takes its time holds up a round no more often. Her Create, her
/// Unlock and the receive of her payout are all that it can get.
#[test]
fn a_slow_further_node_is_left_alone_too() {
    let mut run = quiet(false, Role::Alice);
    let world = Rc::clone(&run.world);
    world.borrow_mut().more = More::Slow(3_100);
    let start = world.borrow().now();
    run.go();
    assert_eq!(ended(&run, Role::Alice), SETTLED);
    let minutes = (world.borrow().now() - start) / MINUTE;
    // The first two calls ask for its chain.
    let asked = i64::from(world.borrow().asked);
    assert!((3..=3 + minutes).contains(&asked), "{asked} {minutes}");
    assert!(!run.noted(Role::Alice, NOTE));
}

/// A node can refuse a block that it takes a moment later, or that a momentum
/// has by then. The party reads of a refusal only when it comes again.
#[test]
fn a_further_node_that_refuses_a_block_twice_is_noted() {
    let mut run = quiet(false, Role::Alice);
    let world = Rc::clone(&run.world);
    world.borrow_mut().more = More::Refuses;
    assert!(run.until(|_| world.borrow().asked > 2));
    let refused = format!("{NOTE}NoM RPC error -32601: not here");
    assert!(!run.noted(Role::Alice, &refused));
    assert!(run.until(|_| world.borrow().asked > 3));
    assert!(run.noted(Role::Alice, &refused));
    run.go();
    assert_eq!(ended(&run, Role::Alice), SETTLED);
}

/// A further node may lose its pool, so it gets a block that waits again after
/// a minute, and not in each round.
#[test]
fn a_further_node_gets_a_block_that_waits_once_a_minute() {
    let mut run = quiet(true, Role::Alice);
    let world = Rc::clone(&run.world);
    // Bob's node is the further one, and has no pillar for a peer either.
    let (bob, _) = place(&run, Role::Bob);
    world.borrow_mut().more_at = bob;
    lose_the_pillars(&run, Role::Alice, 60 * MINUTE);
    lose_the_pillars(&run, Role::Bob, 60 * MINUTE);
    // This one waits for twelve momentums before it is signed again.
    let signed = |run: &Run| count(run, "momentums passed trial");
    assert!(run.until(|run| signed(run) == 4));
    let (start, asked) = (world.borrow().now(), world.borrow().asked);
    assert!(run.until(|_| world.borrow().now() > start + 110_000));
    assert_eq!(signed(&run), 4);
    assert_eq!(world.borrow().asked, asked + 1);
}

/// A further node on another chain keeps a party from starting. If it says so
/// only later, it gets no block, and the party reads it once.
#[test]
fn a_further_node_on_another_chain_gets_no_block() {
    let mut run = quiet(false, Role::Alice);
    let world = Rc::clone(&run.world);
    world.borrow_mut().more = More::Hangs;
    assert!(run.until(|run| run.noted(Role::Alice, NOTE)));
    world.borrow_mut().more = More::Elsewhere;
    let elsewhere = "a node is on mainnet, or on another chain";
    assert!(run.until(|run| count(run, elsewhere) == 1));
    let asked = world.borrow().asked;
    run.go();
    assert_eq!(ended(&run, Role::Alice), SETTLED);
    assert_eq!(count(&run, elsewhere), 1);
    assert_eq!(world.borrow().asked, asked);

    let mut run = quiet(false, Role::Alice);
    run.world.borrow_mut().more = More::Elsewhere;
    let start = run.world.borrow().now();
    let world = Rc::clone(&run.world);
    assert!(run.until(|_| world.borrow().now() > start + MINUTE));
    assert!(run.processes[0].runtime.is_none());
    assert!(run.processes[0].last.contains(elsewhere));
}
