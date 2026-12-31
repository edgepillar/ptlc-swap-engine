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
    // The first two calls ask for its chain, and one asks whether it follows
    // that.
    let asked = i64::from(world.borrow().asked);
    assert!((4..=4 + minutes).contains(&asked), "{asked} {minutes}");
    assert!(!run.noted(Role::Alice, NOTE));
}

/// A node can refuse a block that it takes a moment later, or that a momentum
/// has by then. The party reads of a refusal only when it comes again.
#[test]
fn a_further_node_that_refuses_a_block_twice_is_noted() {
    let mut run = quiet(false, Role::Alice);
    let world = Rc::clone(&run.world);
    world.borrow_mut().more = More::Refuses(0);
    // The block waits for long enough to be given twice.
    lose_the_pillars(&run, Role::Alice, MINUTE);
    assert!(run.until(|_| world.borrow().asked > 3));
    let refused = format!("{NOTE}NoM RPC error -32601: not here");
    assert!(!run.noted(Role::Alice, &refused));
    assert!(run.until(|_| world.borrow().asked > 4));
    assert!(run.noted(Role::Alice, &refused));
    run.go();
    assert_eq!(ended(&run, Role::Alice), SETTLED);
}

/// One that refuses slowly holds a round up too, and it does so in each round
/// for each block that waits. It gets three seconds a minute, and one call more.
#[test]
fn a_further_node_that_refuses_slowly_is_left_alone() {
    for takes in [900, 1_900, 2_900] {
        let mut run = quiet(true, Role::Alice);
        let world = Rc::clone(&run.world);
        world.borrow_mut().more = More::Refuses(takes);
        lose_the_pillars(&run, Role::Alice, 60 * 60 * MINUTE);
        let start = world.borrow().now();
        assert!(run.until(|_| world.borrow().now() > start + 6 * MINUTE));
        let minutes = (world.borrow().now() - start) / MINUTE;
        let asked = i64::from(world.borrow().asked);
        let most = (minutes + 1) * (spread::SLOW.as_millis() as i64 / takes + 1);
        assert!(
            (minutes..=most).contains(&asked),
            "{asked} in {minutes} min"
        );
        assert!(run.noted(Role::Alice, NOTE));
    }
}

/// One that has found no other node takes no block and shows none, and says
/// nothing of that by itself. The party reads of it before it locks anything,
/// and every ten minutes from then on. It holds up nothing.
#[test]
fn a_further_node_that_does_not_follow_the_chain_is_noted() {
    let behind = "further NoM node 1 may be of no help now: its newest momentum is from \
                  2026-01-01 00:00:00 UTC. It is behind or has no peers, the chain stands \
                  still, or the local clock is wrong";
    for (v1b, role, locks) in [
        (false, Role::Alice, "prepared CreateLong"),
        (false, Role::Bob, "prepared CreateShort"),
        (true, Role::Alice, "prepared FundBitcoin"),
        (true, Role::Bob, "prepared CreateShort"),
    ] {
        let mut run = quiet(v1b, role);
        let world = Rc::clone(&run.world);
        world.borrow_mut().more = More::Alone;
        assert!(run.until(|run| run.noted(role, behind)), "{locks}");
        assert!(!run.noted(role, locks));
        run.go();
        assert_eq!(ended(&run, role), SETTLED, "{locks}");

        // One that follows the chain is not named.
        let mut run = quiet(v1b, role);
        run.go();
        assert_eq!(ended(&run, role), SETTLED, "{locks}");
        assert!(!run.noted(role, "further NoM node"), "{locks}");
    }

    // Her own node has no pillar for a peer either, so she waits until it is
    // too late to begin.
    let mut run = quiet(true, Role::Alice);
    let world = Rc::clone(&run.world);
    world.borrow_mut().more = More::Alone;
    lose_the_pillars(&run, Role::Alice, 60 * 60 * MINUTE);
    let start = world.borrow().now();
    assert!(run.until(|_| world.borrow().now() > start + 9 * MINUTE));
    assert_eq!(count(&run, behind), 1);
    assert!(run.until(|_| world.borrow().now() > start + 11 * MINUTE));
    assert_eq!(count(&run, behind), 2);
}

/// One that gives no answer to that question is not left alone for it, as it is
/// if it does not take a block: a block may be on its way.
#[test]
fn a_further_node_that_gives_no_time_still_gets_a_block() {
    let url = format!("http://alice-more{DOMAIN}");
    let node = NomClient::new(&url, spread::LIMITS);
    let mut further = spread::Further::new(node.unwrap());
    let mut run = quiet(false, Role::Alice);
    assert!(run.until(|run| run.noted(Role::Alice, "prepared CreateLong")));
    let world = Rc::clone(&run.world);
    let terms = world.borrow().plan.terms.clone();
    let runtime = run.processes[0].runtime.as_ref().unwrap();
    let block = runtime.journal.prepared(Intent::CreateLong);
    let block = block.unwrap().to_vec();
    let look = |further: &mut spread::Further| {
        let now = world.borrow().now() / 1_000;
        let asked = world.borrow().asked;
        let behind = further.behind_since(&terms, now).map_err(|_| ());
        (behind, world.borrow().asked - asked)
    };
    // Two calls ask for its chain.
    assert_eq!(look(&mut further), (Ok(None), 3));
    world.borrow_mut().more = More::Hangs;
    assert_eq!(look(&mut further), (Ok(None), 0));
    world.borrow_mut().pass(10 * MINUTE);
    assert_eq!(look(&mut further), (Err(()), 1));
    assert_eq!(look(&mut further), (Ok(None), 0));
    world.borrow_mut().more = More::Fine;
    let asked = world.borrow().asked;
    _ = further.give(&terms, [1; 32], &block);
    assert_eq!(world.borrow().asked, asked + 1);
    // One that did not take a block is left alone for this question too.
    world.borrow_mut().more = More::Hangs;
    assert!(further.give(&terms, [2; 32], &block).is_err());
    world.borrow_mut().pass(10 * MINUTE - 5_000);
    assert!(further.give(&terms, [2; 32], &block).is_err());
    world.borrow_mut().pass(10_000);
    assert_eq!(look(&mut further), (Ok(None), 0));
}

/// Two blocks that wait are refused in turn, and the party reads of both.
#[test]
fn a_further_node_that_refuses_two_blocks_is_noted() {
    let url = format!("http://alice-more{DOMAIN}");
    let node = NomClient::new(&url, spread::LIMITS);
    let mut further = spread::Further::new(node.unwrap());
    let mut run = quiet(false, Role::Alice);
    run.world.borrow_mut().more = More::Refuses(0);
    assert!(run.until(|run| run.noted(Role::Alice, "prepared CreateLong")));
    let terms = run.world.borrow().plan.terms.clone();
    let block = run.processes[0]
        .runtime
        .as_ref()
        .unwrap()
        .journal
        .prepared(Intent::CreateLong);
    let block = block.unwrap().to_vec();
    let mut told = [0; 2];
    for _ in 0..5 {
        for (index, told) in told.iter_mut().enumerate() {
            let given = further.give(&terms, [index as u8; 32], &block);
            *told += i32::from(given.is_err());
        }
    }
    assert_eq!(told, [4, 4]);
}

/// A further node is trusted with nothing, and that goes for its words too. It
/// can add no line to those of the party, and cannot fill a disk.
#[test]
fn a_further_node_cannot_speak_for_the_party() {
    let mut run = quiet(false, Role::Alice);
    run.world.borrow_mut().more = More::Forges;
    run.go();
    assert_eq!(ended(&run, Role::Alice), SETTLED);
    let shown = format!("{NOTE}NoM RPC error -32000: no\\r\\n2026-01-01 00:00:00 alice: done");
    assert!(run.noted(Role::Alice, &shown));
    for note in &run.processes[0].notes {
        assert!(!note.contains(char::is_control), "{note:?}");
        assert!(note.len() < 1_000, "{} bytes", note.len());
    }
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

/// A further node on another chain keeps a party from starting that has nothing
/// at stake. If it says so only later, it gets no block, and the party reads it
/// once.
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

/// With funds at stake it keeps nobody from starting: a node that is trusted
/// with nothing could otherwise wait until then to say so, and cost the party
/// its leg.
#[test]
fn a_further_node_cannot_keep_a_party_from_its_funds() {
    for (v1b, role, funded) in [
        (false, Role::Alice, "prepared CreateLong"),
        (false, Role::Bob, "prepared CreateShort"),
        (true, Role::Alice, "prepared FundBitcoin"),
        (true, Role::Bob, "prepared CreateShort"),
    ] {
        let mut run = quiet(v1b, role);
        assert!(run.until(|run| run.noted(role, funded)), "{funded}");
        let index = role as usize;
        run.world.borrow_mut().more = More::Elsewhere;
        run.processes[index].runtime = None;
        run.processes[index].notes.clear();
        let asked = run.world.borrow().asked;
        run.go();
        assert_eq!(ended(&run, role), SETTLED, "{funded}");
        assert!(run.noted(role, &format!("{NOTE}a node is on mainnet")));
        // It was asked for its chain, once.
        assert_eq!(run.world.borrow().asked, asked + 1, "{funded}");
    }
}
