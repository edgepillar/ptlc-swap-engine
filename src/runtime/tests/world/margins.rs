//! Bob takes terms with the least margins that the rules allow. His limits do
//! not name them. They must not keep a block of his from going out again.

use super::{v1a::CONFIRM, *};

/// How many confirmations are agreed.
const CONFIRMATIONS: u64 = 2;

/// A quiet v1a swap. Bob's clock is so many seconds ahead, and so are the ones
/// that he has to answer. `least` says that Alice left no margin in the terms.
pub(super) fn swap(seed: u64, least: bool, ahead: i64) -> Run {
    Run::new(seed, false, |rng, keys| {
        let Terms::V1a(mut agreement) = v1a::terms(rng, keys) else {
            unreachable!("a v1a swap")
        };
        let (confirm, skew) = match least {
            true => (10 * CONFIRMATIONS as i64, 0),
            false => (CONFIRM, v1a::SKEW),
        };
        agreement.confirmations = CONFIRMATIONS;
        agreement.timing.confirm = confirm as u64;
        agreement.timing.skew = skew as u64;
        agreement.timing.alice_window = (confirm + skew + 1) as u64;
        agreement.timing.bob_window = (skew + 1) as u64;
        agreement.short.expiry = START + 900 + 3 * confirm;
        agreement.long.expiry = agreement.short.expiry + CONFIRM + v1a::SKEW + 60;
        let terms = Terms::V1a(agreement);
        assert_eq!(terms.validate_new(), Ok(()));
        let mut plan = v1a::plan_for(rng, &terms, &terms);
        (plan.pillars, plan.near) = (3, [3, 3]);
        plan.neighbors = false;
        plan.further = [false; 2];
        plan.lonely = None;
        plan.missed = NEVER;
        plan.fused = [2_000, 2_000];
        plan.ahead = [0, ahead];
        plan.poll = [2, 2];
        plan.troubles = Vec::new();
        plan.careful = Vec::new();
        plan.away = [None, None];
        plan.stranger = None;
        plan.careless = [false; 2];
        plan
    })
}

/// The node of `role`, and its account.
fn place(run: &Run, role: Role) -> (usize, Address) {
    let mut world = run.world.borrow_mut();
    let party = world.party(role);
    (party.node, party.account)
}

/// For half a minute, messages between two sides are late: Bob's node and the
/// pillar of a rogue on one, two honest pillars on the other. One of these takes
/// his Unlock. The rogue's pillar has the next two slots and leaves it out, so
/// that its branch is the longer one. The honest pillars give up a single
/// momentum, and forget the Unlock with it. Bob's node keeps it and offers it to
/// nobody again. So he has to sign another one.
#[test]
fn an_answer_that_a_branch_took_goes_out_again() {
    for (least, ahead) in [(false, 16), (true, 14), (true, 18)] {
        let mut reached = 0;
        for seed in 0..3 {
            let mut run = swap(seed, least, ahead);
            assert!(run.until(|run| run.noted(Role::Bob, "prepared UnlockLong ")));
            let (node, account) = place(&run, Role::Bob);
            let world = Rc::clone(&run.world);
            let slot = {
                let mut world = world.borrow_mut();
                world.nom.shuns = Some(account);
                world.pass(500);
                if world.nom.called_at(&account, &abi::UNLOCK).is_some() {
                    continue;
                }
                reached += 1;
                world.nom.turns = vec![0, 0, 1];
                let nodes = world.plan.pillars + PARTIES.len() + 1;
                let sides = (0..nodes).map(|at| at == 0 || at == node);
                world.nom.late = Some(sides.collect());
                (world.now() / nom::SLOT + 1) * nom::SLOT
            };
            run.until(|_| world.borrow().now() >= slot + 2 * nom::SLOT + 1_000);
            world.borrow_mut().nom.catch_up();
            run.go();
            let context = format!("seed {seed}, least {least}, {ahead} s ahead");
            assert_eq!(world.borrow().nom.deepest, 1, "{context}");
            let ends = PARTIES.map(|role| run.legs(role).unlocked);
            assert_eq!(ends, [1, 1], "{context}");
        }
        assert!(reached > 0);
    }
}

/// Alice does not come back, and no node but his own has Bob's Reclaim any
/// more. He signs it again, and gets his funds back.
#[test]
fn a_reclaim_that_no_other_node_has_goes_out_again() {
    for (least, ahead) in [(false, 18), (true, 18)] {
        let mut run = swap(3, least, ahead);
        assert!(run.until(|run| run.noted(Role::Bob, "sent ShortFunded ")));
        run.processes[0].runtime = None;
        run.processes[0].next = 1_000 * (run.world.borrow().plan.end + 1);
        assert!(run.until(|run| run.noted(Role::Bob, "prepared ReclaimShort ")));
        let (node, account) = place(&run, Role::Bob);
        let world = Rc::clone(&run.world);
        let from = {
            let mut world = world.borrow_mut();
            world.pass(500);
            world.nom.forget_elsewhere(node, &account, 0);
            world.now()
        };
        assert!(run.until(|run| run.processes[1].finished.is_some()));
        assert_eq!(run.legs(Role::Bob).reclaimed, 1);
        let took = world.borrow().now() - from;
        assert!(took < 120_000, "least {least}, {ahead} s ahead: {took}");
    }
}

/// Bob comes back shortly before Alice's entry expires. His clock is ahead, and
/// says that it has expired already. A momentum can still take his Unlock.
#[test]
fn an_answer_goes_out_until_the_entry_has_expired() {
    for (least, ahead) in [(false, 18), (true, 0), (true, 18)] {
        let mut run = swap(1, least, ahead);
        assert!(run.until(|run| run.noted(Role::Bob, "sent ShortFunded ")));
        let Terms::V1a(agreement) = run.world.borrow().plan.terms.clone() else {
            unreachable!("a v1a swap")
        };
        run.processes[1].runtime = None;
        run.processes[1].next = 1_000 * (agreement.long.expiry - 17);
        run.go();
        let ends = PARTIES.map(|role| run.legs(role).unlocked);
        assert_eq!(ends, [1, 1], "least {least}, {ahead} s ahead");
    }
}
