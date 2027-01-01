//! A party whose node has no pillar for a peer, in the world.

use super::*;
use crate::{nom::ZNN, session::LegEnd};

pub(super) const MINUTE: i64 = 60_000;
/// What a party says of the long and the short leg.
pub(super) const SETTLED: (LegEnd, LegEnd) = (LegEnd::Redeemed, LegEnd::Redeemed);

/// A party's node and account.
pub(super) fn place(run: &Run, role: Role) -> (usize, Address) {
    let mut world = run.world.borrow_mut();
    let party = world.party(role);
    (party.node, party.account)
}

/// How many blocks a party's account has at its node.
pub(super) fn blocks(run: &Run, role: Role) -> usize {
    let (node, account) = place(run, role);
    run.world.borrow().nom.blocks(node, &account)
}

/// From now on, the party's node has no pillar for a peer, for so long.
pub(super) fn lose_the_pillars(run: &Run, role: Role, lasts: i64) {
    let mut world = run.world.borrow_mut();
    let now = world.now();
    let fault = Fault::NoPillar(role);
    world.faults.push((now, now + lasts, fault, false));
    world.catch_up();
}

/// How many of Alice's notes say this.
pub(super) fn count(run: &Run, what: &str) -> usize {
    let notes = run.processes[0].notes.iter();
    notes.filter(|note| note.contains(what)).count()
}

pub(super) fn trials(run: &Run) -> usize {
    count(run, "first a trial")
}

pub(super) fn ended(run: &Run, role: Role) -> (LegEnd, LegEnd) {
    let summary = run.processes[role as usize].finished.unwrap();
    (summary.long, summary.short)
}

/// When Bob's entry expires, in seconds.
pub(super) fn expiry(world: &World) -> i64 {
    match &world.plan.terms {
        Terms::V1a(agreement) => agreement.short.expiry,
        Terms::V1b(agreement) => agreement.nom.expiry,
    }
}

/// Run until so long after `start`.
fn until(run: &mut Run, start: i64, after: i64) {
    let world = Rc::clone(&run.world);
    assert!(run.until(|_| world.borrow().now() >= start + after));
}

fn funds(run: &Run) -> bool {
    run.noted(Role::Alice, "prepared FundBitcoin")
}

/// Alice's first call of the contract would be her Unlock. Before she locks
/// her bitcoin she sees whether her blocks get into the chain at all. The trial
/// is signed again at the pace of any block that waits, after 3, 3, 3, 6 and 12
/// momentums here, and she goes on once her node has found a pillar. She tries
/// again before the Unlock, hours later. The trials move nothing.
#[test]
fn alice_locks_no_bitcoin_while_her_blocks_get_nowhere() {
    let mut run = v1b::quiet(1);
    let start = run.world.borrow().now();
    lose_the_pillars(&run, Role::Alice, 8 * MINUTE);
    until(&mut run, start, 7 * MINUTE);
    assert!(!funds(&run));
    assert_eq!(blocks(&run, Role::Alice), 1);
    assert_eq!(count(&run, "momentums passed trial"), 5);
    // A new process sees that one waits, and sends none on top of it.
    run.processes[0].runtime = None;
    until(&mut run, start, 8 * MINUTE - 5_000);
    assert!(run.processes[0].runtime.is_some());
    assert_eq!(blocks(&run, Role::Alice), 1);
    assert!(run.until(funds));
    let took = run.world.borrow().now() - start;
    assert!((8 * MINUTE..9 * MINUTE).contains(&took), "{took}");
    run.go();
    assert_eq!(ended(&run, Role::Alice), SETTLED);
    assert_eq!(trials(&run), 2);
    let (_, account) = place(&run, Role::Alice);
    let world = run.world.borrow();
    let chain = world.nom.longest().ledger.chain(&account);
    // The Unlock and the receive of the payout come after them.
    assert_eq!(chain.len(), 4);
    for trial in &chain[..2] {
        let moves = (trial.amount, trial.token, trial.to);
        assert_eq!(moves, ([0; 32], ZNN, account));
    }
}

/// Alice's node loses its last pillar after she has funded. Bob's node is a
/// peer of hers, so he would read `t` in her Unlock at once, and no momentum
/// would take it. A block of hers from more than ten minutes ago does not say
/// that the next one gets anywhere: she tries again before she shows `t`, and
/// takes her own leg back in the end. Without that, Bob has both legs.
#[test]
fn alice_keeps_t_while_her_blocks_get_nowhere() {
    for (v1b, trials) in [(true, true), (true, false), (false, true), (false, false)] {
        let mut run = match v1b {
            true => v1b::quiet(1),
            false => v1a::quiet(2, 2_000),
        };
        let expiry = {
            let mut world = run.world.borrow_mut();
            (world.plan.neighbors, world.plan.no_trials) = (true, !trials);
            world.link();
            expiry(&world)
        };
        let funded = match v1b {
            true => "sent BtcFunded",
            false => "sent LongFunded",
        };
        assert!(run.until(|run| run.noted(Role::Alice, funded)));
        let now = run.world.borrow().now();
        // Bob takes his time.
        run.processes[Role::Bob as usize].next = now + 11 * MINUTE;
        lose_the_pillars(&run, Role::Alice, 1_000 * expiry - now + 10 * MINUTE);
        run.go();
        let alice_s = match trials {
            true => LegEnd::Reclaimed,
            false => LegEnd::Redeemed,
        };
        let context = format!("{v1b} {trials}: {:#?}", run.processes[0].notes);
        assert_eq!(ended(&run, Role::Alice).0, alice_s, "{context}");
        assert_eq!(ended(&run, Role::Bob).1, LegEnd::Reclaimed, "{context}");
    }
}

/// Her node has no pillar for a peer. One of its peers connects to a pillar
/// anew, and hands it the whole pool, her trial included. After more than five
/// minutes that says nothing of the next block, so she sends another trial.
#[test]
fn a_block_that_had_to_wait_for_long_vouches_for_nothing() {
    let mut run = v1b::quiet(1);
    let (_, account) = place(&run, Role::Alice);
    let start = run.world.borrow().now();
    lose_the_pillars(&run, Role::Alice, 8 * MINUTE);
    until(&mut run, start, 5 * MINUTE + 30_000);
    {
        let mut world = run.world.borrow_mut();
        let (pillar, observer) = (0, world.plan.pillars + PARTIES.len());
        world.nom.disconnect(pillar, observer);
        world.nom.connect(pillar, observer);
    }
    let world = Rc::clone(&run.world);
    let taken = || {
        let world = world.borrow();
        world.nom.longest().ledger.chain(&account).len()
    };
    until(&mut run, start, 7 * MINUTE + 30_000);
    assert_eq!(
        (taken(), trials(&run)),
        (1, 2),
        "{:#?}",
        run.processes[0].notes
    );
    assert!(!funds(&run));
    assert!(run.until(funds));
    assert_eq!((taken(), trials(&run)), (2, 2));
}

/// The same with her Create in v1a: it does not vouch for the Unlock.
#[test]
fn a_create_that_had_to_wait_for_long_vouches_for_nothing() {
    for (waits, tries) in [(4, 0), (6, 1)] {
        let mut run = v1a::quiet(2, 2_000);
        lose_the_pillars(&run, Role::Alice, waits * MINUTE);
        run.go();
        assert_eq!(ended(&run, Role::Alice), SETTLED);
        assert_eq!(trials(&run), tries, "{waits}");
    }
}

/// A branch that loses takes the momentum with her trial back after she has
/// funded, and her node has no pillar for a peer any more. No momentum has a
/// block of hers then, so none vouches for the Unlock, which comes within ten
/// minutes.
#[test]
fn a_trial_that_a_branch_took_back_vouches_for_nothing() {
    let mut run = v1b::quiet(1);
    {
        let mut world = run.world.borrow_mut();
        world.plan.neighbors = true;
        world.link();
    }
    assert!(run.until(funds));
    let (_, account) = place(&run, Role::Alice);
    let expiry = expiry(&run.world.borrow());
    run.world.borrow_mut().nom.lose(&account, 1);
    let now = run.world.borrow().now();
    lose_the_pillars(&run, Role::Alice, 1_000 * expiry - now + 10 * MINUTE);
    let world = Rc::clone(&run.world);
    assert!(run.until(|run| run.noted(Role::Bob, "sent NomFunded")));
    assert!(world.borrow().now() < now + 9 * MINUTE);
    run.go();
    assert_eq!(ended(&run, Role::Alice).0, LegEnd::Reclaimed);
    assert!(!run.noted(Role::Alice, "prepared UnlockShort"));
}

/// In v1a, her Create vouches for the Unlock that follows soon. A process that
/// has started since may use another node, and tries that. So does one whose
/// peer took more than ten minutes to answer.
#[test]
fn a_block_vouches_for_the_next_one_for_ten_minutes() {
    for (restarts, waits, tries) in [(false, 0, 0), (true, 0, 1), (false, 9, 0), (false, 11, 1)] {
        let mut run = v1a::quiet(2, 2_000);
        assert!(run.until(|run| run.noted(Role::Alice, "CreateLong confirmed")));
        if restarts {
            run.processes[0].runtime = None;
        }
        let now = run.world.borrow().now();
        run.processes[Role::Bob as usize].next = now + waits * MINUTE;
        run.go();
        assert_eq!(ended(&run, Role::Alice), SETTLED);
        assert_eq!(trials(&run), tries, "{restarts} {waits}");
    }
}

/// Alice's process stops around the time at which a momentum takes her Create,
/// and another one starts with a node that has no pillar for a peer. Bob's node
/// is a peer of that one, so an Unlock would only show him `t`. The Create says
/// nothing of her new node, whatever the clocks say, how long a call takes, and
/// if it is confirmed only after the start.
#[test]
fn a_block_of_an_earlier_process_does_not_vouch() {
    let quick = (1, 40);
    let mut kept = 0;
    for (stops, clock, takes) in [
        (-1, 0, quick),
        (0, 0, quick),
        (5, 0, quick),
        (9, 0, (1_000, 1_500)),
        (15, 0, (1_000, 1_500)),
        (1, -20, quick),
        (15, -20, quick),
        (5, 20, quick),
    ] {
        let mut run = v1a::quiet(2, 2_000);
        {
            let mut world = run.world.borrow_mut();
            (world.plan.neighbors, world.plan.ahead[0]) = (true, clock);
            world.party(Role::Alice).calls_take = takes;
            world.link();
        }
        let (_, account) = place(&run, Role::Alice);
        assert!(run.until(|run| run.noted(Role::Alice, "prepared CreateLong")));
        run.processes[0].runtime = None;
        run.processes[0].next = i64::MAX;
        if stops >= 0 {
            assert!(run.until(|run| {
                let world = run.world.borrow();
                let ledger = &world.nom.longest().ledger;
                let mut chain = ledger.chain(&account).iter();
                chain.any(|create| ledger.is_confirmed(&create.hash))
            }));
        }
        let now = run.world.borrow().now() + 1_000 * stops.max(0);
        run.processes[0].next = now;
        let expiry = expiry(&run.world.borrow());
        lose_the_pillars(&run, Role::Alice, 1_000 * expiry - now + 10 * MINUTE);
        run.go();
        let context = format!("{stops} {clock} {takes:?}");
        assert!(!run.noted(Role::Alice, "prepared UnlockShort"), "{context}");
        assert!(!run.processes[0].lost, "{context}");
        kept += i32::from(ended(&run, Role::Alice).0 == LegEnd::Reclaimed);
    }
    assert_eq!(kept, 8);
}

/// The new process starts before the next momentum, and its node has never got the
/// block that waits at the pillars. It signs the same send at the same place, which
/// makes the very same block. That does not make it one of its own.
#[test]
fn a_block_that_two_processes_sign_does_not_vouch() {
    let mut same = 0;
    for (v1b, second) in (0..12).map(|run| (run % 2 == 1, run / 2)) {
        let mut run = match v1b {
            true => v1b::quiet(1),
            false => v1a::quiet(2, 2_000),
        };
        {
            let mut world = run.world.borrow_mut();
            (world.plan.neighbors, world.plan.poll[0]) = (true, 1);
            world.link();
        }
        run.processes[0].next += 1_000 * second;
        let (node, account) = place(&run, Role::Alice);
        assert!(run.until(|run| match v1b {
            true => trials(run) == 1,
            false => run.noted(Role::Alice, "prepared CreateLong"),
        }));
        run.processes[0].runtime = None;
        run.world.borrow_mut().pass(500);
        let now = run.world.borrow().now();
        run.processes[0].next = now + 500;
        let expiry = expiry(&run.world.borrow());
        lose_the_pillars(&run, Role::Alice, 1_000 * expiry - now + 10 * MINUTE);
        {
            let mut world = run.world.borrow_mut();
            world.nom.stop(node);
            world.nom.start(node);
            world.link();
            world.pass(400);
            world.nom.only_pillars_hold(&account);
        }
        match v1b {
            true => until(&mut run, now, 6 * MINUTE),
            false => run.go(),
        }
        same += count(&run, "would be the same block");
        assert!(!funds(&run) && !run.processes[0].lost, "{v1b} {second}");
        assert!(
            !run.noted(Role::Alice, "prepared UnlockShort"),
            "{v1b} {second}"
        );
    }
    assert!(same > 0);
}

/// Her node can lose the trial, as one does that starts again. Then she sends
/// another.
#[test]
fn a_trial_that_the_node_lost_is_sent_again() {
    let mut run = v1b::quiet(1);
    lose_the_pillars(&run, Role::Alice, 2 * MINUTE);
    assert!(run.until(|run| trials(run) == 1));
    let (node, account) = place(&run, Role::Alice);
    {
        let mut world = run.world.borrow_mut();
        // It has reached the node that is no pillar.
        world.pass(500);
        world.nom.forget_elsewhere(node, &account, 0);
        world.nom.stop(node);
        world.nom.start(node);
        world.link();
    }
    assert_eq!(blocks(&run, Role::Alice), 0);
    assert!(run.until(|run| trials(run) == 2));
    assert!(!funds(&run));
    assert!(run.until(funds));
}

/// The node can have taken a trial although its answer was lost. There is one
/// trial for each step all the same, and it does its work.
#[test]
fn a_trial_whose_answer_is_lost_is_not_sent_again() {
    let mut run = v1b::quiet(1);
    run.world.borrow_mut().party(Role::Alice).muted = true;
    run.go();
    assert_eq!(ended(&run, Role::Alice), SETTLED);
    let sent = trials(&run);
    assert!((1..=2).contains(&sent), "{sent}");
    // Her Unlock and the receive of her payout come after them.
    assert_eq!(blocks(&run, Role::Alice), sent + 2);
}

/// A node that refuses every trial gets one in three rounds.
#[test]
fn a_node_that_refuses_trials_is_not_flooded() {
    let mut run = v1b::quiet(1);
    let (node, _) = place(&run, Role::Alice);
    run.world.borrow_mut().nom.no_loose = Some(node);
    let start = run.world.borrow().now();
    until(&mut run, start, 5 * MINUTE);
    let refused = run.world.borrow().nom.refused;
    assert!((8..=11).contains(&refused), "{refused}");
    assert!(!funds(&run));
}

/// Once `t` is out, an Unlock that a reorganization dropped goes out again at
/// once. A trial would only take time.
#[test]
fn an_unlock_whose_t_is_out_waits_for_no_trial() {
    let mut run = v1a::quiet(7, 2_000);
    let (_, account) = place(&run, Role::Alice);
    let world = Rc::clone(&run.world);
    let confirmed = |blocks: usize| {
        let world = world.borrow();
        world.nom.longest().ledger.chain(&account).len() == blocks
    };
    assert!(run.until(|_| confirmed(2)));
    assert!(run.noted(Role::Alice, "prepared UnlockShort"));
    // Her new process starts after more than ten minutes.
    run.processes[0].runtime = None;
    run.processes[0].next = world.borrow().now() + 11 * MINUTE;
    // Every node has the momentum with her Unlock by then.
    run.world.borrow_mut().pass(1_000);
    run.world.borrow_mut().nom.lose(&account, 2);
    assert!(confirmed(1));
    run.go();
    assert_eq!(trials(&run), 0);
    assert!(run.noted(Role::Alice, "replaced dropped UnlockShort"));
}

/// Her process is killed right when her node takes the Unlock, before it has
/// journaled that, and a branch that loses drops the Unlock. Bob has read `t`.
/// She is back shortly before her deadline. A trial could take her past it, and
/// Bob would take both legs. The block of hers that vouched for the Unlock does so
/// still.
#[test]
fn a_journaled_unlock_goes_by_a_block_from_before_the_start() {
    for before in [4, 8, 15, 70] {
        let mut run = v1a::quiet(7, 2_000);
        let (_, account) = place(&run, Role::Alice);
        assert!(run.until(|run| run.noted(Role::Alice, "sent LongFunded")));
        run.processes[1]
            .runtime
            .as_mut()
            .unwrap()
            .withhold(Intent::UnlockLong);
        let (expiry, deadline) = {
            let world = run.world.borrow();
            let Terms::V1a(agreement) = &world.plan.terms else {
                unreachable!()
            };
            (agreement.short.expiry, agreement.alice_unlock_deadline())
        };
        // She has slept since, and a trial of hers vouches for the Unlock.
        run.processes[0].next = 1_000 * (deadline - 90);
        run.world.borrow_mut().party(Role::Alice).dies_unlocking = true;
        assert!(run.until(|run| run.processes[0].runtime.is_none()));
        run.processes[0].next = 1_000 * (deadline - before);
        assert_eq!(trials(&run), 1);
        let world = Rc::clone(&run.world);
        assert!(run.until(|_| {
            let world = world.borrow();
            world.nom.longest().ledger.chain(&account).len() == 3
        }));
        world.borrow_mut().pass(3_000);
        world.borrow_mut().nom.lose(&account, 3);
        until(&mut run, 0, 1_000 * (expiry + 25));
        run.processes[1].runtime.as_mut().unwrap().withheld.clear();
        run.go();
        assert_eq!(trials(&run), 1, "{before}");
        assert_eq!(ended(&run, Role::Alice), SETTLED, "{before}");
    }
}

/// An Unlock that her node holds is out, although her process was killed before
/// it could journal that. A new one sees to it at once, whatever has become of
/// the way since.
#[test]
fn an_unlock_that_her_node_holds_waits_for_no_trial() {
    let mut run = v1a::quiet(2, 2_000);
    assert!(run.until(|run| run.noted(Role::Alice, "sent LongFunded")));
    run.world.borrow_mut().party(Role::Alice).dies_unlocking = true;
    lose_the_pillars(&run, Role::Alice, 13 * MINUTE);
    let world = Rc::clone(&run.world);
    assert!(run.until(|run| run.processes[0].runtime.is_none()));
    assert_eq!(blocks(&run, Role::Alice), 2);
    let start = world.borrow().now() + 11 * MINUTE;
    run.processes[0].next = start;
    let knows = |run: &Run| {
        let alice = run.processes[0].runtime.as_ref();
        alice.is_some_and(|alice| alice.session().revealed())
    };
    assert!(run.until(knows));
    assert!(world.borrow().now() < start + 10_000);
    run.go();
    assert_eq!(ended(&run, Role::Alice), SETTLED);
    assert_eq!(trials(&run), 0);
}

/// Alice's process is killed around her funding. The next one has a node without a
/// way into the chain. If the funding is journaled and never left, it does not go
/// out either.
#[test]
fn a_funding_that_never_left_waits_for_a_trial_too() {
    let mut never_left = 0;
    for calls in 0..60 {
        let mut run = v1b::quiet(1);
        assert!(run.until(|run| trials(run) == 1));
        run.world.borrow_mut().party(Role::Alice).kill = Some(Kill {
            calls,
            after: false,
        });
        assert!(run.until(|run| run.processes[0].runtime.is_none()));
        let (folder, funding) = {
            let mut world = run.world.borrow_mut();
            let Terms::V1b(agreement) = &world.plan.terms else {
                unreachable!()
            };
            let funding = v1b::contract_output(agreement).txid;
            (world.party(Role::Alice).folder.clone(), funding)
        };
        let mined = |run: &Run| run.world.borrow().bitcoin.as_ref().unwrap().mined(&funding);
        let now = run.world.borrow().now();
        run.processes[0].next = now + 1_000;
        lose_the_pillars(&run, Role::Alice, 60 * MINUTE);
        let journal = SessionJournal::view(&folder).unwrap();
        let mut sends = journal.prepared_sends.iter();
        let is_journaled = sends.any(|send| send.intent == Intent::FundBitcoin);
        let is_out = {
            let mut world = run.world.borrow_mut();
            let node = world.bitcoin.as_mut().unwrap();
            let entry = node.call(0, "getmempoolentry", &json!([funding.to_string()]));
            entry.is_ok()
        };
        if is_out {
            assert!(never_left > 0, "{calls}");
            return;
        }
        never_left += usize::from(is_journaled);
        until(&mut run, now, 10 * MINUTE);
        assert!(!mined(&run), "{calls}");
    }
    panic!("the funding never went out");
}

/// An Unlock that is journaled, and that no node has taken yet, has not shown
/// `t`. A new process sees first whether its node has a way into the chain, also
/// if her Create is only seconds old, and the trial does not wait for the Unlock.
#[test]
fn an_unlock_that_never_left_waits_for_a_trial_too() {
    for (lonely, back) in [(true, 1), (true, 660), (false, 1), (false, 660)] {
        let mut run = v1a::quiet(2, 2_000);
        assert!(run.until(|run| run.noted(Role::Alice, "sent LongFunded")));
        let alice = run.processes[0].runtime.as_mut().unwrap();
        alice.underpay_next_block();
        assert!(run.until(|run| run.noted(Role::Alice, "prepared UnlockShort")));
        assert_eq!(blocks(&run, Role::Alice), 1);
        run.processes[0].runtime = None;
        run.processes[0].next = run.world.borrow().now() + 1_000 * back;
        if lonely {
            lose_the_pillars(&run, Role::Alice, 60 * MINUTE);
        }
        run.go();
        let (alice, bob) = (ended(&run, Role::Alice), ended(&run, Role::Bob));
        match lonely {
            true => assert_eq!((alice.0, bob.1), (LegEnd::Reclaimed, LegEnd::Reclaimed)),
            false => assert_eq!((alice, bob), (SETTLED, SETTLED)),
        }
        assert_eq!(trials(&run), 1, "{lonely} {back}");
    }
}

/// Bob has no choice once `t` is out: his Unlock has to go. If no momentum
/// takes it, he reads why that may be while there is still time, also when
/// others keep the prices up.
#[test]
fn a_party_whose_send_no_momentum_takes_reads_why() {
    let busy = nom::Traffic {
        fused: 1_100,
        work: 0,
        pays: 1_000,
    };
    // While others keep the prices up, some rounds search for proof of work.
    for (traffic, most) in [(nom::Traffic::default(), 45_000), (busy, 120_000)] {
        let mut run = v1a::quiet(2, 2_000);
        run.world.borrow_mut().nom.traffic = traffic;
        assert!(run.until(|run| run.noted(Role::Bob, "prepared UnlockLong")));
        let hint = "no momentum has taken UnlockLong yet; a node hands a block only";
        assert!(!run.noted(Role::Bob, hint));
        // It has not reached a pillar yet.
        let (node, account) = place(&run, Role::Bob);
        lose_the_pillars(&run, Role::Bob, 2 * MINUTE);
        run.world
            .borrow_mut()
            .nom
            .forget_elsewhere(node, &account, 0);
        let start = run.world.borrow().now();
        assert!(run.until(|run| run.noted(Role::Bob, hint)));
        let took = run.world.borrow().now() - start;
        assert!((20_000..most).contains(&took), "{took}");
        run.go();
        assert_eq!(ended(&run, Role::Bob), SETTLED);
    }
}
