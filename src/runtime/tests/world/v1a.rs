//! Swaps of tokens for tokens (v1a) in the world.

use super::*;
use crate::{
    nom::{
        QSR, ZNN,
        abi::{self, PointType},
    },
    session::{
        Action, LegEnd,
        agreement::{Agreement, Leg, Timing},
    },
};

/// Within so many seconds a send has its confirmations, whatever one trouble
/// does to it. Troubles last for so long at most, or for so long if the network
/// is split, and so much calm follows.
pub(super) const CONFIRM: i64 = 300;
pub(super) const TROUBLE: i64 = 60;
pub(super) const SPLIT: i64 = 150;
pub(super) const CALM: i64 = 200;
pub(super) const SKEW: i64 = 20;

pub(super) fn agreement(rng: &mut Rng, keys: [&Keystore; 2]) -> Agreement {
    let [alice, bob] = keys.map(Keystore::card);
    let party = |card: &crate::runtime::keystore::Card| crate::session::agreement::Party {
        identity: card.identity,
        account: card.account,
    };
    let alice_window = CONFIRM + SKEW + rng.range(60, 900);
    let bob_window = SKEW + rng.range(60, 900);
    let short = START + rng.range(300, 1_200) + 2 * CONFIRM + alice_window;
    Agreement {
        version: Agreement::VERSION,
        session: [0x5e; 32],
        chain_id: nom::CHAIN,
        genesis: GENESIS,
        confirmations: rng.range(2, 8) as u64,
        alice: party(&alice),
        bob: party(&bob),
        adaptor: alice.adaptor.unwrap(),
        long: Leg {
            token: ZNN,
            amount: 100,
            lock_key: alice.lock_key,
            expiry: short + CONFIRM + bob_window,
        },
        short: Leg {
            token: QSR,
            amount: 70,
            lock_key: bob.lock_key,
            expiry: short,
        },
        timing: Timing {
            confirm: CONFIRM as u64,
            skew: SKEW as u64,
            alice_window: alice_window as u64,
            bob_window: bob_window as u64,
        },
    }
}

pub(super) fn some_role(rng: &mut Rng) -> Role {
    PARTIES[rng.range(0, 1) as usize]
}

/// Something that goes wrong, and for how many milliseconds at most.
fn fault(rng: &mut Rng, confirmations: i64) -> (i64, Fault) {
    let role = some_role(rng);
    let fault = match rng.range(0, 12) {
        0..=2 => Fault::Kill {
            role,
            calls: rng.range(0, 60) as u64,
            after: rng.one_in(2),
        },
        3 => Fault::NodeStops(role),
        4 => Fault::NodeCutOff(role),
        5..=6 => Fault::Split {
            alice: rng.one_in(2),
            bob: rng.one_in(2),
        },
        7 => Fault::Late {
            alice: rng.one_in(2),
            bob: rng.one_in(2),
        },
        8 => Fault::Slow(role, rng.range(1, 8)),
        9 => Fault::Lossy(role, rng.range(2, 12) as u64),
        10 => match rng.one_in(2) {
            true => Fault::Quiet,
            false => Fault::NoMail,
        },
        11 => Fault::NoPillar(role),
        _ => Fault::Full(rng.range(1_000, 4_000) as u64),
    };
    let most = match fault {
        // Long enough for two branches with one momentum less than the agreed
        // confirmations. The model sees to it that the loser gets no longer.
        Fault::Split { .. } => 1_000 * SPLIT.min(10 * (2 * confirmations - 1)),
        Fault::Late { .. } => 1_000 * TROUBLE / 2,
        _ => 1_000 * TROUBLE,
    };
    (most, fault)
}

pub(super) fn trouble(rng: &mut Rng, confirmations: i64) -> Trouble {
    let mut faults: Vec<(i64, i64, Fault)> = Vec::new();
    for _ in 0..rng.range(1, 4) {
        let (most, fault) = fault(rng, confirmations);
        // Two splits, one after the other, would make one long branch.
        let split = |fault: &Fault| matches!(fault, Fault::Split { .. } | Fault::Late { .. });
        if split(&fault) && faults.iter().any(|(_, _, other)| split(other)) {
            continue;
        }
        let lasts = rng.range(1_000.min(most), most);
        let begins = rng.range(0, (1_000 * TROUBLE - lasts).max(0));
        faults.push((begins, begins + lasts, fault));
    }
    let when = match rng.one_in(3) {
        true => When::Later(rng.range(0, 60_000)),
        false => When::Publishes {
            role: some_role(rng),
            skip: rng.range(0, 1) as u32,
            after: match rng.one_in(2) {
                true => rng.range(0, 3_000),
                false => rng.range(0, 40_000),
            },
        },
    };
    Trouble { when, faults }
}

/// In one run of four, Alice's node has no pillar for a peer for long, or no
/// peer at all, from some time before Bob's entry expires on. Or it goes on with a
/// branch of its own then. Often that begins while she is away, so that she finds
/// it so when she is back.
pub(super) fn lonely(
    rng: &mut Rng,
    confirmations: i64,
    expiry: i64,
    end: i64,
    away: Option<(When, i64)>,
) -> Option<(i64, i64, Fault)> {
    let from = match away.filter(|_| rng.one_in(2)) {
        Some((_, back)) => (back / 1_000 - rng.range(0, 1_500)).clamp(START, expiry),
        None => rng.range(START, expiry),
    };
    let until = from + rng.range(60, 2 * (expiry - START));
    // Then she still has time to finish.
    let until = until.min(end - 1_800);
    // The pace shows such a branch before it has the agreed confirmations.
    let every = rng.range(24 / confirmations + 2, 40);
    let fault = match rng.range(0, 5) {
        0 => Fault::NodeCutOff(Role::Alice),
        1 => Fault::OwnBranch(Role::Alice, every),
        _ => Fault::NoPillar(Role::Alice),
    };
    rng.one_in(4)
        .then_some((1_000 * from, 1_000 * until, fault))
}

pub(super) fn terms(rng: &mut Rng, keys: [&Keystore; 2]) -> Terms {
    Terms::V1a(agreement(rng, keys))
}

fn plan(rng: &mut Rng, keys: [&Keystore; 2]) -> Plan {
    let terms = terms(rng, keys);
    plan_for(rng, &terms, &terms)
}

/// A plan for a swap with these `terms`, where the chain is as `asked`
/// expects.
pub(super) fn plan_for(rng: &mut Rng, terms: &Terms, asked: &Terms) -> Plan {
    let Terms::V1a(agreement) = terms else {
        unreachable!("a v1a swap")
    };
    let (short, long) = (agreement.short.expiry, agreement.long.expiry);
    let end = long + 3_600;
    let confirmations = asked.confirmations() as i64;
    let deadline = agreement.alice_unlock_deadline();
    let mut careless = [false; 2];
    let away = PARTIES.map(|role| {
        let leaves = match rng.range(0, 3) {
            0 => return None,
            1 => When::Later(1_000 * rng.range(0, short - START)),
            _ => When::Publishes {
                role,
                skip: 0,
                after: 1_000 * rng.range(0, 150),
            },
        };
        let last = match role {
            // While her Unlock is out, she stays. She can come back for her
            // Reclaim whenever she likes.
            Role::Alice => deadline,
            // Her Unlock may come until it expires, and he has to answer.
            Role::Bob => long - CONFIRM - SKEW,
        };
        let back = match rng.range(0, 9) {
            0 => {
                careless[role as usize] = true;
                rng.range(START, 2 * end - START)
            }
            1..=5 => last - rng.range(0, 60),
            6 if role == Role::Alice => rng.range(last, long + 1_200),
            _ => rng.range(START, last),
        };
        Some((leaves, 1_000 * back))
    });
    // An Unlock may go out as late as so long before the expiry.
    let quick = |expiry: i64| {
        let from = expiry - CONFIRM - SKEW - SPLIT;
        (1_000 * from, 1_000 * (expiry + SKEW))
    };
    let pillars = rng.range(2, 4) as usize;
    let lonely = lonely(rng, confirmations, short, end, away[0]);
    Plan {
        terms: terms.clone(),
        depth: asked.confirmations(),
        bitcoin: None,
        pillars,
        near: [0, 1].map(|_| rng.range(1, pillars as i64) as usize),
        neighbors: rng.one_in(2),
        further: [0, 1].map(|_| rng.one_in(3)),
        lonely,
        no_trials: number("PTLC_WORLD_NO_TRIALS", 0) == 1,
        missed: [NEVER, 30, 8][rng.range(0, 2) as usize],
        fused: [0, 1].map(|_| [0, 100, 2_000, 2_000][rng.range(0, 3) as usize]),
        hashes: [0, 1].map(|_| rng.range(20_000, 60_000) as u64),
        ahead: [0, 1].map(|_| rng.range(-SKEW, SKEW)),
        clocks: Vec::new(),
        poll: [0, 1].map(|_| rng.range(2, 10)),
        troubles: (0..200).map(|_| trouble(rng, confirmations)).collect(),
        patience: 600_000,
        careful: vec![quick(short), quick(long)],
        calm: 1_000 * CALM,
        away,
        stranger: rng.one_in(8).then(|| rng.range(1, 60)),
        careless,
        renewed: false,
        end,
    }
}

/// What the longest chain says of the entries of one party.
#[derive(Debug, Default)]
pub(super) struct Legs {
    pub(super) unlocked: usize,
    pub(super) reclaimed: usize,
    pub(super) open: usize,
}

impl Run {
    pub(super) fn legs(&self, role: Role) -> Legs {
        let mut world = self.world.borrow_mut();
        let account = world.party(role).account;
        let contract = &world.nom.longest().ledger.contract;
        let ended = contract.ended.values();
        let count = |wanted: End| {
            let own = ended.clone().filter(|(entry, _)| entry.creator == account);
            own.filter(|(_, end)| *end == wanted).count()
        };
        Legs {
            unlocked: count(End::Unlocked),
            reclaimed: count(End::Reclaimed),
            open: contract
                .entries
                .values()
                .filter(|entry| entry.creator == account)
                .count(),
        }
    }
}

/// What is wrong with how the run ended for a party, if anything is. One that
/// was away when it should not have been may have paid for nothing.
pub(super) fn wrong(run: &Run, role: Role) -> Option<String> {
    let careless = run.world.borrow().plan.careless[role as usize];
    if run.world.borrow().excused(role) {
        return None;
    }
    let (own, peer) = (run.legs(role), run.legs(role.peer()));
    let account = run.world.borrow_mut().party(role).account;
    let waiting = run
        .world
        .borrow()
        .nom
        .longest()
        .ledger
        .waiting_for(&account);
    let Some(summary) = run.processes[role as usize].finished else {
        return Some(format!("not done: own {own:?}, the peer's {peer:?}"));
    };
    let (ours, theirs) = match role {
        Role::Alice => (summary.long, summary.short),
        Role::Bob => (summary.short, summary.long),
    };
    let expected = match own {
        Legs { unlocked: 1, .. } => LegEnd::Redeemed,
        Legs { reclaimed: 1, .. } => LegEnd::Reclaimed,
        _ => LegEnd::NotFunded,
    };
    let (gives, gets) = match role {
        Role::Alice => ((ZNN, 100), (QSR, 70)),
        Role::Bob => ((QSR, 70), (ZNN, 100)),
    };
    let change = |token| run.world.borrow().nom.change(&account, token);
    let tokens = (change(gives.0), change(gets.0));
    let should = (
        -gives.1 * own.unlocked as i128,
        gets.1 * peer.unlocked as i128,
    );
    let what = if run.noted(role, unseen::NOTE) {
        "reads of an Unlock that it did not miss"
    } else if run.processes[role as usize].lost != (own.unlocked > peer.unlocked) {
        "is wrong about a loss"
    } else if own.unlocked + own.reclaimed + own.open > 1 {
        "locked funds twice"
    } else if own.unlocked > peer.unlocked && !careless {
        "paid and got nothing"
    } else if own.open > 0 {
        "left funds in the contract"
    } else if waiting > 0 {
        "left a payout"
    } else if ours != expected || (theirs == LegEnd::Redeemed) != (peer.unlocked == 1) {
        "tells it wrong"
    } else if tokens != should {
        "has other tokens than it should"
    } else if let Some(what) = run.processes[role as usize].not_final {
        what
    } else if run.world.borrow().late_unlock(role) > 0 && !careless {
        "had its Unlock confirmed late"
    } else if role == Role::Alice && run.world.borrow().shown_late {
        "showed `t` too late"
    } else {
        return None;
    };
    Some(format!(
        "{what}: own {own:?}, the peer's {peer:?}, {summary:?}, {waiting} waiting"
    ))
}

/// What a run was.
pub(super) struct Outcome {
    settled: bool,
    /// What went wrong, if anything did.
    pub(super) wrong: Option<String>,
    pub(super) story: Vec<String>,
    notes: Vec<String>,
}

impl Run {
    pub(super) fn outcome(&mut self, settled: bool, wrong: Option<String>) -> Outcome {
        let mut world = self.world.borrow_mut();
        let deepest = world.nom.deepest;
        if deepest > 0 {
            world.happened("a node gave momentums up");
        }
        if deepest == world.nom.longest_loser {
            world.happened("a node gave up as many as it ever should");
        }
        for (times, what) in [
            (
                world.nom.too_cheap,
                "a v1 node refused a block below the price",
            ),
            (world.nom.passed_on, "a v1 node passed a block on"),
            (world.nom.offered_again, "a v1 node offered a block again"),
            (world.nom.forgotten, "a v1 node forgot what waited for long"),
            (world.nom.pushed_out, "a v1 node's pool was full"),
        ] {
            if times > 0 {
                world.happened(what);
            }
        }
        let events = std::mem::take(&mut world.events);
        drop(world);
        let notes = self.processes.iter_mut();
        let notes = notes.flat_map(|process| std::mem::take(&mut process.notes));
        let notes = notes.chain(events);
        Outcome {
            settled,
            wrong,
            story: self.world.borrow_mut().story.take().unwrap_or_default(),
            notes: notes.collect(),
        }
    }
}

/// Run the swap of `seed`.
fn swap(seed: u64, story: bool) -> Outcome {
    swap_with(seed, story, |plan| plan)
}

/// The same with nodes of both kinds, or with go-zenon-v1 alone.
fn renewed_swap(seed: u64, story: bool) -> Outcome {
    swap_with(seed, story, |plan| Plan {
        renewed: true,
        ..plan
    })
}

/// The same with another plan.
pub(super) fn swap_with(seed: u64, story: bool, change: fn(Plan) -> Plan) -> Outcome {
    let mut run = Run::new(seed, story, |rng, keys| change(plan(rng, keys)));
    let confirmations = run.world.borrow().plan.terms.confirmations();
    run.go();
    let wrong = PARTIES
        .into_iter()
        .find_map(|role| wrong(&run, role).map(|wrong| format!("seed {seed}: {role:?} {wrong}")));
    let settled = PARTIES.into_iter().all(|role| run.legs(role).unlocked == 1);
    let deepest = run.world.borrow().nom.deepest as u64;
    assert!(
        deepest < confirmations,
        "seed {seed}: {deepest} momentums were given up"
    );
    run.outcome(settled, wrong)
}

/// A note without its numbers and hashes.
fn kind(note: &str) -> String {
    let words = note.split(' ').map(|word| match word {
        word if word.chars().any(|c| c.is_ascii_digit()) => "#",
        word => word,
    });
    words.collect::<Vec<_>>().join(" ")
}

/// A number from the environment.
pub(super) fn number(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |value| value.parse().unwrap())
}

/// Run `runs` swaps, or as many as the variable `name` says, from the seed
/// `PTLC_WORLD_FROM` on, on every core. None may end wrong for a party that
/// was there.
pub(super) fn sweep(swap: fn(u64, bool) -> Outcome, name: &str, runs: u64) {
    let from = number("PTLC_WORLD_FROM", 0);
    let runs = number(name, runs);
    let next = std::sync::atomic::AtomicU64::new(from);
    let done = std::sync::Mutex::new((0, Vec::new(), BTreeMap::<String, u64>::new()));
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                loop {
                    let seed = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if seed >= from + runs {
                        break;
                    }
                    let outcome = swap(seed, false);
                    let mut done = done.lock().unwrap();
                    done.0 += u64::from(outcome.settled);
                    done.1.extend(outcome.wrong);
                    let mut kinds: Vec<_> = outcome.notes.iter().map(|note| kind(note)).collect();
                    kinds.sort();
                    kinds.dedup();
                    for kind in kinds {
                        *done.2.entry(kind).or_default() += 1;
                    }
                }
            });
        }
    });
    let (settled, mut failed, notes) = done.into_inner().unwrap();
    failed.sort();
    // How many runs came to each of these: what the runs reach at all.
    for (note, runs) in notes {
        println!("{runs:6} {note}");
    }
    println!("{settled} of {runs} settled, {} failed", failed.len());
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// Two real engines swap tokens for tokens, through all that goes wrong.
/// `PTLC_WORLD_RUNS` says how many times.
#[test]
fn whole_swaps_keep_to_the_rules() {
    sweep(swap, "PTLC_WORLD_RUNS", 24);
}

/// Their nodes and the pillars are go-zenon-v1, or some of them are.
/// `PTLC_WORLD_NEW_RUNS` says how many times, for each of these tests.
#[test]
fn whole_swaps_on_new_nodes_keep_to_the_rules() {
    sweep(renewed_swap, "PTLC_WORLD_NEW_RUNS", 12);
}

/// The story of one run: `PTLC_WORLD_SEED=n`, and `PTLC_WORLD_RENEWED=1` for one
/// on new nodes.
#[test]
#[ignore = "prints one run"]
fn tell_one_swap() {
    let swap = [swap, renewed_swap][number("PTLC_WORLD_RENEWED", 0) as usize];
    let outcome = swap(number("PTLC_WORLD_SEED", 0), true);
    println!("{}\n{:?}", outcome.story.join("\n"), outcome.wrong);
}

/// A swap in which nothing goes wrong by itself, with nodes that are
/// connected to every pillar. Alice has this much fused plasma.
pub(super) fn quiet(confirmations: u64, alice_s: u64) -> Run {
    quiet_until(confirmations, alice_s, 0)
}

/// The same with entries that expire so many seconds later.
pub(super) fn quiet_until(confirmations: u64, alice_s: u64, later: i64) -> Run {
    Run::new(1, false, |rng, keys| {
        let mut agreement = agreement(rng, keys);
        agreement.confirmations = confirmations;
        agreement.short.expiry += later;
        agreement.long.expiry += later;
        Plan {
            end: agreement.long.expiry + 3_600,
            terms: Terms::V1a(agreement),
            depth: confirmations,
            bitcoin: None,
            pillars: 3,
            near: [3, 3],
            neighbors: false,
            further: [false; 2],
            lonely: None,
            no_trials: false,
            missed: NEVER,
            fused: [alice_s, 2_000],
            hashes: [20_000, 20_000],
            ahead: [0, 0],
            clocks: Vec::new(),
            poll: [2, 2],
            troubles: Vec::new(),
            patience: 0,
            careful: Vec::new(),
            calm: 0,
            away: [None, None],
            stranger: None,
            careless: [false; 2],
            renewed: false,
        }
    })
}

/// A reorganization can drop the receive of a payout as it can drop any block,
/// and nobody receives it again once the process has ended. So that stays
/// until the receive has the agreed confirmations, and six at least, also one that
/// has started since and finds the receive in a momentum.
#[test]
fn a_process_stays_until_its_payout_is_deep() {
    for (confirmations, restarts) in [(2, false), (7, false), (7, true)] {
        let mut run = quiet(confirmations, 2_000);
        let accounts = PARTIES.map(|role| run.world.borrow_mut().party(role).account);
        if restarts {
            let world = Rc::clone(&run.world);
            let received = |_: &Run| {
                let world = world.borrow();
                let ledger = &world.nom.longest().ledger;
                let in_a_momentum = |account| {
                    let chain = ledger.chain(account);
                    chain.last().is_some_and(|block| block.receives())
                };
                accounts.iter().all(in_a_momentum)
            };
            assert!(run.until(received));
            run.processes
                .iter_mut()
                .for_each(|process| process.runtime = None);
        }
        run.go();
        for role in PARTIES {
            assert_eq!(wrong(&run, role), None);
            let received = run
                .world
                .borrow()
                .nom
                .confirmed_at(&accounts[role as usize]);
            let deep = received + 10 * (confirmations.max(6) as i64 - 1);
            let done = run.processes[role as usize].finished_at / 1_000;
            assert!((deep..deep + 12).contains(&done), "{role:?}: {deep} {done}");
        }
    }
}

/// Bob funds, and never comes back. Alice's node has no pillar for a peer when
/// she unlocks, and has lost her Unlock when it finds one again. So nobody ever
/// takes Bob's entry out of the contract. Alice ends by herself, with her own
/// funds back.
#[test]
fn a_party_ends_although_nobody_takes_the_peer_s_entry() {
    let swaps: [fn() -> Run; 2] = [|| quiet(2, 2_000), || super::v1b::quiet(1)];
    for swap in swaps {
        let mut run = swap();
        let world = Rc::clone(&run.world);
        assert!(run.until(|run| run.noted(Role::Bob, "prepared CreateShort ")));
        // A trial would keep her from it.
        let alice = &mut run.processes[Role::Alice as usize].runtime;
        alice.as_mut().unwrap().way.assumed = true;
        let expiry = world.borrow().first_expiry();
        {
            let mut world = world.borrow_mut();
            let no_pillar = Fault::NoPillar(Role::Alice);
            world.plan.lonely = Some((world.now(), 1_000 * (expiry + 600), no_pillar));
        }
        assert!(run.until(|_| world.borrow().parties[Role::Alice as usize].exposed));
        run.processes[Role::Bob as usize].runtime = None;
        run.processes[Role::Bob as usize].next = 1_000 * (world.borrow().plan.end + 1);
        // Past the expiry she does not sign it again.
        assert!(run.until(|_| world.borrow().now() > 1_000 * (expiry + 12)));
        {
            let mut world = world.borrow_mut();
            let node = world.party(Role::Alice).node;
            world.nom.stop(node);
            world.pass(500);
            world.nom.start(node);
        }
        run.go();
        let summary = run.processes[Role::Alice as usize].finished.unwrap();
        assert_eq!(
            (summary.long, summary.short),
            (LegEnd::Reclaimed, LegEnd::LeftOpen)
        );
        assert!(run.noted(Role::Alice, "no momentum took our Unlock of "));
        assert_eq!(run.legs(Role::Bob).open, 1);
    }
}

/// A quiet swap until Alice's receive of her payout is out, and her node and
/// account.
fn alice_receives(fused: u64) -> (Run, usize, Address) {
    let mut run = quiet(2, fused);
    assert!(run.until(|run| run.noted(Role::Alice, "receiving payout")));
    // On its way to the pillars, and there.
    run.world.borrow_mut().pass(500);
    let (node, account) = {
        let mut world = run.world.borrow_mut();
        let alice = world.party(Role::Alice);
        (alice.node, alice.account)
    };
    (run, node, account)
}

/// Others fill the pools of the pillars again and again, for as long as the swap
/// takes, and what comes in is gone there after some seconds. A block gets
/// through if it comes shortly before a momentum is due. Most often the parties'
/// own nodes still have it: they are the original ones. Once they are of the new
/// kind too, and forget it as well. Then others also keep the prices above the
/// least, so that an Unlock takes proof of work. And then each message takes longer
/// than a second as well, so that the party learns late when a momentum has come.
#[test]
fn a_swap_gets_through_pools_that_are_always_full() {
    let (quick, slow) = ((20, 400), (500, 1_500));
    for (within, others, fused, all, latency) in [
        (3_000, 0, 2_000, false, quick),
        (5_000, 0, 2_000, false, quick),
        (3_000, 0, 2_000, true, quick),
        (4_000, 1_080, 2_000, false, quick),
        (4_000, 1_080, 100, false, quick),
        (4_000, 1_080, 2_000, false, slow),
        (4_000, 1_080, 100, false, slow),
    ] {
        let mut run = quiet(2, fused);
        {
            let mut world = run.world.borrow_mut();
            let (pillars, nodes) = (world.plan.pillars, world.plan.pillars + PARTIES.len());
            let new = if all { nodes } else { pillars };
            (0..new).for_each(|node| world.nom.renew(node));
            world.nom.latency = latency;
            world.nom.fill_pools(Some(within));
            world.nom.traffic = nom::Traffic {
                fused: others,
                work: others,
                pays: 1_000,
            };
        }
        run.go();
        let case = format!("{within} {others} {fused} {all} {latency:?}");
        assert_eq!(
            PARTIES.map(|role| wrong(&run, role)),
            [None, None],
            "{case}"
        );
        let end = |process: &Process| process.finished.map(|end| (end.long, end.short));
        let both = Some((LegEnd::Redeemed, LegEnd::Redeemed));
        assert_eq!(
            [0, 1].map(|index| end(&run.processes[index])),
            [both; 2],
            "{case}"
        );
        assert!(run.world.borrow().nom.pushed_out > 0);
    }
}

/// No pillar gets what Alice sends, her Unlock or the receive of its payout, and she signs
/// it again and again. The first time, that goes out at once. Each further one goes out
/// in her last round before another moment: 8, 6 and 4 seconds after a momentum was due,
/// and then 8 again. So she has to count them.
#[test]
fn each_further_block_goes_out_at_another_moment() {
    // She looks every two seconds, and her round takes some time.
    let rounds = [0..=3_600, 5_700..=9_400, 3_700..=7_400, 1_700..=5_400];
    for what in ["prepared UnlockShort ", "receiving payout"] {
        let mut run = quiet(2, 2_000);
        assert!(run.until(|run| run.noted(Role::Alice, what)));
        let (node, account) = {
            let mut world = run.world.borrow_mut();
            world.pass(500);
            let alice = world.party(Role::Alice);
            let (node, account) = (alice.node, alice.account);
            // She follows the chain all the same: a node that is no pillar is a peer
            // of hers, and does not pass her blocks on.
            (0..world.plan.pillars).for_each(|pillar| world.nom.disconnect(node, pillar));
            world.nom.forget_elsewhere(node, &account, 0);
            (node, account)
        };
        let world = Rc::clone(&run.world);
        let mut moments = Vec::new();
        for turn in [0, 1, 2, 3, 1, 2, 3] {
            let paid = world.borrow().nom.paid(node, &account);
            assert!(run.until(|_| world.borrow().nom.paid(node, &account) != paid));
            moments.push(world.borrow().now() % nom::SLOT);
            let last = moments.last().unwrap();
            assert!(rounds[turn].contains(last), "{what} {turn}: {moments:?}");
        }
    }
}

/// Bob never funds, and Alice takes her entry back. A branch can still take the receive of
/// that away while only a few momentums are on top of it, and nobody receives it again
/// once the process is gone. So she stays until it has six confirmations, or as many as
/// agreed if that is more.
#[test]
fn what_a_reclaim_pays_back_is_deep_before_the_end() {
    for confirmations in [2, 5, 8] {
        let mut run = quiet(confirmations, 2_000);
        assert!(run.until(|run| run.noted(Role::Alice, "CreateLong confirmed")));
        run.processes[Role::Bob as usize].next = i64::MAX;
        assert!(run.until(|run| run.processes[Role::Alice as usize].finished.is_some()));
        let mut world = run.world.borrow_mut();
        let alice = world.party(Role::Alice).account;
        let last = world.nom.longest().ledger.chain(&alice).last().cloned();
        assert!(last.unwrap().receives());
        let depth = (world.nom.longest().time - world.nom.confirmed_at(&alice)) / 10 + 1;
        let least = confirmations.max(6) as i64;
        assert!(
            (least..least + 3).contains(&depth),
            "{confirmations}: {depth}"
        );
    }
}

/// After a branch has lost, a receive can wait in the party's own node alone.
/// No other node has it, and this one does not offer it to them again. The
/// party signs another one, which pays only a little more. While none of them
/// gets to a pillar, each waits longer. The next one goes to all peers, and gets
/// into a momentum.
#[test]
fn a_receive_that_no_other_node_has_is_signed_again() {
    let (mut run, node, account) = alice_receives(2_000);
    let mut paid = run.world.borrow().nom.paid(node, &account);
    assert_eq!(paid, [42]);
    let pillars = run.world.borrow().plan.pillars;
    {
        // She follows the chain all the same: a node that is no pillar is a peer
        // of hers, and does not pass her blocks on.
        let nom = &mut run.world.borrow_mut().nom;
        nom.forget_elsewhere(node, &account, 0);
        (0..pillars).for_each(|pillar| nom.disconnect(node, pillar));
    }
    let (mut waits, mut height) = (Vec::new(), run.world.borrow().nom.longest().height);
    while waits.len() < 5 {
        let last = *paid.last().unwrap();
        let world = Rc::clone(&run.world);
        let again = |_: &Run| world.borrow().nom.paid(node, &account) != [last];
        assert!(run.until(again));
        paid.extend(run.world.borrow().nom.paid(node, &account));
        let now = run.world.borrow().nom.longest().height;
        waits.push(now - std::mem::replace(&mut height, now));
    }
    assert_eq!(
        (waits, paid),
        (vec![3, 3, 3, 6, 12], vec![42, 43, 44, 45, 46, 47])
    );
    // A new peer gets all that waits, and loses it again.
    (0..pillars).for_each(|pillar| run.world.borrow_mut().nom.connect(node, pillar));
    run.world.borrow_mut().pass(500);
    run.world
        .borrow_mut()
        .nom
        .forget_elsewhere(node, &account, 0);
    run.go();
    assert_eq!(wrong(&run, Role::Alice), None);
}

/// Full momentums pass a receive over as any other block. The next one pays
/// twice as much, for which it has the plasma of the first.
#[test]
fn a_receive_that_full_momentums_pass_over_pays_twice_as_much() {
    let (mut run, node, account) = alice_receives(90);
    run.world.borrow_mut().nom.traffic = nom::Traffic {
        fused: 4_200,
        work: 0,
        pays: 3_000,
    };
    let world = Rc::clone(&run.world);
    assert!(run.until(|_| world.borrow().nom.paid(node, &account) == [84]));
    run.go();
    assert_eq!(wrong(&run, Role::Alice), None);
}

/// A node that refuses the next receive is asked no more often than if it had
/// taken it. Each could take a search for proof of work.
#[test]
fn a_receive_that_the_node_refuses_waits_too() {
    let (mut run, node, account) = alice_receives(2_000);
    let height = {
        let mut world = run.world.borrow_mut();
        world.nom.forget_elsewhere(node, &account, 0);
        world.nom.no_loose = Some(node);
        world.nom.longest().height
    };
    let world = Rc::clone(&run.world);
    assert!(run.until(|_| world.borrow().nom.longest().height == height + 16));
    assert_eq!(world.borrow().nom.refused, 4);
    world.borrow_mut().nom.no_loose = None;
    run.go();
    assert_eq!(wrong(&run, Role::Alice), None);
}

/// A branch that loses can take Alice's Unlock with it, and the receive that is
/// built on it. The Unlock goes out again in her next round. It does not wait
/// until the process gives the receive up, which takes three, whether or not
/// that has seen it in a momentum.
#[test]
fn an_unlock_does_not_wait_for_a_receive_that_was_dropped_with_it() {
    for sees_it in [true, false] {
        drop_the_unlock_and_the_receive(sees_it);
    }
}

fn drop_the_unlock_and_the_receive(sees_it: bool) {
    let mut run = quiet(7, 2_000);
    let (node, account) = {
        let mut world = run.world.borrow_mut();
        let alice = world.party(Role::Alice);
        (alice.node, alice.account)
    };
    let world = Rc::clone(&run.world);
    let received = |_: &Run| world.borrow().nom.longest().ledger.chain(&account).len() == 3;
    assert!(run.until(|run| run.noted(Role::Alice, "receiving payout")));
    while !received(&run) {
        run.world.borrow_mut().pass(500);
    }
    if sees_it {
        // She sees that a momentum has her receive.
        run.turn(Role::Alice);
    }
    let alice = run.processes[0].runtime.as_ref().unwrap();
    assert_eq!(alice.receiving.is_none(), sees_it);
    let lost = {
        let mut world = run.world.borrow_mut();
        world.nom.lose(&account, 2);
        world.pass(1_000);
        assert_eq!(world.nom.blocks(node, &account), 1);
        world.now()
    };
    assert!(run.until(|_| world.borrow().nom.blocks(node, &account) == 2));
    let took = world.borrow().now() - lost;
    assert!(took < 5_000, "{took}");
    run.turn(Role::Alice);
    // A momentum had taken the one before.
    assert!(!run.noted(Role::Alice, "no momentum has taken UnlockShort yet"));
    run.go();
    assert_eq!(wrong(&run, Role::Alice), None);
}

/// A quiet swap in which Alice sends no Unlock of her own once she wants to,
/// and what someone else has to call the contract with to unlock Bob's entry
/// for her.
fn unlocked_by_someone_else(confirmations: u64) -> (Run, Vec<u8>) {
    let mut run = quiet(confirmations, 2_000);
    assert!(run.until(|run| run.processes[0].runtime.is_some()));
    let withheld = Intent::UnlockShort;
    run.processes[0]
        .runtime
        .as_mut()
        .unwrap()
        .withhold(withheld);
    let unlock = |run: &Run| {
        let actions = run.processes[0].runtime.as_ref()?.session().actions();
        actions.into_iter().find_map(|action| match action {
            Action::Publish(publish) => (publish.intent() == withheld).then_some(publish),
            _ => None,
        })
    };
    assert!(run.until(|run| unlock(run).is_some()));
    let publish = unlock(&run).unwrap();
    let alice = run.processes[0].runtime.as_ref().unwrap();
    let (_, _, data) = alice.nom_call(publish).unwrap();
    let call = abi::decode_unlock(&data).unwrap();
    let to = run.world.borrow_mut().party(Role::Alice).account;
    let data = abi::proxy_unlock(&call.id, &to, PointType::Bip340, &call.witness).unwrap();
    (run, data)
}

/// Someone else unlocks Bob's entry with Alice's witness, before she has sent
/// it. The contract pays her all the same. That is no payout of a send of
/// hers, and she stays until its receive is deep, too.
#[test]
fn a_payout_that_someone_else_got_for_her_is_received() {
    let (mut run, data) = unlocked_by_someone_else(5);
    run.world.borrow_mut().nom.stranger_calls(data);
    run.go();
    for role in PARTIES {
        assert_eq!(run.legs(role).unlocked, 1);
        let account = run.world.borrow_mut().party(role).account;
        assert_eq!(
            run.world
                .borrow()
                .nom
                .longest()
                .ledger
                .waiting_for(&account),
            0
        );
        let received = run.world.borrow().nom.confirmed_at(&account);
        let done = run.processes[role as usize].finished_at / 1_000;
        assert!((received + 40..received + 52).contains(&done), "{role:?}");
    }
}

/// Bob reclaims his entry although a momentum from just before its expiry has
/// an Unlock of it, since that one is not deep yet. It stands. His Reclaim, for
/// which nobody bids any more, waits in his own node alone, and the receive of
/// his payout is built on it. So the receive takes its place.
#[test]
fn a_receive_does_not_wait_for_a_reclaim_that_nobody_wants() {
    let (mut run, data) = unlocked_by_someone_else(4);
    let expiry = {
        let world = run.world.borrow();
        let Terms::V1a(agreement) = &world.plan.terms else {
            unreachable!()
        };
        agreement.short.expiry
    };
    run.processes[1].next = 1_000 * (expiry + 21);
    let world = Rc::clone(&run.world);
    let last = 1_000 * ((expiry - 1) / 10 * 10);
    let wait = last - 2_000 - world.borrow().now();
    assert!(wait > 0);
    world.borrow_mut().pass(wait);
    world.borrow_mut().nom.stranger_calls(data);
    assert!(run.until(|run| run.noted(Role::Bob, "prepared ReclaimShort")));
    assert!(run.noted(Role::Bob, "prepared UnlockLong"));
    let (node, account) = {
        let mut world = world.borrow_mut();
        let bob = world.party(Role::Bob);
        (bob.node, bob.account)
    };
    let in_the_chain = || {
        let world = world.borrow();
        world.nom.longest().ledger.chain(&account).len()
    };
    // The other nodes lose the Reclaim, and each block in its place.
    assert!(run.until(|run| {
        let lowest = 2 - in_the_chain();
        let mut world = world.borrow_mut();
        world.pass(200);
        world.nom.forget_elsewhere(node, &account, lowest);
        run.noted(Role::Bob, "the contract did not execute ReclaimShort")
    }));
    assert_eq!(in_the_chain(), 2);
    let start = world.borrow().now();
    assert!(run.until(|run| run.processes[1].finished.is_some()));
    let took = world.borrow().now() - start;
    assert!(took < 300_000, "{took}");
    // His Create, his Unlock and the receive.
    assert_eq!(in_the_chain(), 3);
    assert_eq!(world.borrow().nom.longest().ledger.waiting_for(&account), 0);
}
