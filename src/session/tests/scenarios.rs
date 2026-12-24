//! Both roles against the in-memory NoM model: settlement, timeouts, the
//! timing rules and a crash after every journaled event.

use std::collections::BTreeMap;

use super::{
    sim::{Offline, Outcome, Reorgs, Rng, STEP, Sim},
    *,
};
use crate::session::{
    Action, LegEnd, Publish, Summary, Watch,
    message::{AbortReason, Body},
};

const START: i64 = 40_000;
const UNTIL: i64 = E_LONG + 1_000;

fn done(long: LegEnd, short: LegEnd) -> Summary {
    Summary {
        long,
        short,
        done: true,
    }
}

fn unlocks_on_chain(sim: &Sim) -> usize {
    sim.chain.unlocks(&short_entry(sim)).len()
}

fn short_entry(sim: &Sim) -> Hash {
    sim.chain
        .blocks
        .list
        .iter()
        .find(|send| send.sender == BOB_ACCOUNT)
        .map(|send| send.hash)
        .unwrap_or_default()
}

#[test]
fn both_parties_settle() {
    let mut sim = Sim::new(START);
    sim.run(UNTIL);
    assert!(sim.done());
    assert!(sim.now < START + 600, "settlement took until {}", sim.now);
    let settled = done(LegEnd::Redeemed, LegEnd::Redeemed);
    assert_eq!(sim.summary(Role::Alice), settled);
    assert_eq!(sim.summary(Role::Bob), settled);
    assert!(sim.chain.entries.is_empty());
    assert_eq!(unlocks_on_chain(&sim), 1);
}

/// Bob's funding deadline in the fixture agreement, computed once. The
/// `offline` hooks run on every simulated round, and building the fixture
/// derives its keys each time.
fn bob_fund_deadline() -> i64 {
    static DEADLINE: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    *DEADLINE.get_or_init(|| agreement().bob_fund_deadline())
}

/// Bob's runtime stops whenever it would fund, until his deadline passed.
fn bob_never_funds(sim: &mut Sim) {
    sim.bob.offline = |actions, now| {
        now < bob_fund_deadline()
            && actions.contains(&Action::Publish(Publish::Create { leg: LegId::Short }))
    };
}

#[test]
fn alice_reclaims_when_bob_never_funds() {
    let mut sim = Sim::new(START);
    bob_never_funds(&mut sim);
    sim.run(UNTIL);
    assert!(sim.done());
    assert_eq!(
        sim.summary(Role::Alice),
        done(LegEnd::Reclaimed, LegEnd::NotFunded)
    );
    assert_eq!(
        sim.summary(Role::Bob),
        done(LegEnd::LeftOpen, LegEnd::NotFunded)
    );
    assert!(sim.chain.entries.is_empty());
    assert!(sim.now >= agreement().reclaim_from(LegId::Long));
}

#[test]
fn both_reclaim_when_alice_never_unlocks() {
    let mut sim = Sim::new(START);
    sim.alice.offline = |actions, now| {
        now < E_LONG
            && actions
                .iter()
                .any(|action| matches!(action, Action::Publish(Publish::Unlock { .. })))
    };
    sim.run(UNTIL);
    assert!(sim.done());
    assert_eq!(
        sim.summary(Role::Alice),
        done(LegEnd::Reclaimed, LegEnd::LeftOpen)
    );
    assert_eq!(
        sim.summary(Role::Bob),
        done(LegEnd::LeftOpen, LegEnd::Reclaimed)
    );
    assert!(sim.chain.entries.is_empty());
    assert_eq!(unlocks_on_chain(&sim), 0);
}

/// A peer who is gone for good takes nothing back. The party whose Unlock no
/// momentum took still ends: with its own funds back, or, when it is Bob,
/// with a loss that no waiting makes good.
#[test]
fn a_party_does_not_wait_for_ever_for_a_peer_who_is_gone() {
    let gone = |actions: &[Action], _: i64| {
        let reclaims = |action: &Action| matches!(action, Action::Publish(Publish::Reclaim { .. }));
        actions.iter().any(reclaims)
    };
    let mut sim = Sim::new(START);
    sim.chain.drop_unlocks_by = Some(ALICE_ACCOUNT);
    sim.bob.offline = |actions, _| {
        let used = |action: &Action| matches!(action, Action::Watch(Watch::Unlocks { .. }));
        actions.iter().any(used)
    };
    sim.run(UNTIL);
    assert!(!sim.done());
    assert_eq!(
        sim.summary(Role::Alice),
        done(LegEnd::Reclaimed, LegEnd::LeftOpen)
    );
    assert_eq!(sim.chain.entries.len(), 1);

    let mut sim = Sim::new(START);
    sim.chain.drop_unlocks_by = Some(BOB_ACCOUNT);
    sim.alice.offline = gone;
    sim.run(UNTIL);
    assert!(!sim.done());
    assert_eq!(
        sim.summary(Role::Bob),
        done(LegEnd::LeftOpen, LegEnd::Redeemed)
    );
    assert_eq!(sim.chain.entries.len(), 1);
}

/// The node holds Alice's Unlock but never confirms it. Bob learns `t` from
/// the unconfirmed send and unlocks the long leg. The dropped Unlock does not
/// keep him from reclaiming the short leg past its expiry. Alice revealed `t`
/// without being paid: the agreement assumes a send is confirmed within
/// `confirm`, and this run breaks that assumption.
#[test]
fn bob_reclaims_after_the_node_drops_alices_unlock() {
    let mut sim = Sim::new(START);
    sim.chain.drop_unlocks_by = Some(ALICE_ACCOUNT);
    sim.run(UNTIL);
    assert!(sim.done(), "unfinished at {}", sim.now);
    assert!(sim.chain.entries.is_empty());
    assert_eq!(unlocks_on_chain(&sim), 1);
    assert_eq!(
        leg_outcome(&sim, ALICE_ACCOUNT),
        Some(Outcome::Unlocked),
        "Bob unlocks the long leg"
    );
    assert_eq!(leg_outcome(&sim, BOB_ACCOUNT), Some(Outcome::Reclaimed));
    assert_eq!(
        sim.summary(Role::Bob),
        done(LegEnd::Redeemed, LegEnd::Reclaimed)
    );
    assert_eq!(
        sim.summary(Role::Alice),
        done(LegEnd::Redeemed, LegEnd::Reclaimed)
    );
}

/// Alice's unlock deadline in the fixture agreement, computed once, as
/// [`bob_fund_deadline`].
fn alice_unlock_deadline() -> i64 {
    static DEADLINE: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    *DEADLINE.get_or_init(|| agreement().alice_unlock_deadline())
}

/// Alice publishes her Unlock in one of the last rounds before her deadline.
/// Bob reads `t` in it, and a reorganization shallower than the agreement's
/// confirmations drops it, mostly after the deadline. Her node had taken it,
/// so `t` is out: she signs another one, and both legs settle. She does the
/// same after a crash before she journaled that the node took it: the
/// restarted process finds the Unlock on the node, or it finds that Bob used
/// `t`. And she does it after a time away, if she is back early enough for
/// it to be confirmed before the expiry.
#[test]
fn a_dropped_unlock_goes_out_again_past_alice_s_deadline() {
    let timing = agreement().timing;
    let away = alice_away(E_SHORT, timing.confirm, timing.skew);
    let mut dropped = 0;
    for (offline, then, seed) in dropped_unlock_runs(LATE_UNLOCKS) {
        let crash = then == Then::Crashes;
        let mut sim = Sim::new(START);
        sim.alice.offline = offline;
        sim.alice.crash_unrecorded = crash;
        sim.alice.pause = (then == Then::Leaves).then_some(away);
        sim.chain.blocks.reorgs = Some(Reorgs {
            rng: Rng::new(seed),
            one_in: 1,
            after: (1, 30),
        });
        sim.run(UNTIL);
        let context = format!("seed {seed}, then {then:?}");
        assert!(sim.done(), "{context}: unfinished at {}", sim.now);
        assert!(sim.chain.entries.is_empty(), "{context}");
        assert_eq!(
            [ALICE_ACCOUNT, BOB_ACCOUNT].map(|creator| leg_outcome(&sim, creator)),
            [Some(Outcome::Unlocked); 2],
            "{context}: long and short"
        );
        let settled = done(LegEnd::Redeemed, LegEnd::Redeemed);
        assert_eq!(sim.summary(Role::Alice), settled, "{context}");
        assert_eq!(sim.summary(Role::Bob), settled, "{context}");
        assert_eq!(sim.alice.restarts, usize::from(crash), "{context}");
        dropped += usize::from(sim.chain.dropped_past(alice_unlock_deadline()));
    }
    assert!(
        dropped >= 18,
        "{dropped} reorganizations after the deadline"
    );
}

/// Alice waits with her Unlock until 30, 20 or 10 seconds before her
/// deadline.
const LATE_UNLOCKS: [Offline; 3] = [
    |actions, now| unlocks(actions) && now < alice_unlock_deadline() - 30,
    |actions, now| unlocks(actions) && now < alice_unlock_deadline() - 20,
    |actions, now| unlocks(actions) && now < alice_unlock_deadline() - 10,
];

pub(super) fn unlocks(actions: &[Action]) -> bool {
    actions
        .iter()
        .any(|action| matches!(action, Action::Publish(Publish::Unlock { .. })))
}

/// What Alice does right after she published her Unlock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Then {
    Stays,
    Crashes,
    /// She is away from her deadline on, as [`alice_away`] says.
    Leaves,
}

/// How long Alice waits with her Unlock, what she does then, and a seed.
pub(super) fn dropped_unlock_runs(late: [Offline; 3]) -> Vec<(Offline, Then, u64)> {
    let mut runs = Vec::new();
    for offline in late {
        for then in [Then::Stays, Then::Crashes, Then::Leaves] {
            runs.extend((1..=12).map(|seed| (offline, then, seed)));
        }
    }
    runs
}

/// From Alice's unlock deadline until the last round in which an Unlock she
/// publishes is confirmed before the `expiry`.
pub(super) fn alice_away(expiry: i64, confirm: u64, skew: u64) -> (i64, i64) {
    let [confirm, skew] = [confirm, skew].map(|time| i64::try_from(time).unwrap());
    (expiry - confirm - skew, expiry - confirm - STEP)
}

#[test]
fn alice_does_not_unlock_after_her_deadline() {
    let mut sim = Sim::new(START);
    // Bob's pre-signature reaches Alice only after her unlock deadline.
    sim.alice.hold = |body| {
        if matches!(body, Body::ShortFunded { .. }) {
            agreement().alice_unlock_deadline() - START
        } else {
            0
        }
    };
    sim.run(UNTIL);
    assert!(sim.done());
    assert_eq!(unlocks_on_chain(&sim), 0);
    assert_eq!(
        sim.summary(Role::Alice),
        done(LegEnd::Reclaimed, LegEnd::NotFunded)
    );
    assert_eq!(
        sim.summary(Role::Bob),
        done(LegEnd::LeftOpen, LegEnd::Reclaimed)
    );
    assert!(sim.chain.entries.is_empty());
}

#[test]
fn bob_does_not_fund_after_his_deadline() {
    let mut sim = Sim::new(START);
    sim.bob.hold = |body| {
        if matches!(body, Body::LongFunded { .. }) {
            agreement().bob_fund_deadline() - START
        } else {
            0
        }
    };
    sim.run(UNTIL);
    assert!(sim.done());
    assert!(
        !sim.chain
            .blocks
            .list
            .iter()
            .any(|send| send.sender == BOB_ACCOUNT)
    );
    assert_eq!(
        sim.summary(Role::Alice),
        done(LegEnd::Reclaimed, LegEnd::NotFunded)
    );
    assert!(sim.chain.entries.is_empty());
}

#[test]
fn alice_stops_when_bob_declines() {
    let mut sim = Sim::new(START);
    sim.run(START);
    let decline = Body::Abort {
        reason: AbortReason::Declined,
    };
    let journal = sim.alice.journal.as_mut().unwrap();
    assert!(
        journal
            .record(&crate::session::Event::Received { body: decline }, START)
            .unwrap()
    );
    let alice = sim.alice.session();
    assert_eq!(alice.actions(), []);
    assert_eq!(alice.summary(), done(LegEnd::NotFunded, LegEnd::NotFunded));
}

#[test]
fn a_runtime_that_funds_the_wrong_entry_never_offers_it() {
    let mut sim = Sim::new(START);
    sim.chain.tamper = Some(|entry| {
        if entry.creator == BOB_ACCOUNT {
            entry.amount[31] ^= 1;
        }
    });
    sim.run(UNTIL);
    assert!(sim.done());
    assert_eq!(unlocks_on_chain(&sim), 0);
    assert_eq!(
        sim.summary(Role::Bob),
        done(LegEnd::LeftOpen, LegEnd::Reclaimed)
    );
    assert_eq!(
        sim.summary(Role::Alice),
        done(LegEnd::Reclaimed, LegEnd::NotFunded)
    );
    assert!(sim.chain.entries.is_empty());
}

/// Crash each runtime right after each of its journaled events, before it
/// acts on it, and restart it in the next round. Every run must replay the
/// journal to the state it crashed in and end as the uninterrupted run did.
fn crash_everywhere(configure: fn(&mut Sim)) {
    let mut baseline = Sim::new(START);
    configure(&mut baseline);
    baseline.run(UNTIL);
    assert!(baseline.done());
    let expected = (baseline.summary(Role::Alice), baseline.summary(Role::Bob));
    let entries = baseline.chain.entries.len();
    for role in [Role::Alice, Role::Bob] {
        let records = baseline.runtime(role).records;
        assert!(records > 5, "{role:?} journaled {records} events");
        for crash_at in 1..=records {
            let mut sim = Sim::new(START);
            configure(&mut sim);
            sim.runtime(role).crash_at = Some(crash_at);
            sim.run(UNTIL);
            assert_eq!(
                sim.runtime(role).restarts,
                1,
                "{role:?} crash after event {crash_at}"
            );
            assert!(sim.done(), "{role:?} crash after event {crash_at}");
            assert_eq!(
                (sim.summary(Role::Alice), sim.summary(Role::Bob)),
                expected,
                "{role:?} crash after event {crash_at}"
            );
            assert_eq!(sim.chain.entries.len(), entries);
        }
    }
}

#[test]
fn every_crash_point_still_settles() {
    crash_everywhere(|_| {});
}

/// Bob never funds, and Alice reclaims (`alice_reclaims_when_bob_never_funds`).
#[test]
fn every_crash_point_still_reclaims_when_bob_never_funds() {
    crash_everywhere(bob_never_funds);
}

#[test]
fn every_crash_point_still_refunds() {
    crash_everywhere(|sim| {
        sim.alice.offline = |actions, now| {
            now < E_LONG
                && actions
                    .iter()
                    .any(|action| matches!(action, Action::Publish(Publish::Unlock { .. })))
        };
    });
}

/// How a leg ended on the model chain.
fn leg_outcome(sim: &Sim, funder: Address) -> Option<Outcome> {
    let create = sim.chain.blocks.list.iter().find(|send| {
        send.sender == funder && sim.chain.outcomes.contains_key(&send.hash)
            || send.sender == funder && sim.chain.entries.contains_key(&send.hash)
    })?;
    sim.chain.outcomes.get(&create.hash).copied()
}

/// Random schedules within the agreement's timing assumptions. Each run
/// draws:
/// - a start time up to the short leg's last minutes;
/// - a confirmation delay for every send, up to `confirm`;
/// - a delay for every message, up to a bound drawn from 5 s to 3,000 s,
///   which is long enough to miss any funding deadline;
/// - for each party, possibly a pause: either up to 3,000 s anywhere, or one
///   that ends around Alice's unlock deadline or Bob's funding deadline, so
///   the delayed action races the expiry;
/// - for each party, possibly a crash after one of its first journal writes;
/// - in half of the runs, a reorganization for every other block, which drops
///   it up to 30 s after its publication, as [`Reorgs`] says. An Unlock whose
///   sender is away is dropped only if the sender is back in time to sign
///   another one;
/// - in half of those, an Alice who waits with her Unlock until just before
///   her deadline, so that some are dropped past it.
///
/// Every run must finish with nothing left in the contract. A leg must be
/// unlocked exactly when the other one is: neither party may pay without
/// being paid. `PTLC_SIM_RUNS` sets the number of runs.
#[test]
fn random_schedules_keep_the_swap_atomic() {
    let runs: u64 = std::env::var("PTLC_SIM_RUNS")
        .ok()
        .and_then(|runs| runs.parse().ok())
        .unwrap_or(60);
    let confirm = i64::try_from(agreement().timing.confirm).unwrap();
    let mut seen: BTreeMap<String, u64> = BTreeMap::new();
    let mut dropped = 0;
    let mut announced = 0;
    for seed in 1..=runs {
        let mut rng = Rng::new(seed);
        let start = rng.range(START, E_SHORT - 400);
        let mut sim = Sim::new(start);
        sim.chain.blocks.delay = (Rng::new(seed ^ 0xc0f1), 1, confirm);
        let most = [5, 60, 600, 3_000][usize::try_from(rng.range(0, 3)).unwrap()];
        sim.random_message_delay = Some((Rng::new(seed ^ 0xde1a), most));
        let terms = agreement();
        for (role, edge) in [
            (Role::Alice, terms.alice_unlock_deadline()),
            (Role::Bob, terms.bob_fund_deadline()),
        ] {
            if rng.one_in(2) {
                let from = rng.range(start, E_LONG);
                sim.runtime(role).pause = Some((from, from + rng.range(0, 3_000)));
            } else if rng.one_in(2) {
                // The pause ends just around the deadline that matters most
                // to this party, so its delayed action races the expiry.
                let to = edge + rng.range(-120, 30);
                sim.runtime(role).pause = Some((rng.range(start, to.max(start)), to));
            }
            if rng.one_in(3) {
                sim.runtime(role).crash_at = Some(usize::try_from(rng.range(1, 16)).unwrap());
            }
        }
        if rng.one_in(2) {
            sim.chain.blocks.reorgs = Some(Reorgs {
                rng: Rng::new(seed ^ 0x4e0f),
                one_in: 2,
                after: (1, 30),
            });
            if rng.one_in(2) {
                sim.alice.offline = LATE_UNLOCKS[usize::try_from(rng.range(0, 2)).unwrap()];
            }
        }
        sim.run(E_LONG + 5_000);

        let context = format!(
            "seed {seed}: start {start}, messages up to {most} s, pauses {:?} {:?}, crashes {:?} \
             {:?}, reorganizations {}",
            sim.alice.pause,
            sim.bob.pause,
            sim.alice.crash_at,
            sim.bob.crash_at,
            sim.chain.blocks.reorgs.is_some()
        );
        // Alice may start too late to fund. Then she sends no Offer, and Bob
        // has no session to start.
        let never_offered = !sim.bob.started
            && sim.alice.session().summary() == done(LegEnd::NotFunded, LegEnd::NotFunded);
        if !sim.done() && !never_offered {
            let state = |runtime: &super::sim::Runtime| match &runtime.journal {
                Some(journal) => format!(
                    "{:?} actions {:?}",
                    journal.session().summary(),
                    journal.session().actions()
                ),
                None => format!(
                    "not running: records {}, restarts {}, crashed in {:?}",
                    runtime.records,
                    runtime.restarts,
                    runtime
                        .crashed_state
                        .as_ref()
                        .map(|session| session.summary())
                ),
            };
            panic!(
                "{context}: unfinished at {}\nalice: {}\nbob: {}\nentries {:?}\noutcomes {:?}\nsends {:?}",
                sim.now,
                state(&sim.alice),
                state(&sim.bob),
                sim.chain.entries.keys().map(|id| id[0]).collect::<Vec<_>>(),
                sim.chain.outcomes,
                sim.chain
                    .blocks
                    .list
                    .iter()
                    .map(|send| (send.sender[0], send.confirmed))
                    .collect::<Vec<_>>()
            );
        }
        assert!(
            sim.chain.entries.is_empty(),
            "{context}: funds left in the contract"
        );
        let long = leg_outcome(&sim, ALICE_ACCOUNT);
        let short = leg_outcome(&sim, BOB_ACCOUNT);
        assert_eq!(
            long == Some(Outcome::Unlocked),
            short == Some(Outcome::Unlocked),
            "{context}: long {long:?}, short {short:?}"
        );
        *seen.entry(format!("{long:?}/{short:?}")).or_default() += 1;
        dropped += usize::from(sim.chain.dropped_past(alice_unlock_deadline()));
        announced += sim.alice.told.announced + sim.bob.told.announced;
    }
    eprintln!("random schedule outcomes (long/short): {seen:?}, {dropped} Unlocks dropped late");
    // The schedules reach both settlement and refunds.
    let settled = seen
        .get("Some(Unlocked)/Some(Unlocked)")
        .copied()
        .unwrap_or(0);
    let refunded: u64 = seen
        .iter()
        .filter(|(ends, _)| !ends.contains("Unlocked"))
        .map(|(_, count)| count)
        .sum();
    assert!(settled > 0 && refunded > 0, "outcomes {seen:?}");
    assert!(dropped > 0, "no Unlock was dropped past the deadline");
    assert!(announced > 0, "no status told when a Reclaim would come");
}
