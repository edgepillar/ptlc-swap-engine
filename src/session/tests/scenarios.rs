//! Both roles against the in-memory NoM model: settlement, timeouts, the
//! timing rules and a crash after every journaled event.

use super::{sim::Sim, *};
use crate::session::{
    Action, LegEnd, Publish, Summary,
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
        .sends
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

#[test]
fn alice_reclaims_when_bob_never_funds() {
    let mut sim = Sim::new(START);
    // Bob's runtime stops whenever it would fund, until his deadline passed.
    sim.bob.offline = |actions, now| {
        now < agreement().bob_fund_deadline()
            && actions.contains(&Action::Publish(Publish::Create { leg: LegId::Short }))
    };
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
            .sends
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
