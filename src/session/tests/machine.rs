//! Table-driven transition tests and the timing boundaries of both roles.

use super::*;
use crate::{
    nom::abi::{self, PointType},
    session::{
        Action::{self, Publish as P, Send as S, Watch as W},
        Draft, Event, Fault, Intent, LegEnd, Publish, Session, Summary, Watch, Witness,
        message::{AbortReason, Body},
    },
};

const T0: i64 = 40_000;
const UNLOCK_SHORT: Hash = [0x61; 32];
const UNLOCK_LONG: Hash = [0x62; 32];
const RECLAIM_LONG: Hash = [0x63; 32];
const RECLAIM_SHORT: Hash = [0x64; 32];

fn session(role: Role) -> Session {
    Session::new(role, terms()).unwrap()
}

fn id(leg: LegId) -> Hash {
    match leg {
        LegId::Long => LONG_ID,
        LegId::Short => SHORT_ID,
    }
}

fn sent(body: Body) -> Event {
    Event::Sent { body }
}

fn received(body: Body) -> Event {
    Event::Received { body }
}

fn prepared(intent: Intent, hash: Hash) -> Event {
    Event::Prepared {
        intent,
        hash,
        signed: hash.to_vec(),
    }
}

fn confirmed(intent: Intent, momentum_timestamp: i64) -> Event {
    Event::Confirmed {
        intent,
        momentum_timestamp,
    }
}

fn seen(leg: LegId) -> Event {
    Event::Entry {
        leg,
        id: id(leg),
        entry: Some(entry(leg, id(leg))),
    }
}

fn gone(leg: LegId) -> Event {
    Event::Entry {
        leg,
        id: id(leg),
        entry: None,
    }
}

fn funded(leg: LegId) -> Body {
    let entry_id = id(leg);
    let pre_signature = pre_signature(leg, &entry_id);
    match leg {
        LegId::Long => Body::LongFunded {
            entry_id,
            pre_signature,
        },
        LegId::Short => Body::ShortFunded {
            entry_id,
            pre_signature,
        },
    }
}

fn completed(leg: LegId) -> [u8; 64] {
    let entry_id = id(leg);
    v1a::complete(
        &agreement(),
        leg,
        &entry_id,
        &pre_signature(leg, &entry_id),
        &secret(),
    )
    .unwrap()
}

/// Alice's short Unlock send as Bob's runtime reports it.
pub(super) fn short_unlock(confirmed_at: Option<i64>) -> Event {
    Event::UnlockSend {
        leg: LegId::Short,
        hash: UNLOCK_SHORT,
        sender: ALICE_ACCOUNT,
        amount: [0; 32],
        data: abi::unlock(&SHORT_ID, PointType::Bip340, &completed(LegId::Short)).unwrap(),
        confirmed_at,
    }
}

fn alice_unlock() -> Publish {
    Publish::Unlock {
        leg: LegId::Short,
        entry_id: SHORT_ID,
        witness: Witness::CompleteWithSecret {
            pre_signature: pre_signature(LegId::Short, &SHORT_ID),
        },
    }
}

fn bob_unlock() -> Publish {
    Publish::Unlock {
        leg: LegId::Long,
        entry_id: LONG_ID,
        witness: Witness::Signature(completed(LegId::Long)),
    }
}

fn entry_watch(leg: LegId) -> Action {
    W(Watch::Entry { leg, id: id(leg) })
}

fn create(leg: LegId) -> Action {
    P(Publish::Create { leg })
}

fn alice_path() -> Vec<(Event, Vec<Action>)> {
    use LegId::{Long, Short};
    vec![
        (
            sent(Body::Offer {
                agreement: Box::new(terms()),
            }),
            vec![W(Watch::Peer)],
        ),
        (received(Body::Accept {}), vec![create(Long)]),
        (
            prepared(Intent::CreateLong, LONG_ID),
            vec![
                create(Long),
                W(Watch::Confirmation {
                    intent: Intent::CreateLong,
                    hash: LONG_ID,
                }),
                entry_watch(Long),
                W(Watch::Peer),
            ],
        ),
        (
            confirmed(Intent::CreateLong, T0),
            vec![entry_watch(Long), W(Watch::Peer)],
        ),
        (
            seen(Long),
            vec![
                S(Draft::LongFunded { entry_id: LONG_ID }),
                entry_watch(Long),
                W(Watch::Peer),
            ],
        ),
        (sent(funded(Long)), vec![entry_watch(Long), W(Watch::Peer)]),
        (
            received(funded(Short)),
            vec![entry_watch(Long), entry_watch(Short)],
        ),
        (
            seen(Short),
            vec![entry_watch(Long), P(alice_unlock()), entry_watch(Short)],
        ),
        (
            prepared(Intent::UnlockShort, UNLOCK_SHORT),
            vec![
                entry_watch(Long),
                P(alice_unlock()),
                W(Watch::Confirmation {
                    intent: Intent::UnlockShort,
                    hash: UNLOCK_SHORT,
                }),
                entry_watch(Short),
            ],
        ),
        (
            confirmed(Intent::UnlockShort, T0),
            vec![entry_watch(Long), entry_watch(Short)],
        ),
        (gone(Short), vec![entry_watch(Long)]),
        (gone(Long), vec![]),
    ]
}

fn bob_path() -> Vec<(Event, Vec<Action>)> {
    use LegId::{Long, Short};
    vec![
        (sent(Body::Accept {}), vec![W(Watch::Peer)]),
        (received(funded(Long)), vec![entry_watch(Long)]),
        (seen(Long), vec![create(Short)]),
        (
            prepared(Intent::CreateShort, SHORT_ID),
            vec![
                create(Short),
                W(Watch::Confirmation {
                    intent: Intent::CreateShort,
                    hash: SHORT_ID,
                }),
                entry_watch(Short),
            ],
        ),
        (confirmed(Intent::CreateShort, T0), vec![entry_watch(Short)]),
        (
            seen(Short),
            vec![
                S(Draft::ShortFunded { entry_id: SHORT_ID }),
                entry_watch(Short),
            ],
        ),
        (
            sent(funded(Short)),
            vec![
                entry_watch(Short),
                W(Watch::Unlocks {
                    leg: Short,
                    id: SHORT_ID,
                }),
            ],
        ),
        (
            short_unlock(None),
            vec![entry_watch(Short), P(bob_unlock()), entry_watch(Long)],
        ),
        (
            prepared(Intent::UnlockLong, UNLOCK_LONG),
            vec![
                entry_watch(Short),
                P(bob_unlock()),
                W(Watch::Confirmation {
                    intent: Intent::UnlockLong,
                    hash: UNLOCK_LONG,
                }),
                entry_watch(Long),
            ],
        ),
        (
            confirmed(Intent::UnlockLong, T0),
            vec![entry_watch(Short), entry_watch(Long)],
        ),
        (gone(Short), vec![entry_watch(Long)]),
        (gone(Long), vec![]),
    ]
}

pub(super) fn path(role: Role) -> Vec<(Event, Vec<Action>)> {
    match role {
        Role::Alice => alice_path(),
        Role::Bob => bob_path(),
    }
}

/// The session after the first `steps` events of its settlement path at `T0`.
fn advanced(role: Role, steps: usize) -> Session {
    let mut session = session(role);
    for (event, _) in path(role).into_iter().take(steps) {
        assert_eq!(session.apply(&event, T0), Ok(true));
    }
    session
}

fn tick(session: &Session, now: i64) -> Session {
    let mut session = session.clone();
    session.apply(&Event::Tick, now).unwrap();
    session
}

fn publishes(session: &Session, intent: Intent) -> bool {
    session
        .actions()
        .iter()
        .any(|action| matches!(action, P(publish) if publish.intent() == intent))
}

#[test]
fn both_roles_follow_the_settlement_path() {
    for (role, first) in [
        (Role::Alice, S(Draft::Offer)),
        (Role::Bob, S(Draft::Accept)),
    ] {
        let mut session = session(role);
        assert_eq!(session.actions(), [first]);
        for (index, (event, expected)) in path(role).into_iter().enumerate() {
            assert_eq!(session.apply(&event, T0), Ok(true), "{role:?} step {index}");
            assert_eq!(session.actions(), expected, "{role:?} step {index}");
            // Applying the same event again changes nothing.
            assert!(
                !session.apply(&event, T0).unwrap_or(false),
                "{role:?} step {index}"
            );
        }
        assert_eq!(
            session.summary(),
            Summary {
                long: LegEnd::Redeemed,
                short: LegEnd::Redeemed,
                done: true,
            }
        );
    }
}

#[test]
fn bob_completes_the_long_signature_from_the_short_unlock() {
    let bob = advanced(Role::Bob, 8);
    let signature = bob.actions().into_iter().find_map(|action| match action {
        P(Publish::Unlock {
            witness: Witness::Signature(signature),
            ..
        }) => Some(signature),
        _ => None,
    });
    assert_eq!(signature, Some(completed(LegId::Long)));
}

/// Alice need not unlock the short leg herself. A ProxyUnlock from any
/// account, in any encoding the contract reads, pays her as well. Bob must
/// extract `t` from it, or Alice would hold both legs.
#[test]
fn bob_extracts_t_from_a_proxy_unlock_by_any_account() {
    let relayer = account(0x3c);
    let signature = completed(LegId::Short);
    let proxy =
        abi::proxy_unlock(&SHORT_ID, &ALICE_ACCOUNT, PointType::Bip340, &signature).unwrap();
    // go-zenon ignores the first 12 bytes of an address word.
    let mut padded = proxy.clone();
    padded[4 + 32..4 + 44].fill(0xff);
    let send = |sender, data| Event::UnlockSend {
        leg: LegId::Short,
        hash: [0x3d; 32],
        sender,
        amount: [0; 32],
        data,
        confirmed_at: None,
    };
    let completes = |bob: &Session| {
        bob.actions().contains(&P(Publish::Unlock {
            leg: LegId::Long,
            entry_id: LONG_ID,
            witness: Witness::Signature(completed(LegId::Long)),
        }))
    };
    for (sender, data) in [(relayer, proxy), (ALICE_ACCOUNT, padded)] {
        let mut bob = advanced(Role::Bob, 7);
        assert!(!completes(&bob));
        assert_eq!(bob.apply(&send(sender, data), T0), Ok(true));
        assert!(completes(&bob));
    }
    // A ProxyUnlock that names another destination cannot unlock the entry.
    let elsewhere = abi::proxy_unlock(&SHORT_ID, &relayer, PointType::Bip340, &signature).unwrap();
    let mut bob = advanced(Role::Bob, 7);
    bob.apply(&send(ALICE_ACCOUNT, elsewhere), T0).unwrap();
    assert!(!completes(&bob));
}

#[test]
fn alice_funds_only_before_her_funding_deadline() {
    let deadline = agreement().alice_fund_deadline();
    assert_eq!(deadline, E_SHORT - 2 * 60 - 600);
    let accepted = advanced(Role::Alice, 2);
    assert_eq!(
        tick(&accepted, deadline - 1).actions(),
        [create(LegId::Long)]
    );

    let closed = tick(&accepted, deadline);
    let abort = Draft::Abort {
        reason: AbortReason::Timing,
    };
    assert_eq!(closed.actions(), [S(abort)]);
    assert_eq!(
        accepted
            .clone()
            .apply(&prepared(Intent::CreateLong, LONG_ID), deadline),
        Err(Fault::Unrequested)
    );
    let mut closed = closed;
    closed
        .apply(
            &sent(Body::Abort {
                reason: AbortReason::Timing,
            }),
            deadline,
        )
        .unwrap();
    assert_eq!(
        closed.summary(),
        Summary {
            long: LegEnd::NotFunded,
            short: LegEnd::NotFunded,
            done: true,
        }
    );
}

#[test]
fn bob_funds_only_before_his_funding_deadline() {
    let deadline = agreement().bob_fund_deadline();
    assert_eq!(deadline, E_SHORT - 60 - 600);
    let verified = advanced(Role::Bob, 3);
    assert_eq!(
        tick(&verified, deadline - 1).actions(),
        [create(LegId::Short)]
    );
    assert_eq!(
        tick(&verified, deadline).actions(),
        [S(Draft::Abort {
            reason: AbortReason::Timing,
        })]
    );
    assert_eq!(
        verified
            .clone()
            .apply(&prepared(Intent::CreateShort, SHORT_ID), deadline),
        Err(Fault::Unrequested)
    );
}

#[test]
fn alice_unlocks_only_before_her_unlock_deadline() {
    let deadline = agreement().alice_unlock_deadline();
    assert_eq!(deadline, E_SHORT - 60 - 30);
    let ready = advanced(Role::Alice, 8);
    assert!(publishes(&tick(&ready, deadline - 1), Intent::UnlockShort));

    let closed = tick(&ready, deadline);
    assert_eq!(closed.actions(), [entry_watch(LegId::Long)]);
    assert_eq!(closed.summary().short, LegEnd::LeftOpen);

    // A prepared Unlock is no longer republished, but its outcome is watched.
    let prepared = tick(&advanced(Role::Alice, 9), deadline);
    assert_eq!(
        prepared.actions(),
        [
            entry_watch(LegId::Long),
            W(Watch::Confirmation {
                intent: Intent::UnlockShort,
                hash: UNLOCK_SHORT,
            }),
            entry_watch(LegId::Short),
        ]
    );
}

/// Once Alice's node took her Unlock, `t` is out. If a reorganization drops
/// the Unlock past her deadline, she publishes it again, under a replacement
/// too, until the contract refuses it.
#[test]
fn alice_publishes_an_unlock_her_node_took_until_the_expiry() {
    let agreement = agreement();
    let deadline = agreement.alice_unlock_deadline();
    let until = agreement.reclaim_from(LegId::Short);
    let prepared = advanced(Role::Alice, 9);
    let mut taken = prepared.clone();
    assert_eq!(taken.apply(&Event::Revealed, T0), Ok(true));
    assert_eq!(taken.apply(&Event::Revealed, T0), Ok(false));
    assert!(taken.revealed() && !prepared.revealed());
    for now in [deadline, until - 1] {
        assert!(publishes(&tick(&taken, now), Intent::UnlockShort));
        assert!(!publishes(&tick(&prepared, now), Intent::UnlockShort));
    }
    assert_eq!(
        tick(&taken, until).actions(),
        tick(&prepared, until).actions()
    );

    // A restarted process can find only then that the node took it.
    let mut late = tick(&prepared, deadline);
    assert_eq!(late.apply(&Event::Revealed, deadline), Ok(true));
    let replacement = replaced(Intent::UnlockShort, UNLOCK_SHORT, [0x71; 32]);
    assert_eq!(late.apply(&replacement, deadline), Ok(true));
    assert!(publishes(&late, Intent::UnlockShort));

    // Bob's use of `t` tells it too: only his Unlock removes the long entry
    // before she may reclaim it.
    let mut used = tick(&prepared, deadline);
    assert_eq!(used.apply(&gone(LegId::Long), deadline), Ok(true));
    assert!(used.revealed());
    assert!(publishes(&used, Intent::UnlockShort));
    assert!(publishes(&tick(&used, until - 1), Intent::UnlockShort));
    assert!(!publishes(&tick(&used, until), Intent::UnlockShort));

    // Without an Unlock nothing is out, and Bob's reveals nothing.
    for (role, steps, fault) in [
        (Role::Alice, 8, Fault::Unrequested),
        (Role::Bob, 8, Fault::Unexpected),
    ] {
        let mut session = advanced(role, steps);
        assert_eq!(session.apply(&Event::Revealed, T0), Err(fault));
        assert!(!session.revealed());
    }
}

/// The contract refuses an Unlock confirmed at the expiry. Alice then stops
/// watching the short entry, and once Bob reclaims it the leg reads as
/// reclaimed, not redeemed.
#[test]
fn alice_s_unlock_confirmed_at_the_expiry_does_not_redeem() {
    let after = |timestamp| {
        let mut alice = advanced(Role::Alice, 9);
        assert_eq!(
            alice.apply(&confirmed(Intent::UnlockShort, timestamp), T0),
            Ok(true)
        );
        alice
    };
    assert_eq!(
        after(E_SHORT - 1).actions(),
        [entry_watch(LegId::Long), entry_watch(LegId::Short)]
    );
    let mut late = after(E_SHORT);
    assert_eq!(late.actions(), [entry_watch(LegId::Long)]);
    assert_eq!(late.summary().short, LegEnd::LeftOpen);
    assert_eq!(late.apply(&gone(LegId::Short), T0), Ok(true));
    assert_eq!(late.summary().short, LegEnd::Reclaimed);
}

/// Neither party waits for ever for a peer who does not take its entry back.
/// Once the chain rules out an Unlock that nobody confirmed, there is nothing
/// left to do for that entry.
#[test]
fn an_unlock_that_is_too_late_for_good_ends_the_wait() {
    for (role, steps, leg, intent) in [
        (Role::Alice, 9, LegId::Short, Intent::UnlockShort),
        (Role::Bob, 9, LegId::Long, Intent::UnlockLong),
    ] {
        let from = agreement().reclaim_from(leg);
        let judge = W(Watch::Lapse {
            leg,
            id: id(leg),
            from,
        });
        let lapsed = |leg, momentum_timestamp| Event::Lapsed {
            leg,
            momentum_timestamp,
        };
        let pending = advanced(role, steps);
        let asks = |session: &Session| session.actions().contains(&judge);
        // Before that time nobody asks, and an answer counts for nothing.
        let early = tick(&pending, from - 1);
        assert!(!asks(&early), "{role:?}");
        assert_eq!(
            early.clone().apply(&lapsed(leg, from), from - 1),
            Err(Fault::Unrequested)
        );

        // Bob still tries for a while: his clock may be ahead.
        let mut late = tick(&pending, from);
        assert!(asks(&late), "{role:?}");
        assert_eq!(publishes(&late, intent), role == Role::Bob);
        assert_eq!(
            late.apply(&lapsed(leg, from - 1), from),
            Err(Fault::Conflict)
        );
        assert_eq!(late.apply(&lapsed(leg, from), from), Ok(true));
        // A second one changes nothing, and nothing is asked of the entry.
        assert_eq!(late.apply(&lapsed(leg, from + 10), from), Ok(false));
        let of_the_entry = |action: &Action| match action {
            W(Watch::Entry { leg: of, .. } | Watch::Lapse { leg: of, .. }) => *of == leg,
            W(Watch::Confirmation { intent: of, .. }) => *of == intent,
            P(publish) => publish.intent() == intent,
            _ => false,
        };
        assert!(!late.actions().iter().any(of_the_entry), "{role:?}");
        let end = |session: &Session| match leg {
            LegId::Long => session.summary().long,
            LegId::Short => session.summary().short,
        };
        assert_eq!(
            (end(&pending), end(&late)),
            (LegEnd::Open, LegEnd::LeftOpen)
        );

        // One that was confirmed in time is not in question.
        let mut paid = pending;
        paid.apply(&confirmed(intent, agreement().leg(leg).expiry - 1), T0)
            .unwrap();
        assert!(!asks(&tick(&paid, from)), "{role:?}");
    }
}

/// A branch that the node has given up had the Create, and the chain never took it.
/// Once that is certain, there is no entry to wait for, and nothing to take back.
#[test]
fn a_create_that_the_chain_never_took_leaves_nothing_to_do() {
    for (role, steps, leg) in [(Role::Alice, 6, LegId::Long), (Role::Bob, 7, LegId::Short)] {
        let from = agreement().reclaim_from(leg);
        let lapsed = |momentum_timestamp| Event::Lapsed {
            leg,
            momentum_timestamp,
        };
        let live = tick(&advanced(role, steps), from);
        let end = |session: &Session| match leg {
            LegId::Long => session.summary().long,
            LegId::Short => session.summary().short,
        };
        assert_eq!(end(&live), LegEnd::Open);
        let early = live.clone().apply(&lapsed(from - 1), from);
        assert_eq!(early, Err(Fault::Conflict));

        let mut over = live.clone();
        assert_eq!(over.apply(&lapsed(from), from), Ok(true));
        assert_eq!(over.apply(&lapsed(from), from), Ok(false));
        assert_eq!(end(&over), LegEnd::NotFunded, "{role:?}");
        let of_the_leg = |action: &Action| match action {
            W(Watch::Entry { leg: of, .. } | Watch::Unlocks { leg: of, .. }) => *of == leg,
            W(Watch::Confirmation { .. }) | P(_) => true,
            _ => false,
        };
        assert!(!over.actions().iter().any(of_the_leg), "{role:?}");

        // The same if only one of the two has counted. But without either, the Create
        // goes out again, and an entry that is gone was there.
        let unseen = advanced(role, steps - 2);
        let mut unconfirmed = advanced(role, steps - 3);
        let seen = path(role).swap_remove(steps - 2).0;
        assert_eq!(unconfirmed.apply(&seen, from), Ok(true));
        for mut half in [unseen, unconfirmed] {
            assert_eq!(half.apply(&lapsed(from), from), Ok(true));
            assert_eq!(end(&half), LegEnd::NotFunded);
        }
        let mut taken = live;
        taken.apply(&gone(leg), from).unwrap();
        for mut other in [advanced(role, steps - 3), taken] {
            let given = other.apply(&lapsed(from), from);
            assert_eq!(given, Err(Fault::Unrequested));
        }
    }
}

#[test]
fn funders_reclaim_only_from_expiry_plus_skew() {
    for (role, leg, intent, steps, reclaim) in [
        (
            Role::Alice,
            LegId::Long,
            Intent::ReclaimLong,
            6,
            RECLAIM_LONG,
        ),
        (
            Role::Bob,
            LegId::Short,
            Intent::ReclaimShort,
            7,
            RECLAIM_SHORT,
        ),
    ] {
        let from = agreement().reclaim_from(leg);
        assert_eq!(from, agreement().leg(leg).expiry + 30);
        let funded = advanced(role, steps);
        assert!(!publishes(&tick(&funded, from - 1), intent), "{role:?}");

        let mut open = tick(&funded, from);
        assert!(publishes(&open, intent), "{role:?}");
        for event in [
            prepared(intent, reclaim),
            confirmed(intent, from),
            gone(leg),
        ] {
            assert_eq!(open.apply(&event, from), Ok(true), "{role:?}");
        }
        let end = |session: &Session| {
            let summary = session.summary();
            match leg {
                LegId::Long => summary.long,
                LegId::Short => summary.short,
            }
        };
        // The entry is gone, but the peer's Unlock may have been received
        // first: the contract's verdict on the Reclaim decides.
        let verdict = W(Watch::Verdict {
            intent,
            hash: reclaim,
        });
        assert!(open.actions().contains(&verdict), "{role:?}");
        assert_eq!(end(&open), LegEnd::Open, "{role:?}");

        let mut executed = open.clone();
        assert_eq!(executed.apply(&verdict_event(intent, true), from), Ok(true));
        assert!(!executed.actions().contains(&verdict), "{role:?}");
        assert_eq!(end(&executed), LegEnd::Reclaimed, "{role:?}");
        assert_eq!(
            executed.clone().apply(&verdict_event(intent, false), from),
            Err(Fault::Conflict)
        );

        let mut refused = open.clone();
        assert_eq!(refused.apply(&verdict_event(intent, false), from), Ok(true));
        assert_eq!(end(&refused), LegEnd::Redeemed, "{role:?}");

        // No verdict is taken before the entry is gone.
        let mut live = tick(&funded, from);
        live.apply(&prepared(intent, reclaim), from).unwrap();
        assert_eq!(
            live.apply(&verdict_event(intent, true), from),
            Err(Fault::Unrequested)
        );
    }
}

fn verdict_event(intent: Intent, executed: bool) -> Event {
    Event::Verdict { intent, executed }
}

#[test]
fn bob_reclaims_unless_an_unlock_was_confirmed_in_time() {
    let from = agreement().reclaim_from(LegId::Short);
    let funded = advanced(Role::Bob, 7);
    // The node may drop an Unlock that Bob saw unconfirmed. It cannot hold
    // back his Reclaim, which the runtime publishes only once the chain is
    // past the expiry. He still learned `t` from it.
    let mut unconfirmed = funded.clone();
    unconfirmed.apply(&short_unlock(None), T0).unwrap();
    assert!(!publishes(
        &tick(&unconfirmed, from - 1),
        Intent::ReclaimShort
    ));
    let dropped = tick(&unconfirmed, from);
    assert!(publishes(&dropped, Intent::ReclaimShort));
    assert!(publishes(&dropped, Intent::UnlockLong));

    // One confirmed in time removes the entry soon. If it is still there
    // `confirm` seconds later, a deep reorganization took the Unlock away.
    let mut in_time = unconfirmed.clone();
    in_time.apply(&short_unlock(Some(E_SHORT - 1)), T0).unwrap();
    let confirm = i64::try_from(agreement().timing.confirm).unwrap();
    for (now, reclaims) in [(from + confirm - 1, false), (from + confirm, true)] {
        assert_eq!(
            publishes(&tick(&in_time, now), Intent::ReclaimShort),
            reclaims
        );
    }

    // A late Unlock is refused by the contract but still reveals `t`.
    let mut late = unconfirmed.clone();
    late.apply(&short_unlock(Some(E_SHORT)), T0).unwrap();
    let late = tick(&late, from);
    assert!(publishes(&late, Intent::ReclaimShort));
    assert!(publishes(&late, Intent::UnlockLong));

    // The confirmation time of one send cannot change.
    assert_eq!(
        late.clone().apply(&short_unlock(Some(E_SHORT + 1)), from),
        Err(Fault::Conflict)
    );
}

/// Bob looks for Alice's Unlock, and answers it, before he reclaims: only the
/// answer has a deadline. After a long stop, her Unlock may already have taken
/// the entry.
#[test]
fn bob_answers_alice_s_unlock_before_he_reclaims() {
    let from = agreement().reclaim_from(LegId::Short);
    let late = tick(&advanced(Role::Bob, 7), from);
    let place = |bob: &Session, wanted: &dyn Fn(&Action) -> bool| {
        let actions = bob.actions();
        actions.iter().position(wanted).unwrap()
    };
    let publishes = |intent: Intent| move |action: &Action| matches!(action, P(publish) if publish.intent() == intent);
    let watches = |action: &Action| matches!(action, W(Watch::Unlocks { .. }));
    let reclaim = publishes(Intent::ReclaimShort);
    assert!(place(&late, &watches) < place(&late, &reclaim));
    // Hers came too late for the contract: he takes both legs.
    let mut both = late;
    both.apply(&short_unlock(Some(E_SHORT)), from).unwrap();
    assert!(place(&both, &publishes(Intent::UnlockLong)) < place(&both, &reclaim));
}

/// Alice writes `skew`. With none of it, a clock of Bob's that is ahead would
/// take from the time that he has to answer.
#[test]
fn bob_unlocks_the_long_leg_until_a_minute_after_its_expiry() {
    for (skew, longer) in [(0, 60), (30, 60), (60, 60), (90, 90)] {
        let mut agreement = agreement();
        agreement.timing.skew = skew;
        assert_eq!(agreement.bob_unlock_until(), E_LONG + longer, "{skew}");
    }
    let until = agreement().bob_unlock_until();
    let informed = advanced(Role::Bob, 8);
    assert!(publishes(&tick(&informed, until - 1), Intent::UnlockLong));
    let closed = tick(&informed, until);
    assert!(!publishes(&closed, Intent::UnlockLong));
    assert_eq!(closed.summary().long, LegEnd::LeftOpen);
}

#[test]
fn a_create_confirmed_at_its_expiry_is_refused() {
    let pending = advanced(Role::Alice, 3);
    let mut in_time = pending.clone();
    in_time
        .apply(&confirmed(Intent::CreateLong, E_LONG - 1), T0)
        .unwrap();
    assert!(in_time.actions().contains(&entry_watch(LegId::Long)));

    let mut refused = pending.clone();
    refused
        .apply(&confirmed(Intent::CreateLong, E_LONG), T0)
        .unwrap();
    assert_eq!(refused.actions(), []);
    assert_eq!(
        refused.summary(),
        Summary {
            long: LegEnd::NotFunded,
            short: LegEnd::NotFunded,
            done: true,
        }
    );
}

#[test]
fn runtime_contract_violations_change_nothing() {
    let alice = advanced(Role::Alice, 3);
    let cases = [
        (
            prepared(Intent::ReclaimLong, RECLAIM_LONG),
            Fault::Unrequested,
        ),
        (prepared(Intent::CreateLong, [0x99; 32]), Fault::Conflict),
        (confirmed(Intent::UnlockShort, T0), Fault::Unrequested),
        (prepared(Intent::CreateShort, SHORT_ID), Fault::Unrequested),
        (confirmed(Intent::CreateShort, T0), Fault::Unexpected),
        (gone(LegId::Short), Fault::Unrequested),
        (short_unlock(None), Fault::Unexpected),
        (received(funded(LegId::Long)), Fault::Unexpected),
        (sent(Body::Accept {}), Fault::Unexpected),
        (sent(funded(LegId::Long)), Fault::Unrequested),
    ];
    for (event, fault) in cases {
        let mut changed = alice.clone();
        assert_eq!(changed.apply(&event, T0), Err(fault), "{event:?}");
        assert_eq!(changed, alice, "{event:?}");
    }

    let mut confirmed_once = alice.clone();
    confirmed_once
        .apply(&confirmed(Intent::CreateLong, T0), T0)
        .unwrap();
    assert_eq!(
        confirmed_once.apply(&confirmed(Intent::CreateLong, T0 + 1), T0),
        Err(Fault::Conflict)
    );

    // Alice's own LongFunded must carry a pre-signature that verifies.
    let mut live = advanced(Role::Alice, 5);
    let wrong = Body::LongFunded {
        entry_id: LONG_ID,
        pre_signature: pre_signature(LegId::Long, &SHORT_ID),
    };
    assert_eq!(live.apply(&sent(wrong), T0), Err(Fault::Conflict));

    let bob = advanced(Role::Bob, 6);
    for (event, fault) in [
        (received(Body::Accept {}), Fault::Unexpected),
        (short_unlock(None), Fault::Unrequested),
        (sent(funded(LegId::Long)), Fault::Unexpected),
    ] {
        assert_eq!(bob.clone().apply(&event, T0), Err(fault), "{event:?}");
    }
}

#[test]
fn bob_aborts_before_funding_on_a_bad_long_leg() {
    let accepted = advanced(Role::Bob, 1);
    let abort = |reason| [S(Draft::Abort { reason })];

    let mut wrong_signature = accepted.clone();
    let body = Body::LongFunded {
        entry_id: LONG_ID,
        pre_signature: pre_signature(LegId::Long, &SHORT_ID),
    };
    wrong_signature.apply(&received(body), T0).unwrap();
    assert_eq!(
        wrong_signature.actions(),
        abort(AbortReason::InvalidPreSignature)
    );
    // A valid message after an invalid one changes nothing.
    assert_eq!(
        wrong_signature.apply(&received(funded(LegId::Long)), T0),
        Ok(false)
    );

    let mut funded_message = accepted.clone();
    funded_message
        .apply(&received(funded(LegId::Long)), T0)
        .unwrap();
    let mutations: [fn(&mut EntryView); 8] = [
        |entry| entry.id[0] ^= 1,
        |entry| entry.amount[31] ^= 1,
        |entry| entry.token = crate::nom::ZNN.map(|byte| byte ^ 1),
        |entry| entry.expiration_time -= 1,
        |entry| entry.point_type = 2,
        |entry| entry.point_lock[0] ^= 1,
        |entry| entry.destination = ALICE_ACCOUNT,
        |entry| entry.creator = BOB_ACCOUNT,
    ];
    for mutate in mutations {
        let mut view = entry(LegId::Long, LONG_ID);
        mutate(&mut view);
        let mut bob = funded_message.clone();
        bob.apply(
            &Event::Entry {
                leg: LegId::Long,
                id: LONG_ID,
                entry: Some(view),
            },
            T0,
        )
        .unwrap();
        assert_eq!(bob.actions(), abort(AbortReason::InvalidEntry));
    }

    let mut peer_abort = accepted.clone();
    peer_abort
        .apply(
            &received(Body::Abort {
                reason: AbortReason::Declined,
            }),
            T0,
        )
        .unwrap();
    assert_eq!(peer_abort.actions(), []);
}

#[test]
fn alice_never_unlocks_a_bad_short_leg() {
    let waiting = advanced(Role::Alice, 6);
    let reclaim_from = agreement().reclaim_from(LegId::Long);

    let mut wrong_signature = waiting.clone();
    let body = Body::ShortFunded {
        entry_id: SHORT_ID,
        pre_signature: pre_signature(LegId::Short, &LONG_ID),
    };
    wrong_signature.apply(&received(body), T0).unwrap();
    assert_eq!(wrong_signature.actions(), [entry_watch(LegId::Long)]);
    assert_eq!(
        wrong_signature.apply(&received(funded(LegId::Short)), T0),
        Ok(false)
    );
    assert!(publishes(
        &tick(&wrong_signature, reclaim_from),
        Intent::ReclaimLong
    ));

    let mut wrong_entry = waiting.clone();
    wrong_entry
        .apply(&received(funded(LegId::Short)), T0)
        .unwrap();
    let mut view = entry(LegId::Short, SHORT_ID);
    view.expiration_time += 1;
    wrong_entry
        .apply(
            &Event::Entry {
                leg: LegId::Short,
                id: SHORT_ID,
                entry: Some(view),
            },
            T0,
        )
        .unwrap();
    assert_eq!(wrong_entry.actions(), [entry_watch(LegId::Long)]);
}

/// Each funder checks its own entry against the agreement too, before it
/// offers the entry to its peer. A runtime that funded another entry, or a
/// contract that made one, is never offered: the funder still reclaims it.
#[test]
fn a_funder_never_offers_an_own_entry_that_differs_from_the_agreement() {
    for (role, leg) in [(Role::Alice, LegId::Long), (Role::Bob, LegId::Short)] {
        let mut session = session(role);
        let mut shown = None;
        for (event, _) in path(role) {
            if matches!(&event, Event::Entry { leg: seen, entry: Some(_), .. } if *seen == leg) {
                shown = Some(event);
                break;
            }
            assert_eq!(session.apply(&event, T0), Ok(true));
        }
        let Some(Event::Entry {
            id,
            entry: Some(view),
            ..
        }) = shown
        else {
            unreachable!("{role:?} never sees its own entry")
        };
        let offer = match leg {
            LegId::Long => S(Draft::LongFunded { entry_id: id }),
            LegId::Short => S(Draft::ShortFunded { entry_id: id }),
        };
        let shown = |view: EntryView| {
            let mut session = session.clone();
            session
                .apply(
                    &Event::Entry {
                        leg,
                        id,
                        entry: Some(view),
                    },
                    T0,
                )
                .unwrap();
            session
        };
        assert!(shown(view.clone()).actions().contains(&offer), "{role:?}");
        let mut wrong = view;
        wrong.amount[31] ^= 1;
        let wrong = shown(wrong);
        assert!(!wrong.actions().contains(&offer), "{role:?}");
        let reclaim = match leg {
            LegId::Long => Intent::ReclaimLong,
            LegId::Short => Intent::ReclaimShort,
        };
        assert!(
            publishes(&tick(&wrong, agreement().reclaim_from(leg)), reclaim),
            "{role:?}"
        );
    }
}

#[test]
fn bob_ignores_sends_that_cannot_unlock_the_short_leg() {
    let funded = advanced(Role::Bob, 7);
    let mut paid = short_unlock(None);
    if let Event::UnlockSend { amount, .. } = &mut paid {
        amount[31] = 1;
    }
    let mut forged = short_unlock(None);
    if let Event::UnlockSend { data, .. } = &mut forged {
        let last = data.len() - 1;
        data[last] ^= 1;
    }
    let mut other_sender = short_unlock(None);
    if let Event::UnlockSend { sender, .. } = &mut other_sender {
        *sender = BOB_ACCOUNT;
    }
    for event in [paid, forged, other_sender] {
        let mut bob = funded.clone();
        assert_eq!(bob.apply(&event, T0), Ok(false), "{event:?}");
        assert!(!publishes(&bob, Intent::UnlockLong));
    }
}

#[test]
fn bob_keeps_looking_for_the_unlock_after_the_short_entry_disappears() {
    let mut funded = advanced(Role::Bob, 7);
    funded.apply(&gone(LegId::Short), T0).unwrap();
    assert_eq!(
        funded.actions(),
        [W(Watch::Unlocks {
            leg: LegId::Short,
            id: SHORT_ID,
        })]
    );
    funded.apply(&short_unlock(Some(T0)), T0).unwrap();
    assert!(publishes(&funded, Intent::UnlockLong));
}

fn replaced(intent: Intent, old: Hash, hash: Hash) -> Event {
    Event::Replaced {
        intent,
        old,
        hash,
        signed: hash.to_vec(),
    }
}

#[test]
fn refused_sends_are_replaced_only_before_they_take_effect() {
    const NEW: Hash = [0x71; 32];
    // A pending Create takes a new block, and the entry is watched under it.
    let mut alice = advanced(Role::Alice, 3);
    assert_eq!(
        alice.apply(&replaced(Intent::CreateLong, LONG_ID, NEW), T0),
        Ok(true)
    );
    assert!(alice.actions().contains(&W(Watch::Entry {
        leg: LegId::Long,
        id: NEW,
    })));
    // The replacement must name the block it replaces.
    assert_eq!(
        alice
            .clone()
            .apply(&replaced(Intent::CreateLong, LONG_ID, [0x72; 32]), T0),
        Err(Fault::Unrequested)
    );
    assert_eq!(
        alice
            .clone()
            .apply(&replaced(Intent::CreateLong, NEW, NEW), T0),
        Err(Fault::Conflict)
    );

    // Once confirmed, or once its entry exists, a send is no longer replaced.
    let mut confirmed = advanced(Role::Alice, 3);
    confirmed
        .apply(&confirmed_event(Intent::CreateLong), T0)
        .unwrap();
    assert_eq!(
        confirmed.apply(&replaced(Intent::CreateLong, LONG_ID, NEW), T0),
        Err(Fault::Unrequested)
    );
    let live = advanced(Role::Alice, 5);
    assert_eq!(
        live.clone()
            .apply(&replaced(Intent::CreateLong, LONG_ID, NEW), T0),
        Err(Fault::Unrequested)
    );

    // Alice's Unlock is replaced only while she may still unlock.
    let unlock = advanced(Role::Alice, 9);
    assert_eq!(
        unlock
            .clone()
            .apply(&replaced(Intent::UnlockShort, UNLOCK_SHORT, NEW), T0),
        Ok(true)
    );
    let deadline = agreement().alice_unlock_deadline();
    assert_eq!(
        unlock
            .clone()
            .apply(&replaced(Intent::UnlockShort, UNLOCK_SHORT, NEW), deadline),
        Err(Fault::Unrequested)
    );

    // Bob's long Unlock is replaced like any other pending send.
    let mut bob = advanced(Role::Bob, 9);
    assert_eq!(
        bob.apply(&replaced(Intent::UnlockLong, UNLOCK_LONG, NEW), T0),
        Ok(true)
    );
    assert!(bob.actions().contains(&W(Watch::Confirmation {
        intent: Intent::UnlockLong,
        hash: NEW,
    })));
}

/// `session` has prepared `intent` at `now`, as the block `first`. Each block
/// that was replaced can become the send again, until one of them is
/// confirmed, and that of a Create also then. No replacement takes the hash of an earlier block, so a hash
/// names one block.
pub(super) fn takes_replaced_blocks_back(session: &Session, intent: Intent, first: Hash, now: i64) {
    const SECOND: Hash = [0x71; 32];
    const THIRD: Hash = [0x72; 32];
    let restored = |hash| Event::Restored { intent, hash };
    let watches = |session: &Session, hash| {
        let watch = W(Watch::Confirmation { intent, hash });
        session.actions().contains(&watch)
    };
    let mut session = session.clone();
    let refuses = |session: &Session, event, fault| {
        assert_eq!(session.clone().apply(&event, now), Err(fault), "{event:?}");
    };
    assert!(watches(&session, first), "{intent:?}");
    refuses(&session, restored(first), Fault::Unrequested);
    refuses(&session, restored(SECOND), Fault::Unrequested);
    for (old, hash) in [(first, SECOND), (SECOND, THIRD)] {
        assert_eq!(session.apply(&replaced(intent, old, hash), now), Ok(true));
        assert!(watches(&session, hash), "{intent:?}");
    }
    refuses(&session, replaced(intent, THIRD, first), Fault::Conflict);
    for hash in [first, THIRD, SECOND] {
        assert_eq!(session.apply(&restored(hash), now), Ok(true));
        assert!(watches(&session, hash), "{intent:?}");
        refuses(&session, restored(hash), Fault::Unrequested);
    }
    for hash in [first, THIRD] {
        refuses(&session, replaced(intent, SECOND, hash), Fault::Conflict);
    }
    assert_eq!(session.apply(&confirmed(intent, now), now), Ok(true));
    if !matches!(intent, Intent::CreateLong | Intent::CreateShort) {
        return refuses(&session, restored(first), Fault::Conflict);
    }
    assert!(!watches(&session, SECOND));
    assert_eq!(session.apply(&restored(first), now), Ok(true));
    assert!(watches(&session, first));
}

#[test]
fn a_replaced_block_can_become_the_send_again() {
    let deadline = agreement().alice_unlock_deadline();
    let reclaim = |role, steps, intent, hash| {
        let leg = match role {
            Role::Alice => LegId::Long,
            Role::Bob => LegId::Short,
        };
        let from = agreement().reclaim_from(leg);
        let mut session = tick(&advanced(role, steps), from);
        assert_eq!(session.apply(&prepared(intent, hash), from), Ok(true));
        takes_replaced_blocks_back(&session, intent, hash, from);
    };
    for (role, steps, intent, hash) in [
        (Role::Alice, 3, Intent::CreateLong, LONG_ID),
        (Role::Alice, 9, Intent::UnlockShort, UNLOCK_SHORT),
        (Role::Bob, 4, Intent::CreateShort, SHORT_ID),
        (Role::Bob, 9, Intent::UnlockLong, UNLOCK_LONG),
    ] {
        takes_replaced_blocks_back(&advanced(role, steps), intent, hash, T0);
    }
    reclaim(Role::Alice, 6, Intent::ReclaimLong, RECLAIM_LONG);
    reclaim(Role::Bob, 7, Intent::ReclaimShort, RECLAIM_SHORT);

    // Alice no longer publishes her Unlock, and still follows it.
    const NEW: Hash = [0x71; 32];
    let restored = |intent, hash| Event::Restored { intent, hash };
    let mut unlock = advanced(Role::Alice, 9);
    unlock
        .apply(&replaced(Intent::UnlockShort, UNLOCK_SHORT, NEW), T0)
        .unwrap();
    let mut late = tick(&unlock, deadline);
    assert!(!publishes(&late, Intent::UnlockShort));
    assert_eq!(
        late.apply(&restored(Intent::UnlockShort, UNLOCK_SHORT), deadline),
        Ok(true)
    );

    // An entry has the hash of its Create. If the chain has the earlier one after
    // all, the entry of the later one was in a branch that is gone, and so was all that
    // the party did with it, for either role.
    for (role, steps, leg, intent, reclaim) in [
        (
            Role::Alice,
            3,
            LegId::Long,
            Intent::CreateLong,
            Intent::ReclaimLong,
        ),
        (
            Role::Bob,
            4,
            LegId::Short,
            Intent::CreateShort,
            Intent::ReclaimShort,
        ),
    ] {
        const OLD: Hash = [0x70; 32];
        let from = agreement().reclaim_from(leg);
        let watches = |session: &Session, id| {
            let watch = W(Watch::Entry { leg, id });
            session.actions().contains(&watch)
        };
        let mut session = advanced(role, steps - 1);
        for event in [
            prepared(intent, OLD),
            replaced(intent, OLD, id(leg)),
            seen(leg),
        ] {
            assert_eq!(session.apply(&event, T0), Ok(true), "{event:?}");
        }
        let mut reclaims = tick(&session, from);
        for event in [prepared(reclaim, NEW), confirmed(reclaim, from)] {
            assert_eq!(reclaims.apply(&event, from), Ok(true), "{event:?}");
        }
        for (mut session, now) in [(session, T0), (reclaims, from)] {
            assert!(watches(&session, id(leg)));
            assert_eq!(session.apply(&restored(intent, OLD), now), Ok(true));
            assert!(watches(&session, OLD) && !watches(&session, id(leg)));
            assert!(!publishes(&session, reclaim));
            // It is a new entry, which has to show, and to be taken back.
            let at = now.min(agreement().leg(leg).expiry - 1);
            assert_eq!(session.apply(&confirmed(intent, at), now), Ok(true));
            let live = Event::Entry {
                leg,
                id: OLD,
                entry: Some(entry(leg, OLD)),
            };
            assert_eq!(session.apply(&live, now), Ok(true));
            assert!(publishes(&tick(&session, from), reclaim));
        }
    }

    // Each role restores only its own sends.
    for (role, intent) in [
        (Role::Alice, Intent::CreateShort),
        (Role::Bob, Intent::CreateLong),
    ] {
        assert_eq!(
            advanced(role, 9).apply(&restored(intent, NEW), T0),
            Err(Fault::Unexpected)
        );
    }
}

/// A leg closes once its entry is gone, and with it the watch on the
/// confirmation of Bob's Unlock. Recorded in that order, a redeemed leg ends
/// as reclaimed, so the runtime reads the confirmation before it records the
/// entry gone (`Runtime::confirm_before_gone`).
#[test]
fn bob_s_unlock_is_confirmed_before_the_long_entry_goes() {
    use LegId::{Long, Short};
    let bob = advanced(Role::Bob, 9);
    let unlock = W(Watch::Confirmation {
        intent: Intent::UnlockLong,
        hash: UNLOCK_LONG,
    });
    assert_eq!(
        crate::runtime::own_confirmations(&bob.actions(), Long),
        [unlock]
    );
    assert_eq!(crate::runtime::own_confirmations(&bob.actions(), Short), []);

    let mut gone_first = bob.clone();
    assert_eq!(gone_first.apply(&gone(Long), T0), Ok(true));
    assert!(!gone_first.actions().contains(&unlock));
    assert_eq!(gone_first.summary().long, LegEnd::Reclaimed);

    let mut confirmed_first = bob;
    assert_eq!(
        confirmed_first.apply(&confirmed(Intent::UnlockLong, T0), T0),
        Ok(true)
    );
    assert_eq!(confirmed_first.apply(&gone(Long), T0), Ok(true));
    assert_eq!(confirmed_first.summary().long, LegEnd::Redeemed);
}

fn confirmed_event(intent: Intent) -> Event {
    confirmed(intent, T0)
}

/// An entry of his own that is gone was taken by the peer if no Reclaim of his
/// took it. As long as the contract's verdict on his Reclaim is not known, it is
/// not known who did.
#[test]
fn a_gone_entry_was_taken_only_if_no_own_reclaim_took_it() {
    use crate::session::v1a::{Funded, Presence};

    let gone = |reclaims: bool, reclaim_executed| {
        let mut funded = Funded {
            presence: Presence::Gone,
            reclaim_executed,
            ..Funded::default()
        };
        if reclaims {
            funded.reclaim.prepare([7; 32]).unwrap();
        }
        funded.taken()
    };
    assert!(gone(false, None) && gone(true, Some(false)));
    assert!(!gone(true, None) && !gone(true, Some(true)));
    let live = Funded {
        presence: Presence::Live,
        ..Funded::default()
    };
    assert!(!live.taken());
}

/// Bob's copy is from before his Create, and maybe from before he knew of Alice's
/// entry. With the Create from the chain he waits for what he lacks, and then
/// answers. It takes the place of one of his that no momentum has, and not of one
/// that is confirmed.
#[test]
fn bob_goes_on_with_an_adopted_create() {
    let adopted = |hash| Event::Adopted {
        intent: Intent::CreateShort,
        hash,
        signed: vec![1],
    };
    // Past every deadline of a new Create, too.
    let late = agreement().bob_fund_deadline() + 1;
    let mut bob = session(Role::Bob);
    assert_eq!(bob.apply(&adopted(SHORT_ID), late), Ok(true));
    assert_eq!(bob.own_entry(), Some(SHORT_ID));
    assert!(bob.actions().contains(&W(Watch::Peer)));
    let path = path(Role::Bob);
    let made = |event: &Event| match event {
        Event::Prepared { .. } => false,
        Event::Sent { body } => !matches!(body, Body::Accept {}),
        _ => true,
    };
    // Her message comes, and the chain shows him the rest.
    let answers = path
        .iter()
        .filter(|(event, _)| made(event))
        .any(|(event, _)| {
            let _ = bob.apply(event, late);
            bob.actions().contains(&P(Publish::Unlock {
                leg: LegId::Long,
                entry_id: LONG_ID,
                witness: Witness::Signature(completed(LegId::Long)),
            }))
        });
    assert!(answers);

    let created = path
        .iter()
        .position(|(event, _)| matches!(event, Event::Prepared { .. }))
        .unwrap();
    let mut other = advanced(Role::Bob, created + 1);
    let newer = [0x5c; 32];
    assert_eq!(other.apply(&adopted(newer), T0), Ok(true));
    assert_eq!(other.own_entry(), Some(newer));
    let confirmed = Event::Confirmed {
        intent: Intent::CreateShort,
        momentum_timestamp: T0,
    };
    other.apply(&confirmed, T0).unwrap();
    assert_eq!(other.apply(&adopted(SHORT_ID), T0), Err(Fault::Conflict));
    let mut alice = session(Role::Alice);
    assert_eq!(alice.apply(&adopted(LONG_ID), T0), Err(Fault::Unexpected));
    // Nor of one whose entry he has seen, also if no momentum shows it yet.
    let mut third = advanced(Role::Bob, created + 1);
    third.apply(&seen(LegId::Short), T0).unwrap();
    assert_eq!(third.apply(&adopted(newer), T0), Err(Fault::Conflict));
}

/// Before he adopts his Create, his session goes by a clock that is far ahead. With
/// the right time it does not take the entry back early.
#[test]
fn a_wrong_clock_before_an_adoption_leaves_nothing_open() {
    let mut bob = session(Role::Bob);
    bob.apply(&Event::Tick, T0 + 1_000_000).unwrap();
    let adopted = Event::Adopted {
        intent: Intent::CreateShort,
        hash: SHORT_ID,
        signed: vec![1],
    };
    for event in [
        adopted,
        confirmed(Intent::CreateShort, T0),
        seen(LegId::Short),
    ] {
        assert_eq!(bob.apply(&event, T0), Ok(true), "{event:?}");
    }
    assert!(!publishes(&bob, Intent::ReclaimShort));
    let late = tick(&bob, T0 + 1_000_000);
    assert!(publishes(&late, Intent::ReclaimShort));
}

/// Alice took his entry before he adopted it, and he reads her Unlock before her
/// message about her own entry. He cannot answer yet. It counts all the same once
/// he has the message.
#[test]
fn an_unlock_that_bob_reads_too_early_still_counts() {
    let mut bob = session(Role::Bob);
    let adopted = Event::Adopted {
        intent: Intent::CreateShort,
        hash: SHORT_ID,
        signed: vec![1],
    };
    for event in [
        adopted,
        confirmed(Intent::CreateShort, T0),
        seen(LegId::Short),
        gone(LegId::Short),
        sent(funded(LegId::Short)),
    ] {
        assert_eq!(bob.apply(&event, T0), Ok(true), "{event:?}");
    }
    let unlock = short_unlock(Some(T0));
    assert_eq!(bob.apply(&unlock, T0), Ok(false));
    for event in [received(funded(LegId::Long)), seen(LegId::Long), unlock] {
        assert_eq!(bob.apply(&event, T0), Ok(true), "{event:?}");
    }
    assert!(bob.actions().contains(&P(bob_unlock())));
}
