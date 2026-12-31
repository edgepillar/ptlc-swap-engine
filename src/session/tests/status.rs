//! What `status` tells a party: the words, the dates, and that every time it
//! tells is one the session keeps to.

use bitcoin::{Transaction, consensus::deserialize};

use super::{bitcoin_swap, machine, *};
use crate::session::{
    Event, Intent, LegEnd, OutputSpend, Session,
    journal::{PreparedSend, SessionJournal, SessionView},
    status::{self, Bound, Time, away, report, times, utc},
    wire::hex,
};

/// What the status told one party so far, held against what the party then
/// does. The simulators call [`Told::check`] before every event.
#[derive(Default)]
pub(super) struct Told {
    /// The session that was read last.
    session: Option<Session>,
    /// The last time told for each step and bound.
    times: Vec<Time>,
    /// When the send that takes the peer's leg was confirmed.
    taken_at: Option<i64>,
    /// The Bitcoin chain's median time, as the session last heard it.
    median_time: Option<i64>,
    /// How many refunds and Reclaims came after a status had told when.
    pub announced: usize,
}

impl Told {
    pub fn check(&mut self, journal: &SessionJournal, event: &Event, now: i64) {
        match event {
            Event::Tick | Event::Prepared { .. } => {}
            Event::Confirmed {
                intent: Intent::UnlockLong | Intent::UnlockShort,
                momentum_timestamp,
            } => {
                self.taken_at = Some(*momentum_timestamp);
                return;
            }
            Event::BitcoinTip { median_time } => {
                self.median_time = Some(i64::from(*median_time));
                return;
            }
            _ => return,
        }
        let mut session = journal.session().clone();
        session.apply(&Event::Tick, now).unwrap();
        // Until something changes or a time passes, it says the same.
        let mut starts = self.times.iter();
        let passed = starts.any(|time| time.bound == Bound::StartsBefore && time.at <= now);
        if *event == Event::Tick && !passed && self.session.as_ref() == Some(&session) {
            return;
        }
        let view = SessionView {
            session: journal.session().clone(),
            prepared_sends: journal.prepared_sends().to_vec(),
            held: true,
        };
        let text = report(&view, now);
        let told = times(&session, &view.prepared_sends);
        let summary = session.summary();

        // Only the first line says that a session is done, and until then
        // there is always something that comes next.
        assert_eq!(text.matches("done").count(), usize::from(summary.done));
        assert_eq!(text.contains("  next: "), !summary.done, "{text}");
        assert_eq!(text.matches("  time: ").count(), told.len(), "{text}");
        assert!(told.is_empty() || !summary.done, "{text}");
        for time in &told {
            // A step that did not start in time is not told any more.
            assert!(time.bound != Bound::StartsBefore || now < time.at, "{text}");
        }
        let tells = |intent, bound| {
            let mut times = told.iter();
            times.any(|time| (time.intent, time.bound) == (intent, bound))
        };
        self.times
            .retain(|old| old.bound != Bound::StartsBefore && !tells(old.intent, old.bound));
        self.times.extend(&told);
        let last = |intent, bound| {
            let mut times = self.times.iter();
            times
                .find(|time| (time.intent, time.bound) == (intent, bound))
                .map(|time| time.at)
        };

        if let Event::Prepared { intent, .. } = event {
            let announced = match intent {
                Intent::CreateLong
                | Intent::CreateShort
                | Intent::FundBitcoin
                | Intent::UnlockShort => tells(*intent, Bound::StartsBefore),
                Intent::UnlockLong => tells(*intent, Bound::ConfirmedBefore),
                Intent::ClaimBitcoin => tells(*intent, Bound::BeforeRefund),
                // A party that was away until then was told no time.
                Intent::ReclaimLong | Intent::ReclaimShort => {
                    let from = last(*intent, Bound::From);
                    assert!(from.is_none_or(|from| from <= now), "{from:?}:\n{text}");
                    self.announced += usize::from(from.is_some());
                    true
                }
                Intent::RefundBitcoin => {
                    let from = last(*intent, Bound::FromMedianTime);
                    assert!(from < self.median_time, "{from:?}:\n{text}");
                    self.announced += usize::from(from.is_some());
                    true
                }
            };
            assert!(announced, "{intent:?} comes unannounced:\n{text}");
        }
        // The peer's NoM entry was taken by an Unlock in the time told.
        let (intent, end) = match session.role() {
            Role::Alice => (Intent::UnlockShort, summary.short),
            Role::Bob => (Intent::UnlockLong, summary.long),
        };
        if let (Some(at), Some(taken_at)) = (last(intent, Bound::ConfirmedBefore), self.taken_at) {
            assert!(end != LegEnd::Redeemed || taken_at < at, "{text}");
        }
        self.session = Some(session);
    }

    /// The peer refunds its Bitcoin at `now`. The status told no later time
    /// by which to claim it.
    pub fn refunded(&self, now: i64) {
        let mut times = self.times.iter();
        let claim = times.find(|time| time.bound == Bound::BeforeRefund);
        assert!(claim.is_none_or(|claim| claim.at <= now), "{claim:?}");
    }
}

/// When the events of a settlement happen, in v1b if it is on `bitcoin`.
fn start(bitcoin: bool) -> i64 {
    if bitcoin { bitcoin_swap::T0 } else { 40_000 }
}

/// What the journal of `role` reads before the first event of a whole
/// settlement and after each, while the session is held.
fn views(bitcoin: bool, role: Role) -> Vec<SessionView> {
    let (terms, path) = if bitcoin {
        let swap = bitcoin_swap::bitcoin_agreement();
        (Terms::V1b(swap), bitcoin_swap::path(role))
    } else {
        (terms(), machine::path(role))
    };
    let directory = directory();
    let mut journal = SessionJournal::create(&directory, role, terms).unwrap();
    let mut views = vec![SessionJournal::view(&directory).unwrap()];
    for (event, _) in path {
        assert!(journal.record(&event, start(bitcoin)).unwrap());
        views.push(SessionJournal::view(&directory).unwrap());
    }
    fs::remove_dir_all(&directory).unwrap();
    views
}

#[test]
fn a_status_says_what_comes_next_and_until_when() {
    let digest = hex::encode(&terms().digest());
    let create = "51".repeat(32);
    // Alice funded the long leg and told Bob.
    let mut alice = views(false, Role::Alice).swap_remove(6);
    assert_eq!(
        report(&alice, 40_000),
        format!(
            "Alice: long open, short not funded (agreement {digest})\n  \
               run:  a process holds this session\n  \
               next: watches the long entry\n  \
               next: waits for a message from the peer\n  \
               sent: Create of the long entry {create}, confirmed\n  \
               time: Unlock of the short entry goes out before 1970-01-01 13:51:50 UTC \
                     (in 2 h 45 min), or not at all\n  \
               time: Reclaim of the long entry goes out from 1970-01-02 03:47:10 UTC on \
                     (in 16 h 40 min), unless the peer has taken the entry\n"
        )
    );
    // Nobody ran her side since, and by now she can only take it back.
    alice.held = false;
    assert_eq!(
        report(&alice, E_LONG + 30),
        format!(
            "Alice: long open, short not funded (agreement {digest})\n  \
               run:  STOPPED, with funds at stake. Start `run` now: nothing goes on \
                     until it runs\n  \
               next: publishes the Reclaim of the long entry until it is confirmed\n  \
               next: watches the long entry\n  \
               sent: Create of the long entry {create}, confirmed\n"
        )
    );
}

/// A `run` that has stopped does no harm until the party has signed its lock.
/// From then on the status says so, and until when it can still be mended. A copy from
/// before the lock reads the same as a swap without one, and in the end as one that is
/// over. So both say that they may be such a copy.
#[test]
fn a_status_warns_of_a_stopped_run() {
    let idle = |ask: &str| {
        let copy = format!(
            "But a copy knows only what had happened when it was made: if you have lost the \
             directory, {ask}, and start nothing yet"
        );
        [
            format!("no process holds this session: nothing goes on until `run` starts. {copy}"),
            format!(
                "nothing is left to do, and this directory knows of nothing that you have \
                 locked. {copy}"
            ),
        ]
    };
    // Her bitcoin is in no balance of a NoM node.
    let idle = [
        idle("ask `ptlc-swap balance`"),
        idle(
            "look into your bitcoin wallet for what it has paid, which `ptlc-swap refund` takes \
             back with the keys of this copy, from the locktime on and unless Bob has taken it",
        ),
    ];
    let stopped = "STOPPED, with funds at stake. Start `run` now: ";
    let both = "the peer can have both legs";
    let v1b = i64::from(bitcoin_swap::bitcoin_agreement().bitcoin.locktime);
    for (bitcoin, role, until) in [
        (false, Role::Alice, E_SHORT),
        (false, Role::Bob, E_LONG),
        (true, Role::Alice, bitcoin_swap::E),
        (true, Role::Bob, v1b),
    ] {
        let now = start(bitcoin);
        let (mut told, mut overs) = (Vec::new(), 0);
        for mut view in views(bitcoin, role) {
            view.held = false;
            let report = report(&view, now);
            let run = report
                .lines()
                .find_map(|line| line.strip_prefix("  run:  "));
            let Some(run) = run else {
                assert!(view.session.summary().done, "{report}");
                continue;
            };
            let locks = [Intent::CreateLong, Intent::CreateShort, Intent::FundBitcoin];
            let mut sends = view.prepared_sends.iter();
            if !sends.any(|send| locks.contains(&send.intent)) {
                let [waits, over] = &idle[usize::from(bitcoin && role == Role::Alice)];
                assert_eq!(run, waits);
                let late = status::report(&view, now + 1_000_000);
                let is_over = late.contains("long not funded, short not funded, done");
                assert_eq!(
                    late.contains(&format!("\n  run:  {over}\n")),
                    is_over,
                    "{late}"
                );
                overs += usize::from(is_over);
                view.held = true;
                let held = status::report(&view, now + 1_000_000);
                assert!(!held.contains(over), "{held}");
                continue;
            }
            told.push(run.strip_prefix(stopped).expect(run).to_owned());
        }
        // Bob still has to say that he gives up, so his is not over by itself.
        assert_eq!(overs > 0, role == Role::Alice, "{bitcoin} {role:?}");
        // The peer can take the lock once it has `t` from Alice's Unlock, or
        // in v1a Bob's signature. In v1b, Alice needs nothing more from him.
        let last = format!("after {} ({}), {both}", utc(until), away(until, now));
        let first = match (bitcoin, role) {
            (true, Role::Bob) => &last,
            _ => "nothing goes on until it runs",
        };
        assert_eq!(told[0], first, "{told:?}");
        assert!(told.contains(&last), "{told:?}");
    }
}

#[test]
fn a_status_covers_the_bitcoin_leg() {
    let swap = bitcoin_swap::bitcoin_agreement();
    let digest = hex::encode(&swap.digest());
    let create = "53".repeat(32);
    let claim = "55".repeat(32);
    // Alice's funding has the id that her own status and a node show.
    let mut alice = views(true, Role::Alice).pop().unwrap();
    let funding: Transaction = deserialize(&alice.prepared_sends[0].signed).unwrap();
    let funding = funding.compute_txid();
    // Bob learned `t` and claims.
    assert_eq!(
        report(&views(true, Role::Bob)[10], bitcoin_swap::T0),
        format!(
            "Bob: long open, short open (agreement {digest})\n  \
               run:  a process holds this session\n  \
               next: watches the short entry\n  \
               next: publishes the Bitcoin claim until it is confirmed\n  \
               next: watches the Bitcoin output\n  \
               sent: Create of the short entry {create}, confirmed\n  \
               sent: Bitcoin claim {claim}, waiting for confirmations\n  \
               peer: Bitcoin funding {funding}\n  \
               time: Bitcoin claim should be confirmed before 2027-01-15 09:00:00 UTC \
                     (in 3 h 46 min): then the peer may refund\n  \
               time: Reclaim of the short entry goes out from 2027-01-15 08:00:30 UTC on \
                     (in 2 h 47 min), unless the peer has taken the entry\n"
        )
    );
    // A transaction has the id that a node shows, which is not the order of
    // its bytes.
    alice.held = false;
    assert_eq!(
        report(&alice, bitcoin_swap::T0),
        format!(
            "Alice: long redeemed, short redeemed, done (agreement {digest})\n  \
               sent: Bitcoin funding {}, confirmed\n  \
               sent: Unlock of the short entry {}, confirmed\n",
            funding,
            "54".repeat(32)
        )
    );
}

/// Everything the parties do along the four settlements, in the order in
/// which each is told first.
#[test]
fn every_step_has_its_words() {
    let next = |view: &SessionView, now| -> Vec<String> {
        report(view, now)
            .lines()
            .filter_map(|line| line.strip_prefix("  next: "))
            .map(str::to_owned)
            .collect()
    };
    for (bitcoin, role, told) in [
        (
            false,
            Role::Alice,
            &[
                "sends the offer",
                "waits for a message from the peer",
                "publishes the Create of the long entry until it is confirmed",
                "watches the long entry",
                "tells the peer about the long entry",
                "watches the short entry",
                "publishes the Unlock of the short entry until it is confirmed",
            ][..],
        ),
        (
            false,
            Role::Bob,
            &[
                "accepts the offer",
                "waits for a message from the peer",
                "watches the long entry",
                "publishes the Create of the short entry until it is confirmed",
                "watches the short entry",
                "tells the peer about the short entry",
                "looks for the peer's Unlock of the short entry",
                "publishes the Unlock of the long entry until it is confirmed",
            ],
        ),
        (
            true,
            Role::Alice,
            &[
                "sends the offer",
                "waits for a message from the peer",
                "publishes the Bitcoin funding until it is confirmed",
                "watches the median time of the Bitcoin chain",
                "watches the Bitcoin output",
                "tells the peer about the Bitcoin funding",
                "watches the short entry",
                "publishes the Unlock of the short entry until it is confirmed",
            ],
        ),
        (
            true,
            Role::Bob,
            &[
                "accepts the offer",
                "waits for a message from the peer",
                "watches the Bitcoin output",
                "publishes the Create of the short entry until it is confirmed",
                "watches the short entry",
                "looks for the peer's Unlock of the short entry",
                "tells the peer about the short entry",
                "publishes the Bitcoin claim until it is confirmed",
                "waits for confirmations of the Bitcoin claim",
            ],
        ),
    ] {
        let mut steps: Vec<String> = Vec::new();
        for view in views(bitcoin, role) {
            for step in next(&view, start(bitcoin)) {
                if !steps.contains(&step) {
                    steps.push(step);
                }
            }
        }
        assert_eq!(steps, told, "{role:?}");
    }

    let mut alice = views(false, Role::Alice);
    // Too late to fund, so she says so, and once she has there is no more.
    let late = report(&alice[1], 49_280);
    let lines: Vec<&str> = late.lines().skip(2).collect();
    assert_eq!(
        lines,
        ["  next: tells the peer that it gives up: too little time is left for the next step"]
    );
    let late = report(&alice[0], 49_280);
    assert_eq!(late.lines().count(), 2, "{late}");
    assert!(late.contains("long not funded, short not funded, done"));
    // Her Unlock was signed in time, and no node is known to have taken it.
    assert_eq!(
        next(&alice[9], 49_910),
        [
            "watches the long entry",
            "waits for confirmations of the Unlock of the short entry",
            "watches the short entry",
        ]
    );
    // Bob could have taken his entry back by now.
    assert_eq!(
        next(&alice[9], agreement().reclaim_from(LegId::Short)),
        [
            "watches the long entry",
            "waits for confirmations of the Unlock of the short entry",
            "watches the short entry",
            "checks whether the Unlock of the short entry is too late",
        ]
    );
    // Her Reclaim is out, and the entry is gone.
    let mut alice = alice.swap_remove(6);
    let gone = Event::Entry {
        leg: LegId::Long,
        id: LONG_ID,
        entry: None,
    };
    let reclaim = PreparedSend {
        intent: Intent::ReclaimLong,
        hash: [0x63; 32],
        confirmed: false,
        ..alice.prepared_sends[0].clone()
    };
    let signed = Event::Prepared {
        intent: reclaim.intent,
        hash: reclaim.hash,
        signed: reclaim.signed.clone(),
    };
    alice.prepared_sends.push(reclaim);
    for event in [signed, gone] {
        alice.session.apply(&event, 100_030).unwrap();
    }
    let reclaimed = report(&alice, 100_030);
    assert_eq!(
        reclaimed.lines().skip(2).collect::<Vec<_>>(),
        [
            "  next: checks whether the Reclaim of the long entry took effect",
            &format!(
                "  sent: Create of the long entry {}, confirmed",
                "51".repeat(32)
            ),
            &format!(
                "  sent: Reclaim of the long entry {}, waiting for confirmations",
                "63".repeat(32)
            ),
        ]
    );
}

/// The times of each step along the four settlements, worked out by hand
/// from the agreements' expiries, windows and margins.
#[test]
fn every_step_is_told_with_its_time() {
    use Bound::{BeforeRefund, ConfirmedBefore, From, FromMedianTime, StartsBefore};
    use Intent::{
        ClaimBitcoin, CreateLong, CreateShort, FundBitcoin, ReclaimLong, ReclaimShort,
        RefundBitcoin, UnlockLong, UnlockShort,
    };
    use bitcoin_swap::E;

    let refund = (RefundBitcoin, FromMedianTime, E + 3_600);
    let claim = (ClaimBitcoin, BeforeRefund, E + 3_600);
    let reclaim_long = (ReclaimLong, From, 100_030);
    let reclaim_short = (ReclaimShort, From, 50_030);
    let reclaim_nom = (ReclaimShort, From, E + 30);
    // What is told after up to so many events.
    type Told<'a> = &'a [(usize, &'a [(Intent, Bound, i64)])];
    let v1a_alice: Told = &[
        (2, &[(CreateLong, StartsBefore, 49_280)]),
        (8, &[(UnlockShort, StartsBefore, 49_910), reclaim_long]),
        (9, &[(UnlockShort, ConfirmedBefore, 50_000), reclaim_long]),
        (11, &[reclaim_long]),
        (12, &[]),
    ];
    let v1a_bob: Told = &[
        (3, &[(CreateShort, StartsBefore, 49_340)]),
        (6, &[reclaim_short]),
        (9, &[(UnlockLong, ConfirmedBefore, 100_000), reclaim_short]),
        (10, &[reclaim_short]),
        (12, &[]),
    ];
    let v1b_alice: Told = &[
        (2, &[(FundBitcoin, StartsBefore, E - 1_860)]),
        (4, &[refund]),
        (7, &[(UnlockShort, StartsBefore, E - 90), refund]),
        (8, &[(UnlockShort, ConfirmedBefore, E), refund]),
        (11, &[refund]),
        (12, &[]),
    ];
    let v1b_bob: Told = &[
        (4, &[(CreateShort, StartsBefore, E - 660)]),
        (12, &[claim, reclaim_nom]),
        (13, &[reclaim_nom]),
        (14, &[]),
    ];
    for (bitcoin, role, told) in [
        (false, Role::Alice, v1a_alice),
        (false, Role::Bob, v1a_bob),
        (true, Role::Alice, v1b_alice),
        (true, Role::Bob, v1b_bob),
    ] {
        let views = views(bitcoin, role);
        assert_eq!(told.last().unwrap().0, views.len() - 1, "{role:?}");
        for (steps, view) in views.iter().enumerate() {
            let expected = told.iter().find(|(last, _)| steps <= *last).unwrap().1;
            assert_eq!(
                times(&view.session, &view.prepared_sends)
                    .iter()
                    .map(|time| (time.intent, time.bound, time.at))
                    .collect::<Vec<_>>(),
                expected,
                "{role:?} in {} after {steps} events",
                if bitcoin { "v1b" } else { "v1a" }
            );
        }
    }
}

/// Bob gives an Unlock that was confirmed in time a while longer to take
/// effect.
#[test]
fn bob_reclaims_later_after_an_unlock_in_time() {
    type Unlock = fn(Option<i64>) -> Event;
    let v1a: (Unlock, usize, i64) = (machine::short_unlock, 7, E_SHORT);
    let v1b: (Unlock, usize, i64) = (bitcoin_swap::nom_unlock, 8, bitcoin_swap::E);
    for (bitcoin, (unlock, funded, expiry)) in [(false, v1a), (true, v1b)] {
        let bob = views(bitcoin, Role::Bob).swap_remove(funded);
        for (confirmed_at, from) in [
            (None, expiry + 30),
            (Some(expiry), expiry + 30),
            (Some(expiry - 1), expiry + 90),
        ] {
            let mut session = bob.session.clone();
            session
                .apply(&unlock(confirmed_at), start(bitcoin))
                .unwrap();
            let told = Time {
                intent: Intent::ReclaimShort,
                bound: Bound::From,
                at: from,
            };
            assert_eq!(times(&session, &bob.prepared_sends)[1], told);
        }
    }
}

/// The journal marks no Bitcoin transaction as confirmed. A spend of the
/// output is once the leg ended by it, and one that lost is not.
#[test]
fn a_bitcoin_spend_is_confirmed_once_it_ends_the_leg() {
    // Alice funded and signed her refund, and Bob signed his claim.
    let mut alice = views(true, Role::Alice).swap_remove(5);
    let refund = Event::Prepared {
        intent: Intent::RefundBitcoin,
        hash: [0x66; 32],
        signed: Vec::new(),
    };
    let tip = Event::BitcoinTip {
        median_time: bitcoin_swap::L + 1,
    };
    for event in [tip, refund] {
        alice.session.apply(&event, bitcoin_swap::T0).unwrap();
    }
    let funding = alice.prepared_sends[0].clone();
    alice.prepared_sends.push(PreparedSend {
        intent: Intent::RefundBitcoin,
        hash: [0x66; 32],
        ..funding.clone()
    });
    let bob = views(true, Role::Bob).swap_remove(10);

    let refund = format!("  sent: Bitcoin refund {}", "66".repeat(32));
    let claim = format!("  sent: Bitcoin claim {}", "55".repeat(32));
    for (view, line) in [(alice, refund), (bob, claim)] {
        let told = |session: Session| {
            let view = SessionView {
                session,
                prepared_sends: view.prepared_sends.clone(),
                held: true,
            };
            let report = report(&view, bitcoin_swap::T0);
            let mut lines = report.lines().map(str::to_owned);
            lines.find(|told| told.starts_with(&line)).unwrap()
        };
        assert_eq!(
            told(view.session.clone()),
            format!("{line}, waiting for confirmations")
        );
        // The output's spend is this party's own or the peer's, and final
        // two blocks deep.
        for (own, depth, state) in [
            (true, 1, ", waiting for confirmations"),
            (true, 2, ", confirmed"),
            (false, 1, ", waiting for confirmations"),
            (false, 2, ""),
        ] {
            let mut session = view.session.clone();
            let spent = Event::Funding {
                txid: funding.hash,
                vout: 1,
                confirmations: 9,
                spent: true,
                spend: Some(OutputSpend { own, depth }),
            };
            session.apply(&spent, bitcoin_swap::T0).unwrap();
            assert_eq!(told(session), format!("{line}{state}"), "{own} {depth}");
        }
    }
}

/// Every day of 800 years, counted one by one, and the times of a day.
#[test]
fn times_are_told_in_utc() {
    let (mut year, mut month, mut day) = (1970, 1, 1);
    for days in 0..2 * 146_097 {
        assert_eq!(
            utc(days * 86_400),
            format!("{year}-{month:02}-{day:02} 00:00:00 UTC")
        );
        let leap = year % 400 == 0 || (year % 4 == 0 && year % 100 != 0);
        let last = match month {
            2 if leap => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        };
        day += 1;
        if day > last {
            (month, day) = (month + 1, 1);
        }
        if month > 12 {
            (year, month) = (year + 1, 1);
        }
    }
    for (at, text) in [
        (-1, "1969-12-31 23:59:59 UTC"),
        (1_709_164_799, "2024-02-28 23:59:59 UTC"),
        (1_800_003_661, "2027-01-15 09:01:01 UTC"),
        (253_402_300_799, "9999-12-31 23:59:59 UTC"),
        // The latest expiry that an agreement may have.
        (1 << 40, "36812-02-20 00:36:16 UTC"),
    ] {
        assert_eq!(utc(at), text);
    }
}

/// A session does not learn of a refund by hand, and takes it for a claim of Bob's. Only
/// an Alice who gave bitcoin can have made one.
#[test]
fn a_loss_may_be_a_refund_by_hand() {
    let tokens = Terms::V1a(agreement());
    let bitcoin = Terms::V1b(bitcoin_swap::bitcoin_agreement());
    for (terms, role, can_be) in [
        (&tokens, Role::Alice, false),
        (&tokens, Role::Bob, false),
        (&bitcoin, Role::Alice, true),
        (&bitcoin, Role::Bob, false),
    ] {
        let loss = status::loss(terms, role);
        assert!(loss.starts_with("the peer took what"), "{loss}");
        assert_eq!(loss.contains("this is no loss"), can_be, "{loss}");
    }
}

#[test]
fn a_distance_has_its_two_largest_units() {
    for (seconds, text) in [
        (1, "1 s"),
        (59, "59 s"),
        (60, "1 min 0 s"),
        (3_599, "59 min 59 s"),
        (3_600, "1 h 0 min"),
        (86_399, "23 h 59 min"),
        (86_400, "1 d 0 h"),
        (200_000, "2 d 7 h"),
    ] {
        assert_eq!(away(1_000 + seconds, 1_000), format!("in {text}"));
        assert_eq!(away(1_000, 1_000 + seconds), format!("{text} ago"));
    }
    assert_eq!(away(1_000, 1_000), "0 s ago");
}
