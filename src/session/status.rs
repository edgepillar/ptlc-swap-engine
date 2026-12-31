//! A session in words, for its owner: where both legs stand, what the
//! runtime does next, the chain sends it signed, and the times that bound
//! the next steps. All of it comes from the journal and the clock. No node
//! is asked, so the chains may be further than this says.

use std::fmt;

use bitcoin::{Transaction, Txid, consensus::deserialize, hashes::Hash as _};

use super::{
    Action, Draft, Event, Intent, LegEnd, LegId, Role, Session, Summary, Watch,
    agreement::Terms,
    journal::{PreparedSend, SessionView},
    wire::hex,
};
use crate::nom::Hash;

impl fmt::Display for LegEnd {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::NotFunded => "not funded",
            Self::Open => "open",
            Self::LeftOpen => "not taken",
            Self::Redeemed => "redeemed",
            Self::Reclaimed => "reclaimed",
        })
    }
}

impl fmt::Display for Summary {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let end = if self.done { ", done" } else { "" };
        write!(out, "long {}, short {}{end}", self.long, self.short)
    }
}

/// What a time means for a step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Bound {
    /// The step goes out for the first time before this time, or never.
    StartsBefore,
    /// The contract takes the step only in a momentum before this time.
    ConfirmedBefore,
    /// From this time on, a refund by the peer can compete with the step.
    BeforeRefund,
    /// The step goes out from this time on.
    From,
    /// The step goes out once the Bitcoin chain's median time is past this
    /// time.
    FromMedianTime,
}

/// A time that bounds one step of a role.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Time {
    pub intent: Intent,
    pub bound: Bound,
    pub at: i64,
}

fn publishes(actions: &[Action], intent: Intent) -> bool {
    actions
        .iter()
        .any(|action| matches!(action, Action::Publish(publish) if publish.intent() == intent))
}

/// Whether one of the actions is about the send for `intent`.
fn awaits(actions: &[Action], intent: Intent) -> bool {
    publishes(actions, intent)
        || actions.iter().any(|action| {
            matches!(
                action,
                Action::Watch(
                    Watch::Confirmation { intent: watched, .. }
                        | Watch::BitcoinTx { intent: watched, .. }
                        | Watch::Verdict { intent: watched, .. }
                ) if *watched == intent
            )
        })
}

/// The times that bound what this role may still do: fund its leg, then take
/// the peer's leg or take its own back. The session has applied the tick of
/// the current time, so a step that is too late is not among its actions.
pub(super) fn times(session: &Session, sends: &[PreparedSend]) -> Vec<Time> {
    use Bound::{BeforeRefund, ConfirmedBefore, From, FromMedianTime, StartsBefore};
    use Intent::{
        ClaimBitcoin, CreateLong, CreateShort, FundBitcoin, ReclaimLong, ReclaimShort,
        RefundBitcoin, UnlockLong, UnlockShort,
    };

    let time = |intent, bound, at| Time { intent, bound, at };
    // `first` is Alice's own deadline for her Unlock, which reveals `t`.
    let (fund, first, take, back) = match session {
        Session::Alice(alice) => {
            let swap = alice.agreement();
            (
                time(CreateLong, StartsBefore, swap.alice_fund_deadline()),
                Some(swap.alice_unlock_deadline()),
                time(UnlockShort, ConfirmedBefore, swap.short.expiry),
                time(ReclaimLong, From, swap.reclaim_from(LegId::Long)),
            )
        }
        Session::Bob(bob) => {
            let swap = bob.agreement();
            (
                time(CreateShort, StartsBefore, swap.bob_fund_deadline()),
                None,
                time(UnlockLong, ConfirmedBefore, swap.long.expiry),
                time(ReclaimShort, From, bob.reclaims_from()),
            )
        }
        Session::BitcoinAlice(alice) => {
            let swap = alice.agreement();
            let locktime = i64::from(swap.bitcoin.locktime);
            (
                time(FundBitcoin, StartsBefore, swap.alice_fund_deadline()),
                Some(swap.alice_unlock_deadline()),
                time(UnlockShort, ConfirmedBefore, swap.nom.expiry),
                time(RefundBitcoin, FromMedianTime, locktime),
            )
        }
        Session::BitcoinBob(bob) => {
            let swap = bob.agreement();
            (
                time(CreateShort, StartsBefore, swap.bob_fund_deadline()),
                None,
                time(ClaimBitcoin, BeforeRefund, swap.earliest_refund()),
                time(ReclaimShort, From, bob.reclaims_from()),
            )
        }
    };
    let (summary, actions) = (session.summary(), session.actions());
    let sent = |step: &Time| sends.iter().find(|send| send.intent == step.intent);

    if sent(&fund).is_none() {
        let gave_up = actions.is_empty()
            || actions
                .iter()
                .any(|action| matches!(action, Action::Send(Draft::Abort { .. })));
        return if gave_up { Vec::new() } else { vec![fund] };
    }
    let (own, other, peers) = match session.role() {
        Role::Alice => (summary.long, summary.short, LegId::Short),
        Role::Bob => (summary.short, summary.long, LegId::Long),
    };
    let mut out = Vec::new();
    // The peer's leg can still be taken while the peer has yet to announce
    // its entry or to unlock ours, and while its entry or our own send that
    // takes it is watched.
    let takes = awaits(&actions, take.intent)
        || actions.iter().any(|action| match action {
            Action::Watch(Watch::Peer | Watch::Unlocks { .. }) => true,
            Action::Watch(Watch::Entry { leg, .. }) => *leg == peers,
            _ => false,
        });
    let taken = other == LegEnd::Redeemed || sent(&take).is_some_and(|send| send.confirmed);
    if takes && !taken {
        out.push(match first {
            Some(at) if sent(&take).is_none() => time(take.intent, StartsBefore, at),
            _ => take,
        });
    }
    if own == LegEnd::Open && sent(&back).is_none() && !publishes(&actions, back.intent) {
        out.push(back);
    }
    out
}

fn name(intent: Intent) -> &'static str {
    match intent {
        Intent::CreateLong => "Create of the long entry",
        Intent::CreateShort => "Create of the short entry",
        Intent::UnlockLong => "Unlock of the long entry",
        Intent::UnlockShort => "Unlock of the short entry",
        Intent::ReclaimLong => "Reclaim of the long entry",
        Intent::ReclaimShort => "Reclaim of the short entry",
        Intent::FundBitcoin => "Bitcoin funding",
        Intent::ClaimBitcoin => "Bitcoin claim",
        Intent::RefundBitcoin => "Bitcoin refund",
    }
}

fn entry(leg: LegId) -> &'static str {
    match leg {
        LegId::Long => "long entry",
        LegId::Short => "short entry",
    }
}

/// What the runtime does for one of the actions, unless another of them
/// already says it.
fn step(action: &Action, actions: &[Action]) -> Option<String> {
    Some(match action {
        Action::Send(draft) => match draft {
            Draft::Offer => "sends the offer".to_owned(),
            Draft::Accept => "accepts the offer".to_owned(),
            Draft::LongFunded { .. } => "tells the peer about the long entry".to_owned(),
            Draft::ShortFunded { .. } | Draft::NomFunded { .. } => {
                "tells the peer about the short entry".to_owned()
            }
            Draft::BtcFunded => "tells the peer about the Bitcoin funding".to_owned(),
            Draft::Abort { reason } => format!("tells the peer that it gives up: {reason}"),
        },
        Action::Publish(publish) => {
            format!(
                "publishes the {} until it is confirmed",
                name(publish.intent())
            )
        }
        Action::Watch(watch) => match watch {
            Watch::Peer => "waits for a message from the peer".to_owned(),
            Watch::Entry { leg, .. } => format!("watches the {}", entry(*leg)),
            Watch::Confirmation { intent, .. } | Watch::BitcoinTx { intent, .. } => {
                if publishes(actions, *intent) {
                    return None;
                }
                format!("waits for confirmations of the {}", name(*intent))
            }
            Watch::Verdict { intent, .. } => {
                format!("checks whether the {} took effect", name(*intent))
            }
            Watch::Lapse { leg, .. } => {
                format!(
                    "checks whether the Unlock of the {} is too late",
                    entry(*leg)
                )
            }
            Watch::Unlocks { leg, .. } => {
                format!("looks for the peer's Unlock of the {}", entry(*leg))
            }
            Watch::Funding { .. } => "watches the Bitcoin output".to_owned(),
            Watch::BitcoinTip => "watches the median time of the Bitcoin chain".to_owned(),
        },
    })
}

/// A chain send with its hash as nodes and explorers show it.
fn sent(send: &PreparedSend, summary: &Summary, actions: &[Action]) -> String {
    let awaited = awaits(actions, send.intent);
    let (hash, confirmed) = match send.intent {
        // The journal marks no Bitcoin transaction as confirmed. The
        // session waits for the funding until it is, and one spend of it
        // decides how the leg ends.
        Intent::FundBitcoin => (txid(&send.hash), !awaited),
        Intent::ClaimBitcoin => (txid(&send.hash), summary.long == LegEnd::Redeemed),
        Intent::RefundBitcoin => (txid(&send.hash), summary.long == LegEnd::Reclaimed),
        _ => (hex::encode(&send.hash), send.confirmed),
    };
    let state = match (confirmed, awaited) {
        (true, _) => ", confirmed",
        (false, true) => ", waiting for confirmations",
        (false, false) => "",
    };
    format!("{} {hash}{state}", name(send.intent))
}

fn txid(hash: &Hash) -> String {
    Txid::from_byte_array(*hash).to_string()
}

/// `at`, in seconds since 1970, as a date and time.
pub fn utc(at: i64) -> String {
    const DAY: i64 = 24 * 60 * 60;
    let leap = |year: i64| i64::from(year % 4 == 0 && (year % 100 != 0 || year % 400 == 0));
    let (days, second) = (at.div_euclid(DAY), at.rem_euclid(DAY));
    // The calendar repeats itself every 400 years, which are 146,097 days.
    let mut year = 1970 + 400 * days.div_euclid(146_097);
    let mut day = days.rem_euclid(146_097);
    while day >= 365 + leap(year) {
        day -= 365 + leap(year);
        year += 1;
    }
    let mut month = 1;
    for length in [31, 28 + leap(year), 31, 30, 31, 30, 31, 31, 30, 31, 30] {
        if day < length {
            break;
        }
        day -= length;
        month += 1;
    }
    format!(
        "{year:04}-{month:02}-{:02} {:02}:{:02}:{:02} UTC",
        day + 1,
        second / 3_600,
        second / 60 % 60,
        second % 60
    )
}

/// How far `at` is from `now`, in its two largest units.
pub fn away(at: i64, now: i64) -> String {
    let seconds = at.abs_diff(now);
    let (minutes, hours, days) = (seconds / 60, seconds / 3_600, seconds / 86_400);
    let length = if days > 0 {
        format!("{days} d {} h", hours % 24)
    } else if hours > 0 {
        format!("{hours} h {} min", minutes % 60)
    } else if minutes > 0 {
        format!("{minutes} min {} s", seconds % 60)
    } else {
        format!("{seconds} s")
    };
    if at > now {
        format!("in {length}")
    } else {
        format!("{length} ago")
    }
}

fn bound(time: &Time, now: i64) -> String {
    let (name, at) = (name(time.intent), utc(time.at));
    let away = away(time.at, now);
    match time.bound {
        Bound::StartsBefore => format!("{name} goes out before {at} ({away}), or not at all"),
        Bound::ConfirmedBefore => format!("{name} has to be confirmed before {at} ({away})"),
        Bound::BeforeRefund => {
            format!("{name} should be confirmed before {at} ({away}): then the peer may refund")
        }
        Bound::From => {
            format!("{name} goes out from {at} on ({away}), unless the peer has taken the entry")
        }
        // The median time follows the blocks, not this clock.
        Bound::FromMedianTime => format!(
            "{name} goes out once the median time of the Bitcoin chain is past {at}, if the \
             output is still there"
        ),
    }
}

/// What a party reads of a session that is a loss ([`Summary::is_loss`]). A session does not
/// learn of a refund by hand, and takes it for a claim of Bob's.
pub fn loss(terms: &Terms, role: Role) -> String {
    let by_hand = match (terms, role) {
        (Terms::V1b(_), Role::Alice) => {
            ". If you have taken the bitcoin back yourself with `ptlc-swap refund`, this is no loss: \
             look at your wallet"
        }
        _ => "",
    };
    format!(
        "the peer took what this party had locked, and this party did not take the peer's leg. If \
         someone else unlocked that for it, the payout is in its account{by_hand}"
    )
}

/// What this directory cannot say if it is a copy from before its party's lock. It then
/// reads as if nothing were locked, and in the end as if the swap were over.
fn if_a_copy(session: &Session) -> String {
    // No NoM node knows of her bitcoin.
    let ask = match (session.terms(), session.role()) {
        (Terms::V1b(_), Role::Alice) => {
            "look into your bitcoin wallet for what it has paid, which `ptlc-swap refund` takes \
             back with the keys of this copy, from the locktime on and unless Bob has taken it,"
        }
        _ => "ask `ptlc-swap balance`,",
    };
    format!(
        "But a copy knows only what had happened when it was made: if you have lost the \
         directory, {ask} and start nothing yet"
    )
}

/// What it means that no process runs the session, whose next steps are bound by
/// `times`. Whoever looks may think that a stopped program does no harm.
fn stopped(session: &Session, at_stake: bool, times: &[Time], now: i64) -> String {
    if !at_stake {
        return format!(
            "no process holds this session: nothing goes on until `run` starts. {}",
            if_a_copy(session)
        );
    }
    let ends = |time: &&Time| matches!(time.bound, Bound::ConfirmedBefore | Bound::BeforeRefund);
    let why = match times.iter().find(ends) {
        Some(time) => format!(
            "after {} ({}), the peer can have both legs",
            utc(time.at),
            away(time.at, now)
        ),
        None => "nothing goes on until it runs".to_owned(),
    };
    format!("STOPPED, with funds at stake. Start `run` now: {why}")
}

/// The session of `view` at time `now`, one fact per line.
pub fn report(view: &SessionView, now: i64) -> String {
    // The runtime starts every round with this tick. It is never refused.
    let mut session = view.session.clone();
    let _ = session.apply(&Event::Tick, now);
    let (summary, actions) = (session.summary(), session.actions());
    let sends = &view.prepared_sends;
    let times = times(&session, sends);
    let locks = [Intent::CreateLong, Intent::CreateShort, Intent::FundBitcoin];
    let locked = sends.iter().any(|send| locks.contains(&send.intent));

    let mut lines = vec![format!(
        "{:?}: {summary} (agreement {})",
        session.role(),
        hex::encode(&session.digest())
    )];
    match (view.held, summary.done) {
        (true, _) => lines.push("  run:  a process holds this session".to_owned()),
        (false, false) => {
            lines.push(format!(
                "  run:  {}",
                stopped(&session, locked, &times, now)
            ));
        }
        (false, true) if !locked => lines.push(format!(
            "  run:  nothing is left to do, and this directory knows of nothing that you have \
             locked. {}",
            if_a_copy(&session)
        )),
        (false, true) => {}
    }
    if summary.is_loss(session.role()) {
        let loss = loss(&session.terms(), session.role());
        lines.push(format!("  loss: {loss}"));
    }
    let next = actions.iter().filter_map(|action| step(action, &actions));
    lines.extend(next.map(|step| format!("  next: {step}")));
    let signed = sends.iter().map(|send| sent(send, &summary, &actions));
    lines.extend(signed.map(|send| format!("  sent: {send}")));
    // Alice may have to ask him for it, if her wallet has lost its history.
    let funding = session.bitcoin_claim().map(|claim| claim.funding);
    if let Some(funding) = funding.and_then(|bytes| deserialize::<Transaction>(bytes).ok()) {
        lines.push(format!(
            "  peer: Bitcoin funding {}",
            funding.compute_txid()
        ));
    }
    lines.extend(
        times
            .iter()
            .map(|time| format!("  time: {}", bound(time, now))),
    );
    lines.join("\n") + "\n"
}
