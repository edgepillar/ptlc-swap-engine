//! What time it is for the session.
//!
//! The session judges its deadlines by the local clock, and for good: once Bob
//! has read that he can answer no more, he stops looking for Alice's Unlock.
//! One wrong reading is enough for that. A computer that starts can show a
//! time that is hours ahead, until it has asked the network for the right one,
//! and a `run` that starts with it reads that.
//!
//! The chain has a clock too. The session of a party with funds at stake is
//! told no time that is more than the agreement's `skew` ahead of the newest
//! momentum and what has passed since this process first saw that. Each time
//! from which the session takes an entry as expired is at least `skew` after
//! the expiry, so the contract takes it as expired by then too.
//!
//! The session can be behind the local clock by this, and far behind while the
//! node is down:
//! - What it decides by its time is about the NoM entries, and the contract
//!   judges those by the chain's time. A refund of bitcoin goes by the time of
//!   Bitcoin's chain.
//! - A deadline that protects the party itself has to hold by the local clock as
//!   well. After its first send, that is Alice's for showing `t`
//!   ([`Runtime::keeps_t_back`]).

use std::time::{Duration, Instant};

use super::{Runtime, Transport, clock, since};
use crate::nom::client::NomClient;

/// How often a node that answers is asked for its newest momentum.
const AGAIN: Duration = Duration::from_secs(60);

/// The latest time that the chain has shown, and when this process saw it.
#[derive(Clone, Copy, Debug)]
pub(super) struct ChainTime {
    time: i64,
    seen: Instant,
    /// When a node last answered. Until then, `time` is the session's own.
    answered: Option<Instant>,
}

impl ChainTime {
    /// Until a node has answered, it goes on from the `last` time of the session.
    pub(super) fn new(last: i64) -> Self {
        Self {
            time: last,
            seen: clock(),
            answered: None,
        }
    }

    /// The latest time that the local clock may show, if the two may differ by
    /// `skew`. The session's own time has that in it already, and a process that
    /// starts again and again must not add it each time.
    pub(super) fn latest(&self, skew: i64) -> i64 {
        let passed = i64::try_from(since(self.seen).as_secs()).unwrap_or(i64::MAX);
        let skew = self.answered.map_or(0, |_| skew);
        self.time.saturating_add(passed).saturating_add(skew)
    }

    /// The newest momentum is from this time. One that has been seen before says
    /// nothing new.
    pub(super) fn read(&mut self, time: i64) {
        if self.answered.is_none() || time > self.time {
            (self.time, self.seen) = (time, clock());
        }
        self.answered = Some(clock());
    }
}

impl<T: Transport> Runtime<T> {
    /// Ask the node for the chain's time, once a minute, and at once if the local
    /// clock is further ahead than it can be. It may be right: a computer that
    /// has slept has not counted that time. No answer is no error here: the next
    /// round asks again.
    pub(super) fn read_the_chain_s_time(&mut self, now: i64) {
        let is_ahead = now > self.chain_time.latest(self.terms.skew());
        let lately = |answered: Instant| since(answered) < AGAIN;
        if !self.at_stake() || !is_ahead && self.chain_time.answered.is_some_and(lately) {
            return;
        }
        let head = self.nodes.nom().map(NomClient::frontier_momentum);
        if let Ok(Ok(head)) = head {
            let time = i64::try_from(head.timestamp).unwrap_or(i64::MAX);
            self.chain_time.read(time);
        }
    }

    /// The time for the session, when the local clock says `now`. Before a party
    /// has sent anything, no deadline can cost it a leg, and that is the time.
    pub(super) fn session_time(&mut self, now: i64) -> i64 {
        if !self.at_stake() {
            self.chain_time = ChainTime::new(now);
        }
        now.min(self.chain_time.latest(self.terms.skew()))
    }
}

#[cfg(test)]
mod tests {
    use std::rc::Rc;

    use super::*;
    use crate::simulated;

    /// No pillar makes a momentum for a while. The node still answers, and is
    /// asked once a minute, not in every round.
    #[test]
    fn a_chain_that_stands_still_counts_as_an_answer() {
        let _stay = simulated::enter(1, Rc::new(|_, _, _| unreachable!()));
        let mut chain = ChainTime::new(4_000);
        for _ in 0..3 {
            chain.read(5_000);
            assert_eq!(chain.answered.map(since), Some(Duration::ZERO));
            simulated::advance(2 * AGAIN);
        }
        // What has passed since the momentum counts all the same.
        assert_eq!(chain.latest(0), 5_000 + 6 * 60);
    }
}
