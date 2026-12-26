//! Whether what a party sends gets into the chain at all.
//!
//! A go-zenon node hands a block that comes in over its RPC to the peers it
//! is connected to, and they keep it to themselves
//! ([`broadcaster.go`](https://github.com/zenon-network/go-zenon/blob/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254/protocol/broadcaster.go)
//! and [`chain_bridge.go`](https://github.com/zenon-network/go-zenon/blob/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254/protocol/chain_bridge.go)
//! at e4d3b59). Only a pillar among those peers can confirm it, or one that
//! connects to them later. A node without such a peer follows the chain like
//! any other and takes every block, and nothing says that they get nowhere.
//!
//! For most sends that costs time only. But Alice's Unlock shows `t` to every
//! node that has it. If no momentum takes it before the entry expires, Bob
//! can end up with both legs. So before she locks bitcoin, and before her
//! first Unlock, a momentum has to have taken a block of her account a short
//! while ago. In v1a that is mostly her Create. Otherwise she sends a block
//! that moves nothing, a trial, and waits for that.
//!
//! What her node shows of the account says so, not this process's memory: a
//! branch that loses takes such a block back. But it has to be a block of this
//! process, since an earlier one may have used another node.
//!
//! A block can get into the chain although the way is closed: a node hands its
//! whole pool to a new peer, also the blocks that it got from others. So one
//! that had to wait for long says nothing of the next one.

use super::{
    Loose, REPLACE_AFTER, Runtime, RuntimeError, Transport, keystore::random, outbid::Waiting,
    short,
};
use crate::{
    nom::{
        Address, Hash, ZNN,
        block::{Position, Template},
        client::{Confirmation, PlasmaQuote},
    },
    session::{
        Intent, Publish,
        agreement::{MOMENTUM, Terms},
        journal::PreparedSend,
    },
};

/// For how many seconds a block that got into the chain vouches for the next
/// one.
const FRESH: i64 = 600;
/// A block that waited for longer than so many seconds does not, or for longer
/// than `confirm` if that is more.
const SLOW: u64 = 300;
/// For so many seconds before Alice's last moment to unlock there may be too little
/// time left for a trial: `confirm`, within these bounds.
const NO_TIME: (u64, u64) = (60, 300);
/// What a party has to know whose blocks no momentum takes.
pub(super) const PEERS: &str = "a node hands a block only to the peers that it is connected to, \
                                so a pillar has to be one of them";

/// What this process knows of the way into the chain.
#[derive(Debug, Default)]
pub(super) struct Way {
    /// The trial that waits for a momentum.
    trial: Option<Loose>,
    /// The height of the last momentum that took a block which had waited for
    /// too long.
    slow: Option<u64>,
    /// What each trial of this process carries. Two processes that sign the same
    /// send at the same place make the same block, so nothing else would tell
    /// whose it is.
    pub(super) tag: [u8; 8],
    /// The blocks that were journaled when this process started.
    inherited: Vec<Hash>,
    /// Tests of something else do without trials.
    #[cfg(test)]
    pub(super) assumed: bool,
}

/// The blocks of `sends`, with those that they replaced.
fn blocks_of(sends: &[PreparedSend]) -> impl Iterator<Item = Hash> {
    sends.iter().flat_map(|send| {
        let earlier = send.earlier.iter().map(|(hash, _)| *hash);
        earlier.chain([send.hash])
    })
}

impl Way {
    /// For a process that starts with these `sends` in its journal.
    pub(super) fn new(sends: &[PreparedSend]) -> std::io::Result<Self> {
        let mut way = Self {
            inherited: blocks_of(sends).collect(),
            ..Self::default()
        };
        way.tag.copy_from_slice(&random()?[..8]);
        Ok(way)
    }
}

/// A send that moves nothing, from an account to itself, with the `tag` of its
/// process.
pub(super) fn template(position: Position, own: Address, tag: [u8; 8]) -> Template {
    Template::send(position, own, [0; 32], ZNN, tag.to_vec())
}

impl<T: Transport> Runtime<T> {
    /// Whether `publish` may go out as far as `t` is concerned: Alice's first
    /// Unlock shows it, and may only if her blocks get into the chain.
    pub(super) fn may_show_t(&mut self, publish: Publish, now: i64) -> Result<bool, RuntimeError> {
        let shows = publish.intent() == Intent::UnlockShort && !self.session().revealed();
        Ok(!shows || self.gets_into_the_chain(Intent::UnlockShort, now)?)
    }

    /// Whether Alice's blocks get into the chain, as far as the last one that
    /// did says. Without a fresh one she tries, and `step` waits.
    pub(super) fn gets_into_the_chain(
        &mut self,
        step: Intent,
        now: i64,
    ) -> Result<bool, RuntimeError> {
        #[cfg(test)]
        if self.way.assumed {
            return Ok(true);
        }
        let Some(waiting) = self.waiting()? else {
            return Ok(false);
        };
        // Any block of the trial can be the one that got in.
        if let Some(taken) = waiting.taken()
            && let Some(trial) = self.way.trial
            && trial.first < Some(taken.momentum_height)
        {
            self.way.trial = None;
            self.note_wait(trial.first, taken);
        }
        if self.vouches(&waiting, step, now)? {
            self.way.trial = None;
            return Ok(true);
        }
        self.try_the_way(step, &waiting, now)?;
        Ok(false)
    }

    /// A momentum took a block that the node was first seen to hold at the
    /// height `first`, or one in its place.
    pub(super) fn note_wait(&mut self, first: Option<u64>, taken: Confirmation) {
        let waited = first.map_or(0, |first| taken.momentum_height.saturating_sub(first));
        if waited > self.terms.confirm().max(SLOW) / MOMENTUM {
            self.way.slow = Some(taken.momentum_height);
            self.notes.push(format!(
                "the last block of this account waited for {waited} momentums; {PEERS}"
            ));
        }
    }

    /// Whether a momentum took a block of the account in the last ten minutes.
    ///
    /// An earlier process may have used another node, and a momentum may take what
    /// it sent there after this one has started. So only a trial with this process's
    /// tag, or a send that it has journaled itself, says something of its own node.
    /// No clock can tell that.
    ///
    /// But an Unlock that is journaled may be out, and a branch may have dropped it
    /// since. If a process comes back to that shortly before the deadline, a trial
    /// could take the time that is left, so any such block is enough then. If the
    /// Unlock never left, and this node has no way into the chain, Alice shows `t`
    /// for nothing.
    fn vouches(&self, waiting: &Waiting, step: Intent, now: i64) -> Result<bool, RuntimeError> {
        let Some(taken) = waiting.taken() else {
            return Ok(false);
        };
        if self.way.slow == Some(taken.momentum_height) {
            return Ok(false);
        }
        let mut journaled = self.journal.prepared_sends().iter();
        let deadline = match &self.terms {
            Terms::V1a(agreement) => agreement.alice_unlock_deadline(),
            Terms::V1b(agreement) => agreement.alice_unlock_deadline(),
        };
        let no_time = self.terms.confirm().clamp(NO_TIME.0, NO_TIME.1);
        let hurries = journaled.any(|send| send.intent == step)
            && self.way.trial.is_none()
            && now >= deadline.saturating_sub_unsigned(no_time);
        let is_ours = waiting.newest_taken().is_some_and(|(hash, data)| {
            let is_new = !self.way.inherited.contains(&hash);
            let mut sent = blocks_of(self.journal.prepared_sends());
            data == self.way.tag || is_new && sent.any(|block| block == hash)
        });
        let head = self.nodes.nom()?.frontier_momentum()?;
        let chain_time = i64::try_from(head.timestamp).unwrap_or(i64::MAX);
        Ok((hurries || is_ours) && chain_time.saturating_sub(taken.momentum_timestamp) <= FRESH)
    }

    /// Send a trial, unless a block of the account waits already: that one says
    /// as much.
    fn try_the_way(
        &mut self,
        step: Intent,
        waiting: &Waiting,
        now: i64,
    ) -> Result<(), RuntimeError> {
        if let Some(lowest) = waiting.blocks().first() {
            let known = self.way.trial.filter(|trial| waiting.has(&trial.hash));
            let mut trial = known.unwrap_or_else(|| Loose::new(lowest.hash));
            let again = self.again(&mut trial, "trial", now);
            self.way.trial = Some(trial);
            return again;
        }
        // The node has refused the last one, or has lost it.
        if let Some(trial) = &mut self.way.trial {
            trial.misses += 1;
            if trial.misses < REPLACE_AFTER {
                return Ok(());
            }
        }
        let own = self.keys.account().address();
        let (pay, tag) = (PlasmaQuote::with_margin, self.way.tag);
        let block = self.sign(|position| template(position, own, tag), pay, None)?;
        // Before the node answers: if it refuses this one, the next waits.
        self.way.trial = Some(Loose::new(block.hash()));
        self.notes.push(format!(
            "holding {step:?}: first a trial, block {} that moves nothing, has to get into a \
             momentum",
            short(&block.hash())
        ));
        Ok(self.nodes.nom()?.publish(&block)?)
    }
}
