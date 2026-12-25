//! More NoM nodes that get this party's blocks.
//!
//! A go-zenon node hands a block to its own peers only (see
//! [`trial`](super::trial)). Unless one of those is a pillar, no momentum
//! takes it, and a peer that keeps a block to itself can hold back an Unlock
//! that shows `t`. So each round gives every block of the account that waits at
//! the party's own node to these nodes too. It is enough if one of them has a
//! pillar for a peer.
//!
//! They are trusted with nothing. Bob may ask them for an Unlock that his own
//! node does not show ([`seek`](super::seek)), and checks what they say. What else
//! the engine knows of the chain comes from
//! the party's own node alone. A block goes to them only once that node has it,
//! and has given it to its own peers, so `t` is out no sooner than without them.

use std::time::{Duration, Instant};

use super::{Runtime, RuntimeError, Transport, clock, nodes, since};
use crate::{
    http::Limits,
    nom::{
        Hash,
        block::signed_form,
        client::{NomClient, NomError},
    },
    session::agreement::Terms,
};

/// How long such a node may take for an answer. The round waits for it.
pub const LIMITS: Limits = Limits {
    connect_timeout: Duration::from_secs(2),
    io_timeout: Duration::from_secs(2),
    request_timeout: Duration::from_secs(2),
    max_body: 8 << 20,
};
/// How many of them a party may have.
pub const MOST: usize = 4;
/// How long one that did not answer is left alone, or whose answers of a minute
/// took longer than [`SLOW`] together, and when a block that still waits is
/// given to one again. It may have lost its pool.
const AGAIN: Duration = Duration::from_secs(60);
pub(super) const SLOW: Duration = Duration::from_secs(3);
/// How many refused blocks are kept in mind for each. Few wait at a time.
const REFUSALS: usize = 8;

/// One of these nodes.
pub(super) struct Further {
    pub(super) node: NomClient,
    /// Whether it is on the agreed chain, once it has said so.
    fits: Option<bool>,
    /// When it last did not answer in time.
    silent: Option<Instant>,
    /// The blocks that it has taken, and when.
    taken: Vec<(Hash, Instant)>,
    /// The last blocks that it has refused.
    refused: Vec<Hash>,
    /// How long its answers took since a moment less than a minute ago.
    took: (Instant, Duration),
    /// The entry whose Unlock was looked for here, and the height of the
    /// contract at which that goes on.
    pub(super) sought: Option<(Hash, u64)>,
}

impl Further {
    pub(super) fn new(node: NomClient) -> Self {
        Self {
            node,
            fits: None,
            silent: None,
            taken: Vec::new(),
            refused: Vec::new(),
            took: (clock(), Duration::ZERO),
            sought: None,
        }
    }

    /// Whether it is on the agreed chain. One that is not is an error once.
    pub(super) fn fits(&mut self, terms: &Terms) -> Result<bool, RuntimeError> {
        if let Some(fits) = self.fits {
            return Ok(fits);
        }
        let checked = nodes::check_nom(terms, &self.node);
        match &checked {
            Err(error) if error.is_transient() => self.silent = Some(clock()),
            _ => self.fits = Some(checked.is_ok()),
        }
        checked.map(|()| true)
    }

    /// Whether it did not answer lately, or too slowly.
    pub(super) fn is_left_alone(&self) -> bool {
        self.silent.is_some_and(|at| since(at) < AGAIN)
    }

    pub(super) fn leave_alone(&mut self) {
        self.silent = Some(clock());
    }

    /// Give it `block`, unless it has it or is left alone.
    pub(super) fn give(
        &mut self,
        terms: &Terms,
        hash: Hash,
        block: &[u8],
    ) -> Result<(), RuntimeError> {
        let started = clock();
        let lately = |at: &Instant| since(*at) < AGAIN;
        self.taken.retain(|(_, at)| lately(at));
        let has = self.taken.iter().any(|(taken, _)| *taken == hash);
        if has || self.is_left_alone() || !self.fits(terms)? {
            return Ok(());
        }
        let given = self.node.publish_raw(block);
        let refuses = matches!(given, Err(NomError::Rpc { .. }));
        if !lately(&self.took.0) {
            self.took = (clock(), Duration::ZERO);
        }
        self.took.1 += since(started);
        if given.is_err() && !refuses || self.took.1 > SLOW {
            self.leave_alone();
            self.took.1 = Duration::ZERO;
        }
        // One that is a momentum behind takes the block in the next round, and
        // one that is ahead may have it in a momentum by now.
        if refuses && !self.refused.contains(&hash) {
            self.refused.push(hash);
            if self.refused.len() > REFUSALS {
                self.refused.remove(0);
            }
            return Ok(());
        }
        given?;
        self.taken.push((hash, clock()));
        Ok(())
    }
}

impl<T: Transport> Runtime<T> {
    /// Give the blocks of this party to these NoM nodes too. Fails if one of
    /// them says that it is on another chain, unless the party has funds at
    /// stake: then that node gets no block, and cannot keep the party from what
    /// it still has to do. One that does not answer is asked again later.
    pub fn also_send_to(&mut self, nodes: Vec<NomClient>) -> Result<(), RuntimeError> {
        for node in nodes {
            let mut further = Further::new(node);
            match further.fits(&self.terms) {
                Err(error) if error.is_transient() || self.at_stake() => {
                    self.say(self.further.len(), &error);
                }
                checked => _ = checked?,
            }
            self.further.push(further);
        }
        Ok(())
    }

    fn say(&mut self, index: usize, why: &RuntimeError) {
        self.notes.push(format!(
            "further NoM node {} does not take this party's blocks now: {why}",
            index + 1
        ));
    }

    /// Give every block of the account that waits at the party's own node to
    /// the further nodes, the lowest first.
    pub(super) fn spread(&mut self) {
        if self.further.is_empty() {
            return;
        }
        // Its own node's errors show elsewhere.
        let Ok(Some(waiting)) = self.waiting() else {
            return;
        };
        for block in waiting.blocks() {
            let Some(bytes) = signed_form(block.json.get()) else {
                continue;
            };
            for index in 0..self.further.len() {
                let given = self.further[index].give(&self.terms, block.hash, &bytes);
                if let Err(error) = given {
                    self.say(index, &error);
                }
            }
        }
    }
}
