//! An Unlock that the party's own node does not show.
//!
//! Bob learns `t` from Alice's Unlock of his entry alone, and has to answer it
//! in time. His own node shows it to him, unless the node is behind, cut off or
//! down, cannot show what the contract received, or hides the block. Then:
//! - he asks the nodes of `--also-rpc` for it, once a minute. They are trusted
//!   with nothing here either. The session takes `t` only if it fits the
//!   agreement, so such a node can keep an Unlock to itself, and make none up.
//!   What it says of confirmations does not count, nor does a call in a form
//!   that no node confirms, and a long or slow answer costs him some seconds;
//! - his own search goes back in Alice's account to where his entry began. A
//!   new process otherwise leaves out what was confirmed before it started,
//!   since the contract's receives have it;
//! - he reads that he may miss an Unlock, and until when he can answer one.

use std::time::{Duration, Instant};

use super::{
    Runtime, RuntimeError, SCAN_PAGE, Transport, UNLISTED_FOR, clock, nodes, since,
    spread::{Further, SLOW},
    unlock_event,
};
use crate::{
    nom::{
        Hash, PTLC_CONTRACT,
        abi::{self, PointType},
        client::{NomClient, NomError, ObservedBlock},
    },
    session::{Awaited, Event, LegId, Summary, agreement::Terms, status::utc},
};

/// So many rounds running have to go wrong. One can fail by itself.
const ROUNDS: u32 = 3;
/// A node may take so long to come back before the party reads of it.
const PATIENCE: Duration = Duration::from_secs(60);
/// How often the further nodes are asked.
const AGAIN: Duration = Duration::from_secs(60);
/// How many pages a search goes back.
const PAGES_BACK: usize = 100;
/// How many pages of the contract's blocks one question to a further node reads.
const PAGES: usize = 64;

/// What Bob knows of his search.
#[derive(Debug, Default)]
pub(super) struct Search {
    /// The contract has made his entry, and it is missing now.
    pub(super) missing: bool,
    /// The contract's receives were read in this round, to their end.
    pub(super) complete: bool,
    /// In how many rounds running he could have missed an Unlock, and since
    /// when.
    blind: Option<(u32, Instant)>,
    /// In how many rounds running his node answered, and showed that his entry
    /// is gone and no Unlock of it.
    hidden: u32,
    /// Whether his search in Alice's account has to go back, and whether it
    /// did.
    pub(super) back: Option<bool>,
    /// When he last asked the further nodes, and whether his entry was gone
    /// then.
    asked: Option<(Instant, bool)>,
    /// Since when, at the end, his node has not shown whether a party that took
    /// no leg was paid all the same.
    unsure: Option<Instant>,
}

/// Where a search among the contract's blocks at a further node goes on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Sought {
    pub(super) entry: Hash,
    pub(super) next: u64,
    /// The page at that height has failed once.
    pub(super) failed: bool,
}

/// The lowest height above every block that is `below`, looking from the
/// `frontier` down, one page at a time. `read(start, count)` returns the blocks
/// from `start` on.
pub(super) fn height_above<E>(
    frontier: Option<u64>,
    mut read: impl FnMut(u64, u64) -> Result<Vec<ObservedBlock>, E>,
    below: impl Fn(&ObservedBlock) -> bool,
    pages: usize,
) -> Result<u64, E> {
    let Some(mut end) = frontier.filter(|height| *height > 0) else {
        return Ok(1);
    };
    for _ in 0..pages {
        let start = end.saturating_sub(SCAN_PAGE - 1).max(1);
        let blocks = read(start, end - start + 1)?;
        let highest = blocks.iter().filter(|block| below(block));
        if let Some(height) = highest.map(|block| block.height).max() {
            return Ok(height + 1);
        }
        if start == 1 {
            return Ok(1);
        }
        end = start - 1;
    }
    Ok(end + 1)
}

/// The lowest height of an account from which on momentums at `since` or above
/// hold its blocks, or none yet. It looks back [`PAGES_BACK`] pages at most.
pub(super) fn from_momentum<E>(
    frontier: Option<u64>,
    read: impl FnMut(u64, u64) -> Result<Vec<ObservedBlock>, E>,
    since: u64,
) -> Result<u64, E> {
    let is_older = |block: &ObservedBlock| {
        let confirmed = block.confirmation.as_ref();
        confirmed.is_some_and(|confirmed| confirmed.momentum_height < since)
    };
    height_above(frontier, read, is_older, PAGES_BACK)
}

/// The height of the contract's receive of the Create that made entry `id`.
fn made_at(node: &NomClient, id: &Hash) -> Result<Option<u64>, NomError> {
    let create = node.account_block(id)?;
    let receive = create.and_then(|create| create.paired());
    Ok(receive.map(|receive| receive.height))
}

/// The Unlock of entry `id` that a further node shows as `block`. A node confirms
/// a call in one form only, and nothing else counts: whoever runs this node may
/// have made it as long as they like. Nor does what it says of confirmations.
fn shown_unlock(leg: LegId, id: &Hash, block: &ObservedBlock) -> Option<Event> {
    let mut event = unlock_event(leg, id, block, u64::MAX)?;
    let Event::UnlockSend {
        data, confirmed_at, ..
    } = &mut event
    else {
        return None;
    };
    *confirmed_at = None;
    let call = abi::decode_unlock(data)?;
    let point = match call.witness.len() {
        32 => PointType::Secp256k1Point,
        _ => PointType::Bip340,
    };
    let canonical = match call.destination {
        None => abi::unlock(&call.id, point, &call.witness),
        Some(paid) => abi::proxy_unlock(&call.id, &paid, point, &call.witness),
    };
    (canonical.ok()? == *data).then_some(event)
}

impl Further {
    /// The Unlocks of entry `id` that this node shows among the contract's
    /// receives, whoever sent them. One question takes [`SLOW`] and one answer
    /// more at most, or two answers if they are slower than that.
    pub(super) fn unlocks(
        &mut self,
        terms: &Terms,
        leg: LegId,
        id: &Hash,
    ) -> Result<Vec<Event>, RuntimeError> {
        if !self.fits(terms)? {
            return Ok(Vec::new());
        }
        let mut found = Vec::new();
        let read = self.received(id, |receive| {
            let send = receive.paired();
            found.extend(send.and_then(|send| shown_unlock(leg, id, &send)));
        });
        match read {
            // What an earlier page has shown counts all the same.
            Err(error) if found.is_empty() => Err(error.into()),
            _ => Ok(found),
        }
    }

    /// Let `see` have the contract's blocks from the one that made entry `id` on.
    /// A question goes on where the last one stopped. Once it was at the end, the
    /// next one begins again: a reorganization can put other blocks there, and
    /// make the entry at another height. A page that fails twice running is
    /// passed over until then.
    fn received(&mut self, id: &Hash, mut see: impl FnMut(ObservedBlock)) -> Result<(), NomError> {
        let started = clock();
        let left_off = self.sought.take().filter(|sought| sought.entry == *id);
        let mut sought = match left_off {
            Some(sought) => sought,
            None => match made_at(&self.node, id)? {
                Some(next) => Sought {
                    entry: *id,
                    next,
                    failed: false,
                },
                None => return Ok(()),
            },
        };
        for _ in 0..PAGES {
            let page = self
                .node
                .account_blocks_by_height(&PTLC_CONTRACT, sought.next, SCAN_PAGE);
            let blocks = match page {
                Ok(blocks) => blocks,
                Err(error) => {
                    if sought.failed {
                        sought.next = sought.next.saturating_add(SCAN_PAGE);
                    }
                    sought.failed = !sought.failed;
                    self.sought = Some(sought);
                    return Err(error);
                }
            };
            // It can give as many as it likes.
            let is_full = blocks.len() as u64 >= SCAN_PAGE;
            blocks
                .into_iter()
                .take(SCAN_PAGE as usize)
                .for_each(&mut see);
            let above = sought.next.checked_add(SCAN_PAGE);
            let Some(next) = above.filter(|_| is_full) else {
                return Ok(());
            };
            (sought.next, sought.failed) = (next, false);
            if since(started) > SLOW {
                break;
            }
        }
        self.sought = Some(sought);
        Ok(())
    }
}

impl<T: Transport> Runtime<T> {
    /// After the round's actions: see whether Bob can have missed an Unlock,
    /// and look for it elsewhere.
    pub(super) fn seek_an_unlock(&mut self, now: i64) -> Result<(), RuntimeError> {
        let complete = std::mem::take(&mut self.search.complete);
        let Some(awaited) = self.session().awaits_unlock(self.search.missing) else {
            (self.search.blind, self.search.hidden) = (None, 0);
            return Ok(());
        };
        // A node that does not answer shows no Unlock either. That says little.
        self.search.hidden = match awaited.gone && self.follows_the_chain(now) {
            true => self.search.hidden + 1,
            false => 0,
        };
        if !awaited.gone && complete && self.follows_the_chain(now) {
            self.search.blind = None;
            return Ok(());
        }
        let (rounds, from) = self.search.blind.unwrap_or((0, clock()));
        self.search.blind = Some((rounds + 1, from));
        if rounds + 1 < ROUNDS {
            return Ok(());
        }
        self.search.back.get_or_insert(true);
        if self.ask_for_the_unlock(awaited.gone, now)? {
            return Ok(());
        }
        let gone = self.search.hidden >= ROUNDS;
        if gone || since(from) >= PATIENCE {
            self.note_a_missed_unlock(Awaited { gone, ..awaited }, now);
        }
        Ok(())
    }

    /// Whether the NoM node answers and can be following its chain.
    fn follows_the_chain(&self, now: i64) -> bool {
        let head = self.nodes.nom().map(NomClient::frontier_momentum);
        head.ok().and_then(Result::ok).is_some_and(|head| {
            let time = i64::try_from(head.timestamp).unwrap_or(i64::MAX);
            nodes::follows(&self.terms, time, now)
        })
    }

    /// Ask the further nodes for the Unlock, once more at once if the entry is
    /// `gone` now. Returns whether one has shown `t`.
    fn ask_for_the_unlock(&mut self, gone: bool, now: i64) -> Result<bool, RuntimeError> {
        let lately = |(at, was_gone)| since(at) < AGAIN && was_gone == gone;
        if self.further.is_empty() || self.search.asked.is_some_and(lately) {
            return Ok(false);
        }
        self.search.asked = Some((clock(), gone));
        let Some(id) = self.session().own_entry() else {
            return Ok(false);
        };
        for index in 0..self.further.len() {
            let shown = self.further[index].unlocks(&self.terms, LegId::Short, &id);
            let events = match shown {
                Ok(events) => events,
                Err(error) => {
                    self.notes.push(format!(
                        "further NoM node {} does not show the peer's Unlock: {error}",
                        index + 1
                    ));
                    continue;
                }
            };
            for event in events {
                // One that does not fit the agreement changes nothing, and is not
                // journaled.
                if let Err(error) = self.record(event, now) {
                    // Ask again in the next round, and from the beginning.
                    self.further[index].sought = None;
                    self.search.asked = None;
                    return Err(error);
                }
                if self.session().awaits_unlock(self.search.missing).is_none() {
                    self.notes.push(format!(
                        "further NoM node {} has shown the peer's Unlock, which our own does not \
                         show",
                        index + 1
                    ));
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Until when Bob can answer, for a note, or `None` if he cannot any more.
    /// `unseen` says what he knows of a refund that has become possible.
    pub(super) fn by_when(&self, until: i64, now: i64, unseen: &str) -> Option<String> {
        let time = utc(until);
        Some(match &self.terms {
            // The contract refuses it then.
            Terms::V1a(_) if now >= until => return None,
            Terms::V1a(_) => format!("Our own Unlock has to be confirmed before {time}"),
            Terms::V1b(_) if now >= until => {
                format!("The peer can take the bitcoin back since {time}, and {unseen}")
            }
            Terms::V1b(_) => format!("The peer can take the bitcoin back from {time} on"),
        })
    }

    fn note_a_missed_unlock(&mut self, awaited: Awaited, now: i64) {
        let Awaited { gone, until } = awaited;
        let what = match gone {
            true => "someone took our entry, and the NoM node shows no Unlock of it",
            false => {
                "the peer's Unlock may be out, and we would not see it: the NoM node does not \
                 answer, is behind, or cannot show what the contract received"
            }
        };
        let Some(by_when) = self.by_when(until, now, "we have not seen that yet") else {
            return;
        };
        self.notes.push(format!(
            "{what}. It shows the secret that we need for the peer's leg. Look for it with \
             another node at once: stop `run`, and start it with the --rpc of that node. {by_when}"
        ));
    }

    /// Whether the party has lost, at the end of its session. It has not if
    /// someone else unlocked the peer's entry for it. A node that cannot show
    /// that keeps `run` from ending for [`UNLISTED_FOR`] only.
    pub(super) fn lost(&mut self, summary: &Summary) -> Result<bool, RuntimeError> {
        if !summary.is_loss(self.session().role()) {
            return Ok(false);
        }
        let from = *self.search.unsure.get_or_insert_with(clock);
        match self.was_paid() {
            Err(error) if error.is_transient() && since(from) >= UNLISTED_FOR => Ok(true),
            paid => Ok(!paid?),
        }
    }

    /// Whether the contract has paid this party for an Unlock of the peer's
    /// entry. A node that does not show how the entry was made is no judge.
    /// The session has seen the entry go as deep as agreed, and the block that
    /// paid is the one that took it.
    fn was_paid(&self) -> Result<bool, RuntimeError> {
        let node = self.nodes.nom()?;
        let Some(id) = self.session().peers_entry() else {
            return Ok(false);
        };
        let mut next = made_at(node, &id)?.ok_or(RuntimeError::NomBehind)?;
        let own = crate::nom::encode::address(&self.keys.account().address());
        loop {
            let blocks = node.account_blocks_by_height(&PTLC_CONTRACT, next, SCAN_PAGE)?;
            for block in &blocks {
                let Some(receive) = super::json(block) else {
                    continue;
                };
                let is_own = |payout: &serde_json::Value| payout["toAddress"] == own.as_str();
                let payouts = receive["descendantBlocks"].as_array();
                if !payouts.is_some_and(|payouts| payouts.iter().any(is_own)) {
                    continue;
                }
                // Most nodes show the send with its receive.
                let from = receive["fromBlockHash"].as_str();
                let from = from.and_then(|hash| crate::rpc::as_hex::<32>(hash).ok());
                let send = match (block.paired(), from) {
                    (None, Some(from)) => node.account_block(&from)?,
                    (shown, _) => shown,
                };
                if send
                    .is_some_and(|send| unlock_event(LegId::Short, &id, &send, u64::MAX).is_some())
                {
                    return Ok(true);
                }
            }
            if (blocks.len() as u64) < SCAN_PAGE {
                return Ok(false);
            }
            next = next.saturating_add(SCAN_PAGE);
        }
    }
}

#[cfg(test)]
mod tests {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use serde_json::json;

    use super::*;
    use crate::nom::{client::Confirmation, encode};

    const ID: Hash = [7; 32];

    /// A block of a further node that calls the contract with `data`, confirmed
    /// as deep as no chain is.
    fn block(data: &[u8]) -> ObservedBlock {
        let json = json!({
            "blockType": 2,
            "address": encode::address(&[0; 20]),
            "toAddress": encode::address(&PTLC_CONTRACT),
            "amount": "0",
            "data": STANDARD.encode(data),
        });
        ObservedBlock {
            hash: [1; 32],
            height: 1,
            confirmation: Some(Confirmation {
                confirmations: u64::MAX,
                momentum_height: 1,
                momentum_hash: [2; 32],
                momentum_timestamp: 3,
            }),
            json: serde_json::value::to_raw_value(&json).unwrap(),
        }
    }

    /// What a further node says of confirmations does not count, and a call
    /// counts only in the form in which a node confirms it.
    #[test]
    fn an_unlock_from_outside_counts_in_one_form() {
        let proxy = PointType::Secp256k1Point;
        for data in [
            abi::unlock(&ID, PointType::Bip340, &[5; 64]).unwrap(),
            abi::proxy_unlock(&ID, &[0; 20], proxy, &[5; 32]).unwrap(),
        ] {
            let shown = shown_unlock(LegId::Short, &ID, &block(&data)).unwrap();
            let Event::UnlockSend {
                data: read,
                confirmed_at,
                ..
            } = shown
            else {
                panic!("{shown:?}");
            };
            assert_eq!((read, confirmed_at), (data.clone(), None));
            assert!(shown_unlock(LegId::Short, &[8; 32], &block(&data)).is_none());
            for more in [1, 32, 40_000] {
                let longer = [data.clone(), vec![0; more]].concat();
                // The contract's reader would take it all the same.
                assert!(abi::decode_unlock(&longer).is_some());
                assert!(shown_unlock(LegId::Short, &ID, &block(&longer)).is_none());
            }
        }
    }
}
