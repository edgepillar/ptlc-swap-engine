//! A NoM entry that no journal knows, taken back by hand.
//!
//! `run` ends if its keys have locked something that its journal does not know
//! ([`older`](super::older)). If the newest session directory is lost, the
//! account that made the entry can still reclaim it from its expiry on, and
//! receive what the contract pays back. That takes the account's key and the
//! entry's id, which is the hash of the Create, and no journal.
//!
//! Nothing is kept between two steps. Each reads from the chain how far it is.
//! So it does not matter where the last one stopped, or whether a node has
//! dropped a block since. A second Reclaim or receive changes nothing.

use std::fmt;

use super::{
    RuntimeError, WORK_BUDGET, json, keystore, keystore::Keystore, newest_block, nodes, solve,
};
use crate::{
    nom::{
        Hash, PTLC_CONTRACT, ZNN, abi,
        block::{Position, Template},
        client::{NomClient, ObservedBlock},
        encode, pow,
    },
    rpc::as_hex,
    session::{agreement::Terms, status::utc},
};

/// How many blocks below the account's newest are looked at.
const BLOCKS: u64 = 128;
/// So many momentums settle the receive, or as many as the agreement says if
/// that is more.
const SETTLED: u64 = 6;

/// What a step came to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    /// This Reclaim went out.
    Reclaims(Hash),
    /// This receive of what the contract paid back went out.
    Receives(Hash),
    /// A block of the account or the contract waits for its momentums, or a
    /// proof of work goes on in the next step.
    Waits,
    /// The account has the tokens.
    Done,
}

/// Why there is nothing to take back, or not now.
#[derive(Debug)]
pub enum ReclaimError {
    /// The journal knows the entry, so `run` reclaims it.
    Known,
    /// Another account made the entry.
    NotOurs,
    /// The expiry, and the chain's time, which has to reach it.
    TooEarly(i64, i64),
    /// The contract has no such entry, and paid nothing back for it.
    Gone,
    Runtime(RuntimeError),
}

impl fmt::Display for ReclaimError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Known => {
                out.write_str("the journal knows this entry: `ptlc-swap run` takes it back")
            }
            Self::NotOurs => out.write_str("another account made this entry"),
            Self::TooEarly(expiry, time) => write!(
                out,
                "the entry can be taken back from {} on; the chain is at {}",
                utc(*expiry),
                utc(*time)
            ),
            Self::Gone => out.write_str(
                "the contract has no such entry, and has paid this account nothing back for it: \
                 the peer took it, it was taken back before, or it never was",
            ),
            Self::Runtime(error) => error.fmt(out),
        }
    }
}

impl<E: Into<RuntimeError>> From<E> for ReclaimError {
    fn from(error: E) -> Self {
        Self::Runtime(error.into())
    }
}

/// One step on the way of the tokens of entry `id` back to the account of
/// `keys`. `known` has the terms of a journal and the entry that it knows, if
/// there is a journal.
pub fn reclaim_by_hand(
    known: Option<(&Terms, Option<Hash>)>,
    keys: &Keystore,
    node: &NomClient,
    id: &Hash,
) -> Result<Step, ReclaimError> {
    let head = node.frontier_momentum()?;
    match known {
        Some((_, Some(entry))) if entry == *id => return Err(ReclaimError::Known),
        Some((terms, _)) => nodes::check_nom(terms, node)?,
        // It signs with a real key, so it refuses mainnet as every signer does.
        None if head.chain_id == 1 => return Err(RuntimeError::Network.into()),
        None => {}
    }
    let account = Account {
        keys,
        node,
        chain_id: head.chain_id,
    };
    let call = abi::reclaim(id);
    let reclaim = account.newest(|block| block.data().is_some_and(|data| data == call))?;
    // A node shows what the contract made of a block once a momentum has both.
    let judged = match &reclaim {
        Some(block) => node.account_block(&block.hash)?.filter(is_judged),
        None => None,
    };
    if let Some(entry) = node.ptlc_entry(id)? {
        if entry.creator != keys.account().address() {
            return Err(ReclaimError::NotOurs);
        }
        let time = i64::try_from(head.timestamp).unwrap_or(i64::MAX);
        if time < entry.expiration_time {
            return Err(ReclaimError::TooEarly(entry.expiration_time, time));
        }
        // The contract refused one that came too early, by other software.
        if reclaim.is_some() && judged.is_none() {
            return Ok(Step::Waits);
        }
        let sent = account
            .send(|position| Template::send(position, PTLC_CONTRACT, [0; 32], ZNN, call.clone()))?;
        return Ok(sent.map_or(Step::Waits, Step::Reclaims));
    }
    if reclaim.is_none() {
        return Err(ReclaimError::Gone);
    }
    let Some(judged) = judged else {
        return Ok(Step::Waits);
    };
    let payout = paid_back(&judged, keys).ok_or(ReclaimError::Gone)?;
    let from = encode::hex(&payout);
    let receive = account.newest(|block| {
        json(block).is_some_and(|block| block["fromBlockHash"].as_str() == Some(from.as_str()))
    })?;
    let Some(receive) = receive else {
        let sent = account.send(|position| Template::receive(position, payout))?;
        return Ok(sent.map_or(Step::Waits, Step::Receives));
    };
    let enough = known.map_or(SETTLED, |(terms, _)| terms.confirmations().max(SETTLED));
    let depth = receive.confirmation.map_or(0, |at| at.confirmations);
    Ok(if depth >= enough {
        Step::Done
    } else {
        Step::Waits
    })
}

/// Whether the node shows that the contract has received this block.
fn is_judged(block: &ObservedBlock) -> bool {
    block.paired().is_some()
}

/// The contract's send to this account that came of its receive of `reclaim`.
fn paid_back(reclaim: &ObservedBlock, keys: &Keystore) -> Option<Hash> {
    let own = encode::address(&keys.account().address());
    let shown = json(reclaim)?;
    let sends = shown["pairedAccountBlock"]["descendantBlocks"].as_array()?;
    let payout = sends
        .iter()
        .find(|send| send["toAddress"] == own.as_str() && send["amount"] != "0")?;
    let hash = payout["hash"].as_str()?;
    as_hex(hash).ok()
}

/// The account of a keystore at a node.
struct Account<'a> {
    keys: &'a Keystore,
    node: &'a NomClient,
    chain_id: u64,
}

impl Account<'_> {
    fn newest(
        &self,
        wanted: impl Fn(&ObservedBlock) -> bool,
    ) -> Result<Option<ObservedBlock>, RuntimeError> {
        newest_block(self.node, &self.keys.account().address(), BLOCKS, wanted)
    }

    /// Sign and publish a block on the account's newest one. `None` if the
    /// proof of work was not found in time.
    fn send(
        &self,
        template: impl FnOnce(Position) -> Template,
    ) -> Result<Option<Hash>, RuntimeError> {
        let account = self.keys.account();
        let address = account.address();
        let position = self.node.next_position(self.chain_id, &address)?;
        let block = template(position);
        let quote =
            self.node
                .plasma_quote(&address, block.block_type, &block.to_address, &block.data)?;
        let payment = quote.with_margin().ok_or(RuntimeError::Plasma)?;
        let block = if payment.difficulty == 0 {
            block.with_fused_plasma(payment.fused)
        } else {
            let data = pow::data_hash(&address, &block.position.previous_hash);
            let mut start = [0; 8];
            start.copy_from_slice(&keystore::random()?[..8]);
            let start = u64::from_le_bytes(start);
            let work = solve(&data, payment.difficulty, start, WORK_BUDGET);
            if work.difficulty < payment.difficulty {
                return Ok(None);
            }
            block.with_work(payment.fused, payment.difficulty, work.nonce)
        };
        let block = account.sign(block).map_err(RuntimeError::Block)?;
        self.node.publish(&block)?;
        Ok(Some(block.hash()))
    }
}
