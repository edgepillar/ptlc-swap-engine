//! A NoM entry that no journal knows, taken back by hand.
//!
//! `run` ends if its keys have locked something that its journal does not know
//! ([`older`](super::older)). If the newest session directory is lost, the
//! account that made the entry can still reclaim it from its expiry on, and
//! receive what the contract pays back. That takes the account's key and the
//! entry's id, which is the hash of the Create, and no journal.
//!
//! Nothing is kept between two steps. Each reads from the chain how far it is,
//! from the Create on. So it does not matter where the last one stopped,
//! whether a node has dropped a block since, or who else sent a Reclaim: a
//! `run` of the newest directory somewhere else, or other software. The
//! contract pays the first and refuses the others.

use std::fmt;

use super::{
    RuntimeError, UNRECEIVED_PAGE, UNRECEIVED_PAGES, WORK_BUDGET, adopt,
    holdings::unreceived,
    json, keystore,
    keystore::Keystore,
    nodes::{self, Head, SETTLED},
    sender, solve,
};
use crate::{
    nom::{
        Address, Hash, PTLC_CONTRACT, TokenStandard, ZNN, abi,
        block::{Position, Template, USER_RECEIVE},
        client::{NomClient, ObservedBlock},
        encode, pow, token_standard,
    },
    rpc::as_hex,
    session::{agreement::Terms, status::utc},
};

/// How many blocks below the account's newest are looked at.
const BLOCKS: u64 = 128;

/// What a step came to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    /// This Reclaim went out.
    Reclaims(Hash),
    /// This receive of what the contract paid back went out.
    Receives(Hash),
    /// The search for a proof of work goes on in the next step. No block waits
    /// for that.
    Works,
    /// A block of the account or the contract waits for its momentums.
    Waits,
    /// The account has the tokens.
    Done,
}

/// Why there is nothing to take back, or not now.
#[derive(Debug)]
pub enum ReclaimError {
    /// The journal knows the entry, so `run` reclaims it.
    Known,
    /// The node has no such block.
    Unknown,
    /// Another account made it.
    NotOurs,
    /// The expiry, and the chain's time, which has to reach it.
    TooEarly(i64, i64),
    /// The contract refused a Reclaim from after the expiry.
    Refused,
    /// The contract does not have the entry any more, and no Reclaim of this
    /// account was paid.
    Gone,
    /// So many sends wait for the account that the node does not list them all.
    Unlisted,
    /// A payment that was received here is gone from the chain, and so may be the call
    /// that it was for.
    Dropped,
    Runtime(RuntimeError),
}

impl fmt::Display for ReclaimError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Known => {
                out.write_str("the journal knows this entry: `ptlc-swap run` takes it back")
            }
            Self::Unknown => out.write_str(
                "no momentum of the node has a block with this id: the id is wrong, the node is \
                 behind, or the block never got into the chain and has locked nothing",
            ),
            Self::NotOurs => out.write_str("another account made this block"),
            Self::TooEarly(expiry, time) => write!(
                out,
                "the entry can be taken back from {} on; the chain is at {}",
                utc(*expiry),
                utc(*time)
            ),
            Self::Refused => out.write_str(
                "the contract keeps the entry although it has expired. It may have a lock of its \
                 own on taking it back, which this engine never makes",
            ),
            Self::Gone => write!(
                out,
                "the contract has no such entry any more, and none of the account's last {} \
                 blocks took it back: the peer took it, or it was taken back long ago",
                BLOCKS + 1
            ),
            Self::Unlisted => write!(
                out,
                "what the contract has paid for the account's last {} blocks is received. But more \
                 than {} sends wait for the account, and the node does not list the others. If the \
                 contract has paid it for anything else, that can be among them: a wallet may \
                 receive them all",
                BLOCKS + 1,
                UNRECEIVED_PAGE * UNRECEIVED_PAGES
            ),
            Self::Dropped => out.write_str(
                "a reorganization has dropped a payment of the contract that this had received, and \
                 what it was for may be gone with it",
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
    let newest = Head::of(node, &head)?;
    let account = Account {
        keys,
        node,
        address: keys.account().address(),
        chain_id: head.chain_id,
        settled: known.map_or(SETTLED, |(terms, _)| terms.confirmations().max(SETTLED)),
    };
    // Before the account's blocks: if somebody else's Reclaim has taken the
    // entry by now, a momentum has that one, and they show it.
    let entry = node.ptlc_entry(id)?;
    let own = account.blocks()?;
    let Some(create) = node.account_block(id)? else {
        // `run` names a block that waits for a momentum too.
        return match own.iter().any(|block| block.hash == *id) {
            true => Ok(Step::Waits),
            false => Err(ReclaimError::Unknown),
        };
    };
    if sender(&create) != Some(account.address) {
        return Err(ReclaimError::NotOurs);
    }
    if !is_judged(&create) {
        return Ok(Step::Waits);
    }
    // The contract pays a Create back that comes at its expiry or later.
    if let Some(payout) = account.paid_by(&create) {
        return account.collect(payout, &own, newest);
    }
    let call = abi::reclaim(id);
    let (mut waits, mut refused_at) = (false, None);
    for reclaim in own.iter().filter(|block| calls(block, &call)) {
        // A node shows what the contract made of a block once momentums have
        // both, and only for the block itself.
        let Some(judged) = node.account_block(&reclaim.hash)?.filter(is_judged) else {
            waits = true;
            continue;
        };
        if let Some(payout) = account.paid_by(&judged) {
            return account.collect(payout, &own, newest);
        }
        let taken = judged.confirmation.map(|taken| taken.momentum_timestamp);
        refused_at = refused_at.max(taken);
    }
    if waits {
        return Ok(Step::Waits);
    }
    let entry = match entry {
        Some(entry) => entry,
        // The contract may have made it since.
        None => node.ptlc_entry(id)?.ok_or(ReclaimError::Gone)?,
    };
    let (expiry, time) = (
        entry.expiration_time,
        i64::try_from(head.timestamp).unwrap_or(i64::MAX),
    );
    if time < expiry {
        return Err(ReclaimError::TooEarly(expiry, time));
    }
    // One that came too early says nothing.
    if refused_at >= Some(expiry) {
        return Err(ReclaimError::Refused);
    }
    let sent = account
        .send(|position| Template::send(position, PTLC_CONTRACT, [0; 32], ZNN, call.clone()))?;
    Ok(sent.map_or(Step::Works, Step::Reclaims))
}

/// A payment of the contract that [`receive_by_hand`] has received.
#[derive(Clone, Copy, Debug)]
pub struct Payment {
    pub payout: Hash,
    /// The account's call that it was for, if that is among its last blocks.
    call: Option<Hash>,
}

/// One step on the way of all that the contract has paid to the account of `keys`:
/// what a party took with its Unlock, or got back. It needs no id and no journal, but
/// goes by the `terms` of one that is there.
///
/// The account has it all only once the contract has received each of its last calls,
/// since that pays it, and once no branch can take a receive away again. Nor does a
/// node know of all that is behind at `now`, the local clock. What it shows is received
/// all the same: that clock can be wrong.
///
/// `taken` has the payments that earlier steps have received. If a branch that lost had
/// one of them, the call that it was for may be gone with it, and then nothing is left
/// to see of either. The branch that won can have the call too. Then the contract pays it
/// again, unless it came too late there.
pub fn receive_by_hand(
    terms: Option<&Terms>,
    keys: &Keystore,
    node: &NomClient,
    now: i64,
    taken: &mut Vec<Payment>,
) -> Result<Step, ReclaimError> {
    let head = node.frontier_momentum()?;
    match terms {
        Some(terms) => nodes::check_nom(terms, node)?,
        None if head.chain_id == 1 => return Err(RuntimeError::Network.into()),
        None => {}
    }
    // Before the blocks. What the node shows is received whatever this says.
    let newest = Head::of(node, &head);
    let account = Account {
        keys,
        node,
        address: keys.account().address(),
        chain_id: head.chain_id,
        settled: terms.map_or(SETTLED, |terms| terms.confirmations().max(SETTLED)),
    };
    let (sends, more) = unreceived(node, &account.address, UNRECEIVED_PAGES)?;
    let own = account.blocks()?;
    let mut waits = false;
    // What fails for one payment does not hold up the others.
    let mut failed: Option<RuntimeError> = None;
    let paid = sends
        .iter()
        .filter(|send| sender(send) == Some(PTLC_CONTRACT));
    let mut due: Vec<Hash> = paid.map(|send| send.hash).collect();
    let mut calls = Vec::new();
    // Others can send the account so much that the list ends before a payment.
    for call in own.iter().filter(|block| is_for_the_contract(block)) {
        match node.account_block(&call.hash) {
            Ok(shown) => match shown.filter(is_judged) {
                Some(judged) => {
                    let payout = account.paid_by(&judged);
                    due.extend(payout);
                    calls.push((payout, call.hash));
                }
                None => waits = true,
            },
            Err(error) => failed = failed.or(Some(error.into())),
        }
    }
    for payout in due {
        // A receive comes after the call that was paid, so it is among these too.
        if own.iter().any(|block| received(block) == Some(payout)) {
            continue;
        }
        match account.send(|position| Template::receive(position, payout)) {
            Ok(Some(sent)) => {
                let call = calls.iter().find(|(paid, _)| *paid == Some(payout));
                let call = call.map(|(_, call)| *call);
                taken.push(Payment { payout, call });
                return Ok(Step::Receives(sent));
            }
            // The next one would need as much work.
            Ok(None) => return Ok(Step::Works),
            Err(error) => failed = failed.or(Some(error)),
        }
    }
    if let Some(error) = failed {
        return Err(error.into());
    }
    let newest = newest?;
    let mut receives = own.iter().filter(|block| received(block).is_some());
    waits |= receives.any(|block| !account.has_settled(block, newest));
    match newest.lag(terms, now) {
        Some(_) => Err(RuntimeError::NomBehind.into()),
        None if waits => Ok(Step::Waits),
        None => {
            for payment in taken.iter() {
                let is_paid_again = calls
                    .iter()
                    .any(|(paid, call)| paid.is_some() && Some(*call) == payment.call);
                if !is_paid_again && node.account_block(&payment.payout)?.is_none() {
                    return Err(ReclaimError::Dropped);
                }
            }
            match more {
                true => Err(ReclaimError::Unlisted),
                false => Ok(Step::Done),
            }
        }
    }
}

/// The send that this block receives.
fn received(block: &ObservedBlock) -> Option<Hash> {
    let shown = json(block).filter(|shown| shown["blockType"] == USER_RECEIVE)?;
    as_hex(shown["fromBlockHash"].as_str()?).ok()
}

/// The newest block of the account at `address` and the [`BLOCKS`] below it, read
/// with the pool. The newest comes last.
pub(super) fn own_blocks(
    node: &NomClient,
    address: &Address,
) -> Result<Vec<ObservedBlock>, RuntimeError> {
    let Some(top) = node.frontier_account_block(address)? else {
        return Ok(Vec::new());
    };
    let start = top.height.saturating_sub(BLOCKS).max(1);
    let count = top.height - start;
    let mut blocks = match count {
        0 => Vec::new(),
        _ => node.account_blocks_by_height(address, start, count)?,
    };
    blocks.push(top);
    Ok(blocks)
}

/// An entry of which the account can still get something back.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Open {
    pub id: Hash,
    /// The sum that the Create sent.
    pub amount: u128,
    pub token: TokenStandard,
    /// When a momentum took the Create, if one has.
    pub made: Option<i64>,
    /// The contract does not have it any more: it has paid it back, and the account
    /// has not received that.
    pub is_back: bool,
    /// Whether it is the lock of the terms that were asked for.
    pub agreed: bool,
}

/// What this block locks in the contract, if it is a Create. An Unlock and a Reclaim
/// send nothing.
pub(super) fn locks(block: &ObservedBlock) -> Option<(u128, TokenStandard)> {
    let is_call = json(block)?["toAddress"] == encode::address(&PTLC_CONTRACT).as_str();
    sent_in(block).filter(|_| is_call)
}

/// What this block sends, if that is something.
pub fn sent_in(block: &ObservedBlock) -> Option<(u128, TokenStandard)> {
    let shown = json(block)?;
    let amount = shown["amount"].as_str()?.parse().ok()?;
    let token = shown["tokenStandard"].as_str().and_then(token_standard)?;
    (amount > 0).then_some((amount, token))
}

/// The entries of the account of `keys` that are still open, the newest first, as
/// far as its last 129 blocks made them. So nobody has to know an id. `terms`
/// are those of the session, if there is a journal.
pub fn open_entries(
    keys: &Keystore,
    node: &NomClient,
    terms: Option<&Terms>,
) -> Result<Vec<Open>, RuntimeError> {
    let account = Account {
        keys,
        node,
        address: keys.account().address(),
        chain_id: node.frontier_momentum()?.chain_id,
        settled: SETTLED,
    };
    let own = account.blocks()?;
    let mut open = Vec::new();
    for block in own.iter().rev() {
        let Some((amount, token)) = locks(block) else {
            continue;
        };
        if let Some(is_back) = account.is_open(&block.hash, &own)? {
            open.push(Open {
                id: block.hash,
                amount,
                token,
                made: block.confirmation.map(|taken| taken.momentum_timestamp),
                is_back,
                agreed: match terms {
                    Some(terms) => adopt::is_own_lock(terms, keys, block)?,
                    None => false,
                },
            });
        }
    }
    Ok(open)
}

/// Whether the account of `keys` has taken entry `id` back, or may yet: the
/// contract has carried out a Reclaim of its, or can still do so.
pub(super) fn takes_back(
    keys: &Keystore,
    node: &NomClient,
    chain_id: u64,
    id: &Hash,
) -> Result<bool, RuntimeError> {
    let account = Account {
        keys,
        node,
        address: keys.account().address(),
        chain_id,
        settled: SETTLED,
    };
    let call = abi::reclaim(id);
    // Before the blocks: the contract receives only what a momentum has. So if the
    // entry is gone by now, a Reclaim that waits after this has not taken it, and
    // the peer has.
    let is_gone = node.ptlc_entry(id)?.is_none();
    for block in account.blocks()? {
        if !calls(&block, &call) {
            continue;
        }
        let shown = node.account_block(&block.hash)?;
        if shown.is_none() && is_gone {
            continue;
        }
        if shown
            .filter(is_judged)
            .is_none_or(|judged| account.paid_by(&judged).is_some())
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether the block makes this call of the contract.
fn calls(block: &ObservedBlock, call: &[u8]) -> bool {
    block.data().is_some_and(|data| data == call) && is_for_the_contract(block)
}

/// Whether the block is a send to the contract.
fn is_for_the_contract(block: &ObservedBlock) -> bool {
    let contract = encode::address(&PTLC_CONTRACT);
    json(block).is_some_and(|block| block["toAddress"] == contract.as_str())
}

/// Whether the node shows that the other side has received this block.
fn is_judged(block: &ObservedBlock) -> bool {
    block.paired().is_some()
}

/// The account of a keystore at a node.
struct Account<'a> {
    keys: &'a Keystore,
    node: &'a NomClient,
    address: Address,
    chain_id: u64,
    /// How deep the receive has to be.
    settled: u64,
}

impl Account<'_> {
    /// The account's newest block and the [`BLOCKS`] below it, read with the
    /// pool.
    fn blocks(&self) -> Result<Vec<ObservedBlock>, RuntimeError> {
        own_blocks(self.node, &self.address)
    }

    /// Whether something of the entry that `create` made is still to be had, and if
    /// so, whether it is back: the contract has it, or it was paid back and the
    /// account has not received that. `own` are the account's last blocks.
    fn is_open(&self, create: &Hash, own: &[ObservedBlock]) -> Result<Option<bool>, RuntimeError> {
        if self.node.ptlc_entry(create)?.is_some() {
            return Ok(Some(false));
        }
        // The contract has not come to it yet, so it may still make the entry.
        if self.node.account_block(create)?.filter(is_judged).is_none() {
            return Ok(Some(false));
        }
        let call = abi::reclaim(create);
        let sends = own.iter().filter(|block| calls(block, &call));
        for hash in sends.map(|block| &block.hash).chain([create]) {
            // The contract receives only what a momentum has, so any other Reclaim has
            // not taken the entry.
            let Some(shown) = self.node.account_block(hash)? else {
                continue;
            };
            // The contract's receive of this one may have taken it, and has no
            // momentum yet.
            if !is_judged(&shown) {
                return Ok(Some(false));
            }
            let Some(payout) = self.paid_by(&shown) else {
                continue;
            };
            let sent = self.node.account_block(&payout)?;
            if sent.is_none_or(|sent| sent.paired().is_none()) {
                return Ok(Some(true));
            }
        }
        Ok(None)
    }

    /// The contract's send to this account that came of its receive of `send`.
    fn paid_by(&self, send: &ObservedBlock) -> Option<Hash> {
        let own = encode::address(&self.address);
        let shown = json(send)?;
        let made = shown["pairedAccountBlock"]["descendantBlocks"].as_array()?;
        let payout = made.iter().find(|made| made["toAddress"] == own.as_str())?;
        as_hex(payout["hash"].as_str()?).ok()
    }

    /// Whether no branch can take the block away any more.
    fn has_settled(&self, block: &ObservedBlock, newest: Head) -> bool {
        block.confirmation.is_some_and(|taken| {
            newest.settles(
                taken.momentum_height,
                taken.momentum_timestamp,
                self.settled,
            )
        })
    }

    /// Receive `payout`, unless one of the account's `own` blocks does.
    fn collect(
        &self,
        payout: Hash,
        own: &[ObservedBlock],
        newest: Head,
    ) -> Result<Step, ReclaimError> {
        let Some(sent) = self.node.account_block(&payout)? else {
            return Ok(Step::Waits);
        };
        if let Some(receive) = sent.paired() {
            return Ok(match self.has_settled(&receive, newest) {
                true => Step::Done,
                false => Step::Waits,
            });
        }
        if own.iter().any(|block| received(block) == Some(payout)) {
            return Ok(Step::Waits);
        }
        let sent = self.send(|position| Template::receive(position, payout))?;
        Ok(sent.map_or(Step::Works, Step::Receives))
    }

    /// Sign and publish a block on the account's newest one. `None` if the
    /// proof of work was not found in time.
    fn send(
        &self,
        template: impl FnOnce(Position) -> Template,
    ) -> Result<Option<Hash>, RuntimeError> {
        let position = self.node.next_position(self.chain_id, &self.address)?;
        let block = template(position);
        let quote = self.node.plasma_quote(
            &self.address,
            block.block_type,
            &block.to_address,
            &block.data,
        )?;
        let payment = quote.with_margin().ok_or(RuntimeError::Plasma)?;
        let block = if payment.difficulty == 0 {
            block.with_fused_plasma(payment.fused)
        } else {
            let data = pow::data_hash(&self.address, &block.position.previous_hash);
            let mut start = [0; 8];
            start.copy_from_slice(&keystore::random()?[..8]);
            let start = u64::from_le_bytes(start);
            let work = solve(&data, payment.difficulty, start, WORK_BUDGET);
            if work.difficulty < payment.difficulty {
                return Ok(None);
            }
            block.with_work(payment.fused, payment.difficulty, work.nonce)
        };
        let block = self.keys.account().sign(block);
        let block = block.map_err(RuntimeError::Block)?;
        self.node.publish(&block)?;
        Ok(Some(block.hash()))
    }
}
