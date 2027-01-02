//! A NoM network in memory: nodes that each have a chain and a pool, pillars
//! that make the momentums, and the PTLC contract.
//!
//! It does what go-zenon does at e4d3b59, as far as a swap can tell:
//!
//! - **Between nodes** (`protocol/handler.go`). A node offers a block that
//!   comes in over its RPC, or that it makes itself, to each peer it is
//!   connected to, once. The peers do not pass it on. Only a new connection
//!   gets the whole pool, and the first block in it that the other node
//!   refuses ends that. Momentums go from node to node.
//! - **Branches** (`protocol/chain_bridge.go`). A node changes to another
//!   branch only if that is longer, and gives up at most 30 momentums.
//! - **The pool** (`chain/account_pool.go`). For each account, a node holds the
//!   blocks above the confirmed ones. When it takes a momentum back, it
//!   forgets those of every account in it, those that receive a send in it,
//!   and those that acknowledge it. It does not put the blocks of the
//!   momentum into its pool again.
//! - **Plasma** (`dp/dp.go`, `pillar/content_selector.go`). A momentum sets
//!   the prices for the next one. A pillar takes the blocks that pay the most
//!   first, and leaves out those below the price.
//! - **The contract** (`contract.rs`). The pillar that made a momentum makes the
//!   contract's receives of the calls in it, in order. Each call is judged at
//!   the time of the momentum that confirmed it. A node takes only calls that
//!   the contract can read.
//!
//! Some nodes can be go-zenon-v1 instead ([`Nom::renew`]), which treats what
//! waits in another way, at b8b3abd:
//!
//! - **Between nodes** (`internal/protocol/manager.go`). It passes on a block
//!   that a peer has given it, and goes on after one that it refuses. A new
//!   connection gets nothing. But with each momentum it offers what has waited
//!   for two of them to every peer again, and then after 3, 6, 12 and 24
//!   (`internal/protocol/rebroadcast.go`).
//! - **The pool** (`internal/chain/account_pool.go`). It refuses a block below
//!   the price, unless that takes the place of another one. From a peer it takes
//!   one that pays the price of the momentum before. After 360 momentums without
//!   a confirmed block of an account it forgets what waits of that. When it is
//!   full, it forgets what waits of the account that came first, for each new
//!   one. So while others fill it ([`Nom::fill_pools`]), what waits of an
//!   account is gone once as many others have come as it has room for.
//!
//! All plasma is a thousandth of go-zenon's, and so is the proof of work.

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    rc::Rc,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ptlc_crypto_core::nom_send::AccountBlock;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::contract::{CREATE_LOCKED, Call, Contract, End, Entry};
use crate::{
    nom::{
        Address, Hash, PTLC_CONTRACT, TokenStandard, ZNN,
        abi::{self, PointType},
        amount_from_u128,
        block::{Account, CONTRACT_RECEIVE, Position, Template, USER_RECEIVE},
        encode, pow,
    },
    rpc::{as_amount, as_bech32, as_hex, decode64},
    session::tests::Rng,
};

pub(super) const CHAIN: u64 = 69;
/// How many milliseconds one momentum comes after another.
pub(super) const SLOT: i64 = 10_000;

const CONTRACT_SEND: u64 = 4;
const SCALE: u64 = 1_000;
/// The least price: one unit of plasma for each of base plasma.
const LEAST: u64 = SCALE;
/// The base plasma of the users' blocks that fit into a momentum, and what
/// leaves each of its two prices as it is.
const ROOM: u64 = 4_200;
const TARGET: u64 = 1_050;
/// The most momentums that a node gives up for a longer branch.
const DEEPEST: usize = 30;
/// After how many momentums go-zenon-v1 offers a block again, how often it does
/// at most, for how many blocks of an account at once, and when it forgets them.
const OFFERS_AFTER: u64 = 2;
const OFFERS: u32 = 16;
const OFFERS_AT_ONCE: usize = 8;
const FORGETS_AFTER: u64 = 360;

/// An account block.
#[derive(Clone, Debug)]
pub(super) struct Block {
    pub(super) hash: Hash,
    pub(super) kind: u64,
    pub(super) account: Address,
    pub(super) height: u64,
    previous: Hash,
    /// The momentum that it acknowledges, and the height of that.
    momentum: (Hash, u64),
    pub(super) to: Address,
    pub(super) amount: [u8; 32],
    pub(super) token: TokenStandard,
    pub(super) from: Hash,
    pub(super) data: Vec<u8>,
    fused: u64,
    difficulty: u64,
    nonce: [u8; 8],
    pub(super) base: u64,
    /// The sends that the contract makes with this receive. They come right
    /// before it in the contract's chain.
    payouts: Vec<Rc<Block>>,
}

/// The base plasma of a block with `data`, as go-zenon has it.
pub(super) fn full_plasma(kind: u64, to: &Address, data: &[u8]) -> u64 {
    let bytes = |from: usize| 68 * data.len().saturating_sub(from) as u64;
    match kind {
        USER_RECEIVE => 21_000,
        _ if *to != PTLC_CONTRACT => 21_000 + bytes(0),
        _ if [abi::CREATE, CREATE_LOCKED]
            .iter()
            .any(|call| data.starts_with(call)) =>
        {
            52_500 + bytes(4)
        }
        _ => 73_500 + bytes(4),
    }
}

/// The same, in the unit of the model.
fn base_plasma(kind: u64, to: &Address, data: &[u8]) -> u64 {
    full_plasma(kind, to, data).div_ceil(SCALE)
}

impl Block {
    /// The block with its hash.
    fn sealed(mut self) -> Rc<Self> {
        let payouts: Vec<Hash> = self.payouts.iter().map(|payout| payout.hash).collect();
        self.hash = AccountBlock {
            version: 1,
            chain_id: CHAIN,
            block_type: self.kind,
            previous_hash: self.previous,
            height: self.height,
            momentum_hash: self.momentum.0,
            momentum_height: self.momentum.1,
            sender: self.account,
            destination: self.to,
            amount: self.amount,
            token: self.token,
            from_block_hash: self.from,
            descendant_hashes: &payouts,
            data: &self.data,
            fused_plasma: self.fused,
            difficulty: self.difficulty,
            nonce: self.nonce,
        }
        .computed_hash();
        Rc::new(self)
    }

    /// A block from the form in which the RPC takes and shows it.
    pub(super) fn shown(block: &Value) -> Option<Self> {
        let text = |field: &str| block[field].as_str();
        let number = |field: &str| block[field].as_u64();
        let hash = |field: &str| as_hex::<32>(text(field)?).ok();
        let (kind, to) = (
            number("blockType")?,
            as_bech32(text("toAddress")?, "z").ok()?,
        );
        let data = text("data").map_or(Some(Vec::new()), |data| decode64(data).ok())?;
        let acknowledged = &block["momentumAcknowledged"];
        Some(Self {
            hash: hash("hash")?,
            kind,
            account: as_bech32(text("address")?, "z").ok()?,
            height: number("height")?,
            previous: hash("previousHash")?,
            momentum: (
                as_hex(acknowledged["hash"].as_str()?).ok()?,
                acknowledged["height"].as_u64()?,
            ),
            to,
            amount: as_amount(text("amount")?).ok()?,
            token: as_bech32(text("tokenStandard")?, "zts").ok()?,
            from: hash("fromBlockHash")?,
            fused: number("fusedPlasma")?,
            difficulty: number("difficulty")?,
            nonce: as_hex(text("nonce")?).ok()?,
            base: base_plasma(kind, &to, &data),
            data,
            payouts: Vec::new(),
        })
    }

    /// A user's block from the form in which it is published.
    fn read(block: &Value) -> Option<Rc<Self>> {
        let shown = Self::shown(block)?;
        let hash = shown.hash;
        Some(shown.sealed()).filter(|block| block.hash == hash)
    }

    /// The block as the RPC shows it, without what the chain adds.
    fn json(&self) -> Value {
        let payouts: Vec<Value> = self.payouts.iter().map(|payout| payout.json()).collect();
        let data = (!self.data.is_empty()).then(|| STANDARD.encode(&self.data));
        json!({
            "blockType": self.kind,
            "hash": encode::hex(&self.hash),
            "previousHash": encode::hex(&self.previous),
            "height": self.height,
            "momentumAcknowledged": {
                "hash": encode::hex(&self.momentum.0),
                "height": self.momentum.1,
            },
            "address": encode::address(&self.account),
            "toAddress": encode::address(&self.to),
            "amount": encode::amount(&self.amount),
            "tokenStandard": encode::token(&self.token),
            "fromBlockHash": encode::hex(&self.from),
            "descendantBlocks": payouts,
            "data": data,
            "fusedPlasma": self.fused,
            "difficulty": self.difficulty,
            "nonce": encode::hex(&self.nonce),
            "basePlasma": self.base,
            "confirmationDetail": Value::Null,
            "pairedAccountBlock": Value::Null,
        })
    }

    pub(super) fn receives(&self) -> bool {
        matches!(self.kind, USER_RECEIVE | CONTRACT_RECEIVE)
    }

    fn work(&self) -> u64 {
        self.difficulty / pow::DIFFICULTY_PER_PLASMA
    }
}

/// What a momentum asks of the blocks in the next one: a price for fused
/// plasma and one for that of proof of work.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Prices {
    pub(super) fusion: u64,
    pub(super) work: u64,
}

impl Prices {
    fn worth(self, block: &Block) -> u128 {
        let fused = u128::from(block.fused) * u128::from(self.work);
        fused + u128::from(block.work()) * u128::from(self.fusion)
    }

    /// Whether a node takes `block` in the place of `rival`, which it has: if it
    /// pays more for its size, or as much and its hash is the lower one.
    pub(super) fn prefers(self, block: &Block, rival: &Block) -> Result<(), &'static str> {
        match self.compare(block, rival) {
            Ordering::Less => Err("block price is smaller for current block"),
            Ordering::Equal if block.hash >= rival.hash => {
                Err("hash tie-break is worse for current block")
            }
            _ => Ok(()),
        }
    }

    /// Which block pays more for its size.
    fn compare(self, a: &Block, b: &Block) -> Ordering {
        let a_worth = self.worth(a) * u128::from(b.base);
        a_worth.cmp(&(self.worth(b) * u128::from(a.base)))
    }

    /// Whether the block pays `times` thousandths of the price.
    pub(super) fn paid_by(self, block: &Block, times: u64) -> bool {
        let price = u128::from(block.base) * u128::from(self.fusion) * u128::from(self.work);
        self.worth(block) * u128::from(SCALE * SCALE) >= price * u128::from(times)
    }

    /// How much of a block's base plasma it pays with fused plasma.
    pub(super) fn fused_share(self, block: &Block) -> u64 {
        let by_fusion = u128::from(block.fused) * u128::from(self.work);
        (u128::from(block.base) * by_fusion / self.worth(block)) as u64
    }

    /// The prices after a momentum with so much base plasma of each kind.
    fn next(self, fused: u64, work: u64) -> Self {
        self.after(fused, work, TARGET)
    }

    /// The same, for a `target` that leaves each price as it is.
    pub(super) fn after(self, fused: u64, work: u64, target: u64) -> Self {
        let step = |price: u64, used: u64| {
            let (price, used) = (i128::from(price), i128::from(used));
            let target = i128::from(target);
            let change = (price * (used - target)).div_euclid(target).div_euclid(20);
            let next = (price + change).clamp(price * 90 / 100, price * 110 / 100);
            u64::try_from(next).unwrap().max(LEAST)
        };
        Self {
            fusion: step(self.fusion, fused),
            work: step(self.work, work),
        }
    }
}

/// The blocks of everybody else in each momentum.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Traffic {
    /// Their base plasma, by what they pay with.
    pub(super) fused: u64,
    pub(super) work: u64,
    /// What they pay, in thousandths of the price.
    pub(super) pays: u64,
}

/// What the chain up to a momentum says.
#[derive(Clone, Default)]
pub(super) struct Ledger {
    /// The confirmed blocks of each account, from height one on.
    chains: BTreeMap<Address, Vec<Rc<Block>>>,
    /// The height of the momentum that has each block.
    confirmed: HashMap<Hash, u64>,
    /// The block that receives each send.
    received: HashMap<Hash, Rc<Block>>,
    /// The calls of the contract, in the order of the momentums.
    calls: Vec<Rc<Block>>,
    pub(super) contract: Contract,
}

impl Ledger {
    /// Whether a momentum of this chain has the block.
    pub(super) fn is_confirmed(&self, hash: &Hash) -> bool {
        self.confirmed.contains_key(hash)
    }

    pub(super) fn chain(&self, account: &Address) -> &[Rc<Block>] {
        self.chains.get(account).map_or(&[], Vec::as_slice)
    }

    fn find(&self, hash: &Hash) -> Option<&Rc<Block>> {
        self.confirmed.get(hash)?;
        let mut all = self.chains.values().flatten();
        all.find(|block| block.hash == *hash)
    }

    /// The sends of confirmed blocks to `account`.
    fn sends_to(&self, account: &Address) -> impl Iterator<Item = &Rc<Block>> {
        let all = self.chains.values().flatten();
        all.filter(move |block| !block.receives() && block.to == *account)
    }

    /// The calls whose payout to `account` is not among those that it has
    /// received in `deep`.
    pub(super) fn left_behind(&self, deep: &Self, account: &Address) -> Vec<&Rc<Block>> {
        let receives = self.chain(&PTLC_CONTRACT).iter();
        let left = receives.filter(|receive| {
            let mut payouts = receive.payouts.iter();
            payouts.any(|payout| payout.to == *account && !deep.received.contains_key(&payout.hash))
        });
        left.map(|receive| self.find(&receive.from).unwrap())
            .collect()
    }

    /// The payouts of the contract to `account` that it has not received.
    pub(super) fn waiting_for(&self, account: &Address) -> usize {
        self.sends_to(account)
            .filter(|send| send.kind == CONTRACT_SEND && !self.received.contains_key(&send.hash))
            .count()
    }
}

/// A block of the chain that orders the account blocks.
pub(super) struct Momentum {
    pub(super) hash: Hash,
    previous: Hash,
    pub(super) height: u64,
    /// In seconds.
    pub(super) time: i64,
    /// The pillar that made it.
    by: usize,
    blocks: Vec<Rc<Block>>,
    pub(super) prices: Prices,
    pub(super) ledger: Rc<Ledger>,
}

struct Node {
    chain: Vec<Rc<Momentum>>,
    /// The blocks of each account above its confirmed ones, in order.
    pool: BTreeMap<Address, Vec<Rc<Block>>>,
    peers: BTreeSet<usize>,
    /// What each peer has had from this node, or the other way round.
    known: HashSet<(usize, Hash)>,
    up: bool,
    /// What it remembers of each account with blocks that wait, if it is
    /// go-zenon-v1.
    v1: Option<BTreeMap<Address, Waits>>,
}

/// What go-zenon-v1 remembers of an account with blocks that wait.
#[derive(Clone, Copy)]
struct Waits {
    /// When the first of them came in, in milliseconds.
    came: i64,
    /// The lowest of them, and the height of the chain when it became that.
    lowest: Hash,
    since: u64,
    /// The height when it offered that one again last, and how often it did.
    offered: u64,
    times: u32,
}

impl Waits {
    fn new(lowest: &Block, since: u64, came: i64) -> Self {
        Self {
            came,
            lowest: lowest.hash,
            since,
            offered: 0,
            times: 0,
        }
    }
}

impl Node {
    fn head(&self) -> &Rc<Momentum> {
        self.chain.last().unwrap()
    }

    fn ledger(&self) -> &Ledger {
        &self.head().ledger
    }

    fn momentum_at(&self, height: u64) -> Option<&Rc<Momentum>> {
        self.chain
            .get(usize::try_from(height).ok()?.checked_sub(1)?)
    }

    fn waiting(&self, account: &Address) -> &[Rc<Block>] {
        self.pool.get(account).map_or(&[], Vec::as_slice)
    }

    /// Whether the block waits here.
    fn holds(&self, block: &Block) -> bool {
        let mut waiting = self.waiting(&block.account).iter();
        waiting.any(|other| other.hash == block.hash)
    }

    /// The account's chain, with the blocks that wait.
    fn chain_of(&self, account: &Address) -> Vec<Rc<Block>> {
        let confirmed = self.ledger().chain(account).iter();
        confirmed.chain(self.waiting(account)).cloned().collect()
    }

    /// The contract with the receives that wait.
    fn contract(&self) -> Contract {
        let mut contract = self.ledger().contract.clone();
        for receive in self.waiting(&PTLC_CONTRACT) {
            if receive.receives() {
                let call = &self.ledger().calls[contract.received];
                let time = self.momentum_at(receive.momentum.1).unwrap().time;
                contract.receive(call, time);
            }
        }
        contract
    }

    /// The fused plasma that is left for a block of `account` at `height` that
    /// acknowledges the momentum at `at`. A block below it has its own until
    /// a momentum confirms it.
    fn plasma(&self, account: &Address, height: u64, at: u64, fused: u64) -> u64 {
        let taken: u64 = self
            .chain_of(account)
            .iter()
            .filter(|block| block.height < height)
            .filter(|block| {
                let confirmed = self.ledger().confirmed.get(&block.hash);
                confirmed.is_none_or(|confirmed| *confirmed > at)
            })
            .map(|block| block.fused)
            .sum();
        fused.checked_sub(taken).unwrap()
    }

    /// Take back the newest momentum.
    fn give_up(&mut self) {
        let gone = self.chain.pop().unwrap();
        for block in &gone.blocks {
            self.pool.remove(&block.account);
        }
        let sent = |hash: &Hash| {
            let mut blocks = gone.blocks.iter();
            blocks.any(|block| !block.receives() && block.hash == *hash)
        };
        if self.v1.is_some() {
            // It keeps what is below the receive of a send that is gone.
            for waiting in self.pool.values_mut() {
                let orphan = waiting.iter().position(|b| b.receives() && sent(&b.from));
                waiting.truncate(orphan.unwrap_or(waiting.len()));
            }
        }
        self.pool.retain(|_, waiting| {
            !waiting
                .iter()
                .any(|block| block.receives() && sent(&block.from))
        });
        for waiting in self.pool.values_mut() {
            let stale = waiting.iter().position(|b| b.momentum.1 >= gone.height);
            waiting.truncate(stale.unwrap_or(waiting.len()));
        }
        self.pool.retain(|_, waiting| !waiting.is_empty());
    }

    /// Go on with `momentum`, which is built on the newest one.
    fn follow(&mut self, momentum: Rc<Momentum>) {
        assert_eq!(momentum.previous, self.head().hash);
        for block in &momentum.blocks {
            let Some(waiting) = self.pool.get_mut(&block.account) else {
                continue;
            };
            if waiting[0].hash == block.hash {
                waiting.remove(0);
            } else {
                // The others are built on a block that lost its place.
                waiting.clear();
            }
            if waiting.is_empty() {
                self.pool.remove(&block.account);
            }
        }
        self.chain.push(momentum);
    }

    /// What go-zenon-v1 does once it has come to a new momentum: it forgets what
    /// has waited for too long, and returns what it offers to its peers again.
    /// Nothing if it is the original node.
    fn looks_at_its_pool(&mut self, now: i64) -> (Vec<Rc<Block>>, u32) {
        let (height, prices) = (self.head().height, self.head().prices);
        let Some(accounts) = &mut self.v1 else {
            return (Vec::new(), 0);
        };
        let (mut again, mut forgotten) = (Vec::new(), 0);
        accounts.retain(|account, _| self.pool.contains_key(account));
        self.pool.retain(|account, waiting| {
            if *account == PTLC_CONTRACT {
                return true;
            }
            let new = Waits::new(&waiting[0], height, now);
            let waits = accounts.entry(*account).or_insert(new);
            if waits.lowest != waiting[0].hash {
                let came = waits.came;
                *waits = Waits { came, ..new };
            }
            // A branch with fewer momentums can have come in between.
            let waited = height.saturating_sub(waits.since);
            if waited >= FORGETS_AFTER {
                accounts.remove(account);
                forgotten += 1;
                return false;
            }
            let pause = match waits.times {
                0 => OFFERS_AFTER,
                times => (3 << (times - 1).min(3)).min(24),
            };
            let due = height.saturating_sub(waits.since.max(waits.offered)) >= pause;
            let pays = |block: &&Rc<Block>| prices.paid_by(block, SCALE);
            if due && waits.times < OFFERS && pays(&&waiting[0]) {
                (waits.offered, waits.times) = (height, waits.times + 1);
                again.extend(
                    waiting
                        .iter()
                        .take(OFFERS_AT_ONCE)
                        .take_while(pays)
                        .cloned(),
                );
            }
            true
        });
        (again, forgotten)
    }

    /// go-zenon-v1 forgets what waits of each account that came in before
    /// `then`, to make room for others. Returns of how many.
    fn makes_room(&mut self, then: i64) -> u32 {
        let Some(accounts) = &self.v1 else {
            return 0;
        };
        let before = self.pool.len();
        self.pool.retain(|account, _| {
            let waits = accounts.get(account);
            *account == PTLC_CONTRACT || waits.is_none_or(|waits| waits.came > then)
        });
        (before - self.pool.len()) as u32
    }
}

enum Event {
    Slot,
    /// Others have sent their blocks to the nodes for another second.
    Others,
    Blocks {
        to: usize,
        from: usize,
        blocks: Vec<Rc<Block>>,
    },
    Momentum {
        to: usize,
        from: usize,
        momentum: Rc<Momentum>,
    },
}

pub(super) struct Nom {
    /// In milliseconds.
    pub(super) now: i64,
    nodes: Vec<Node>,
    /// The first so many nodes are pillars.
    pillars: usize,
    momentums: HashMap<Hash, Rc<Momentum>>,
    /// The plasma of the QSR fused for each account.
    pub(super) fused: BTreeMap<Address, u64>,
    events: BTreeMap<(i64, u64), Event>,
    numbered: u64,
    rng: Rng,
    /// How many milliseconds a message between two nodes takes.
    pub(super) latency: (i64, i64),
    /// One slot in so many stays empty.
    pub(super) missed: u64,
    pub(super) traffic: Traffic,
    /// The most momentums that a node gave up at once.
    pub(super) deepest: usize,
    /// No branch that loses gets longer than this.
    pub(super) longest_loser: usize,
    /// Whose blocks the first pillar leaves out of its momentums.
    pub(super) shuns: Option<Address>,
    /// How many of its momentums it left some out of.
    pub(super) left_out: u32,
    /// It keeps every block of theirs that it ever had, and takes the oldest one
    /// that still fits and that they have replaced.
    pub(super) hoards: bool,
    hoard: Vec<Rc<Block>>,
    pub(super) old_ones: u32,
    /// It builds beside a momentum that has a block of theirs. If the next slot
    /// is its own too, its branch is the longer one.
    pub(super) forks: bool,
    pub(super) forked: u32,
    /// It makes no momentum in its own slots.
    pub(super) idles: bool,
    /// A node on a branch of its own, which it makes longer as one of so many
    /// pillars.
    pub(super) alone: Option<(usize, i64)>,
    /// From this seed, its slots are where go-zenon puts them
    /// (`consensus/election_algorithm.go`), and not evenly apart: of 30 each, which
    /// the pillars share, the order is shuffled.
    pub(super) shuffled: Option<u64>,
    /// Whose the next slots are, the last one first.
    pub(super) turns: Vec<usize>,
    /// When the last message from one node to another arrives.
    arrives: HashMap<(usize, usize), i64>,
    /// While messages are late: the side of each node. What a node sends to the
    /// other side arrives once this is over. The connections stay.
    pub(super) late: Option<Vec<bool>>,
    held: Vec<Event>,
    /// A node that refuses the receives of users, and how often it has.
    pub(super) no_loose: Option<usize>,
    pub(super) refused: u32,
    /// How often a node that is go-zenon-v1 refused a block that pays too
    /// little, passed one on, offered one again and forgot those of an account.
    pub(super) too_cheap: u32,
    pub(super) passed_on: u32,
    pub(super) offered_again: u32,
    pub(super) forgotten: u32,
    /// While others fill the pools: how many milliseconds it takes until as many
    /// of them have come as go-zenon-v1 has room for. And of how many accounts it
    /// forgot what waited, for that.
    fills_in: Option<i64>,
    pub(super) pushed_out: u32,
}

impl Nom {
    /// `nodes` nodes, the first `pillars` of them pillars, none connected to
    /// any other. The chain begins right before `now`.
    pub(super) fn new(pillars: usize, nodes: usize, now: i64, rng: Rng) -> Self {
        let genesis = Rc::new(Momentum {
            hash: super::GENESIS,
            previous: [0; 32],
            height: 1,
            time: now / 1_000,
            by: 0,
            blocks: Vec::new(),
            prices: Prices {
                fusion: LEAST,
                work: LEAST,
            },
            ledger: Rc::default(),
        });
        let node = || Node {
            chain: vec![Rc::clone(&genesis)],
            pool: BTreeMap::new(),
            peers: BTreeSet::new(),
            known: HashSet::new(),
            up: true,
            v1: None,
        };
        let mut nom = Self {
            now,
            nodes: (0..nodes).map(|_| node()).collect(),
            pillars,
            momentums: HashMap::from([(genesis.hash, Rc::clone(&genesis))]),
            fused: BTreeMap::new(),
            events: BTreeMap::new(),
            numbered: 0,
            rng,
            latency: (20, 400),
            missed: u64::MAX,
            traffic: Traffic::default(),
            deepest: 0,
            longest_loser: usize::MAX,
            shuns: None,
            left_out: 0,
            hoards: false,
            hoard: Vec::new(),
            old_ones: 0,
            forks: false,
            forked: 0,
            idles: false,
            alone: None,
            shuffled: None,
            turns: Vec::new(),
            arrives: HashMap::new(),
            late: None,
            held: Vec::new(),
            no_loose: None,
            refused: 0,
            too_cheap: 0,
            passed_on: 0,
            offered_again: 0,
            forgotten: 0,
            fills_in: None,
            pushed_out: 0,
        };
        nom.schedule((now / SLOT + 1) * SLOT, Event::Slot);
        nom
    }

    /// From now on, this node is go-zenon-v1.
    pub(super) fn renew(&mut self, node: usize) {
        self.nodes[node].v1 = Some(BTreeMap::new());
    }

    /// From now on, others fill a pool within so many milliseconds, again and
    /// again. Or they stop.
    pub(super) fn fill_pools(&mut self, within: Option<i64>) {
        self.fills_in = within;
        self.schedule(self.now + 1_000, Event::Others);
    }

    fn push_out(&mut self) {
        let Some(fills_in) = self.fills_in else {
            return;
        };
        for node in &mut self.nodes {
            self.pushed_out += node.makes_room(self.now - fills_in);
        }
    }

    fn schedule(&mut self, at: i64, event: Event) {
        self.numbered += 1;
        self.events.insert((at, self.numbered), event);
    }

    fn waits(&self, event: &Event) -> bool {
        let (Event::Blocks { to, from, .. } | Event::Momentum { to, from, .. }) = event else {
            return false;
        };
        let sides = self.late.as_ref();
        sides.is_some_and(|sides| sides[*to] != sides[*from])
    }

    /// The messages that were late arrive, in their order.
    pub(super) fn catch_up(&mut self) {
        self.late = None;
        let at = self.now + self.rng.range(self.latency.0, self.latency.1);
        for event in std::mem::take(&mut self.held) {
            self.schedule(at, event);
        }
    }

    /// Send something to another node. Nothing overtakes what went the same way
    /// before: two nodes talk over one connection.
    fn send(&mut self, event: Event) {
        let mut at = self.now + self.rng.range(self.latency.0, self.latency.1);
        if let Event::Blocks { to, from, .. } | Event::Momentum { to, from, .. } = &event {
            let last = self.arrives.entry((*from, *to)).or_default();
            at = at.max(*last);
            *last = at;
        }
        self.schedule(at, event);
    }

    /// Let everything happen that does until `now`.
    pub(super) fn advance(&mut self, now: i64) {
        while let Some(next) = self.events.first_entry() {
            if next.key().0 > now {
                break;
            }
            let ((at, _), event) = next.remove_entry();
            self.now = at;
            if self.waits(&event) {
                self.held.push(event);
                continue;
            }
            match event {
                Event::Slot => {
                    self.push_out();
                    self.slot(at);
                    if let Some((node, every)) = self.alone
                        && self.is_its_slot(at / SLOT, every)
                    {
                        self.produce(node, at / 1_000);
                    }
                    self.schedule(at + SLOT, Event::Slot);
                }
                Event::Others => {
                    self.push_out();
                    if self.fills_in.is_some() {
                        self.schedule(at + 1_000, Event::Others);
                    }
                }
                Event::Blocks { to, from, blocks } => {
                    if self.connected(to, from) {
                        self.hear_blocks(to, from, &blocks);
                    }
                }
                Event::Momentum { to, from, momentum } => {
                    if self.connected(to, from) {
                        self.hear_momentum(to, from, &momentum);
                    }
                }
            }
        }
        self.now = now;
    }

    pub(super) fn connected(&self, a: usize, b: usize) -> bool {
        self.nodes[a].peers.contains(&b)
    }

    /// Connect two nodes. Each gets the other's newest momentum, and its pool if
    /// that is the original node.
    pub(super) fn connect(&mut self, a: usize, b: usize) {
        if !self.nodes[a].up || !self.nodes[b].up || self.connected(a, b) {
            return;
        }
        self.nodes[a].peers.insert(b);
        self.nodes[b].peers.insert(a);
        for (from, to) in [(a, b), (b, a)] {
            let mut accounts: Vec<_> = match self.nodes[from].v1 {
                None => self.nodes[from].pool.values().cloned().collect(),
                Some(_) => Vec::new(),
            };
            for index in (1..accounts.len()).rev() {
                let other = self.rng.range(0, index as i64) as usize;
                accounts.swap(index, other);
            }
            let blocks: Vec<_> = accounts.into_iter().flatten().collect();
            let hashes = blocks.iter().map(|block| (to, block.hash));
            self.nodes[from].known.extend(hashes);
            if !blocks.is_empty() {
                self.send(Event::Blocks { to, from, blocks });
            }
            let momentum = Rc::clone(self.nodes[from].head());
            self.send(Event::Momentum { to, from, momentum });
        }
    }

    pub(super) fn disconnect(&mut self, a: usize, b: usize) {
        for (node, peer) in [(a, b), (b, a)] {
            let node = &mut self.nodes[node];
            node.peers.remove(&peer);
            node.known.retain(|(known, _)| *known != peer);
        }
    }

    /// From now on, only the pillars have what waits of `account`.
    pub(super) fn only_pillars_hold(&mut self, account: &Address) {
        for node in &mut self.nodes[self.pillars..] {
            node.pool.remove(account);
        }
    }

    /// Stop a node. Its pool is lost.
    pub(super) fn stop(&mut self, node: usize) {
        for peer in self.nodes[node].peers.clone() {
            self.disconnect(node, peer);
        }
        self.nodes[node].up = false;
        self.nodes[node].pool.clear();
    }

    pub(super) fn start(&mut self, node: usize) {
        self.nodes[node].up = true;
    }

    pub(super) fn is_up(&self, node: usize) -> bool {
        self.nodes[node].up
    }

    /// The newest momentum of the longest chain that a pillar has.
    pub(super) fn longest(&self) -> &Rc<Momentum> {
        let heads = self.nodes[..self.pillars].iter().map(Node::head);
        heads.max_by_key(|head| head.height).unwrap()
    }

    /// Take the blocks of `account` that wait, but the lowest so many, out of
    /// every pool but that of `node`, as a branch that loses does.
    pub(super) fn forget_elsewhere(&mut self, node: usize, account: &Address, lowest: usize) {
        for (other, at) in self.nodes.iter_mut().enumerate() {
            if other != node
                && let Some(waiting) = at.pool.get_mut(account)
            {
                waiting.truncate(lowest);
            }
        }
        for at in &mut self.nodes {
            at.pool.retain(|_, waiting| !waiting.is_empty());
        }
    }

    /// The node has only the chain up to `height`, as one that starts anew.
    pub(super) fn falls_back(&mut self, node: usize, height: u64) {
        while self.nodes[node].head().height > height {
            self.nodes[node].give_up();
        }
    }

    /// Whether one of so many pillars makes the momentum of this slot.
    fn is_its_slot(&self, slot: i64, pillars: i64) -> bool {
        let Some(seed) = self.shuffled else {
            return slot % pillars == 0;
        };
        let mut rng = Rng::new(seed ^ (slot / 30).cast_unsigned().wrapping_mul(0x9e37_79b9));
        let mut slots: Vec<_> = (0..30).map(|slot| slot % pillars).collect();
        for last in (1..slots.len()).rev() {
            slots.swap(last, rng.range(0, last as i64) as usize);
        }
        slots[(slot % 30) as usize] == 0
    }

    /// The node gives up the branch of its own.
    pub(super) fn rejoins(&mut self, node: usize) {
        self.alone = None;
        let on_the_chain = |nom: &Self| {
            let head = nom.nodes[node].head();
            let there = nom.nodes[0].momentum_at(head.height);
            there.is_some_and(|there| there.hash == head.hash)
        };
        while !on_the_chain(self) {
            self.nodes[node].give_up();
        }
    }

    /// How many blocks `account` has at `node`, with those that wait.
    pub(super) fn blocks(&self, node: usize, account: &Address) -> usize {
        self.nodes[node].chain_of(account).len()
    }

    /// What the blocks of `account` that wait at `node` pay with fused plasma.
    pub(super) fn paid(&self, node: usize, account: &Address) -> Vec<u64> {
        let waiting = self.nodes[node].waiting(account).iter();
        waiting.map(|block| block.fused).collect()
    }

    /// When a momentum of the longest chain confirmed the newest block of
    /// `account`, in seconds.
    pub(super) fn confirmed_at(&self, account: &Address) -> i64 {
        let head = self.longest();
        let block = head.ledger.chain(account).last().unwrap();
        let mut at = head;
        while at.height > head.ledger.confirmed[&block.hash] {
            at = &self.momentums[&at.previous];
        }
        at.time
    }

    /// Every node changes to a longer branch that has neither the momentum
    /// with the block of `account` at `height` nor any later one, and none of
    /// their blocks.
    pub(super) fn lose(&mut self, account: &Address, height: usize) {
        let block = &self.longest().ledger.chain(account)[height - 1];
        let from = self.longest().ledger.confirmed[&block.hash];
        let lost = self.longest().height - from + 1;
        for node in &mut self.nodes {
            while node.head().height >= from {
                node.give_up();
            }
        }
        for _ in 0..=lost {
            self.produce(0, self.now / 1_000);
        }
    }

    /// Somebody else calls the contract, from the first pillar's node.
    pub(super) fn stranger_calls(&mut self, data: Vec<u8>) {
        let stranger = Account::from_seed(&mut [0x99; 32]);
        self.fused.insert(stranger.address(), 100_000);
        send(self, 0, &stranger, (PTLC_CONTRACT, 0, data), 200).unwrap();
    }

    /// `user` calls the contract at the first pillar's node, and pays well. If it
    /// contradicts itself, the other pillars get a block for the same place in
    /// its chain that moves nothing. A momentum takes one of the two.
    pub(super) fn calls(
        &mut self,
        user: &Account,
        (token, amount): (TokenStandard, u128),
        data: Vec<u8>,
        contradicts: bool,
    ) -> Option<Hash> {
        let (position, pillars) = (next_position(self, 0, user), self.pillars);
        let nothing = Template::send(position, [0; 20], [0; 32], token, Vec::new());
        let amount = amount_from_u128(amount);
        let block = Template::send(position, PTLC_CONTRACT, amount, token, data);
        let mut publish = |node, block: Template| {
            // Both pay the same for their size, so the lower hash wins where they meet.
            let base = base_plasma(block.block_type, &block.to_address, &block.data);
            let block = user.sign(block.with_fused_plasma(200 * base)).unwrap();
            let json = json!([block.rpc_json()]);
            let taken = self.call(node, "ledger.publishRawTransaction", &json);
            taken.ok().map(|_| block.hash())
        };
        let hash = publish(0, block);
        if contradicts {
            for pillar in 1..pillars {
                publish(pillar, nothing.clone());
            }
        }
        hash
    }

    /// Whether a block of `user` waits at the first pillar's node.
    pub(super) fn waits_for(&self, user: &Account) -> bool {
        !self.nodes[0].waiting(&user.address()).is_empty()
    }

    /// Whether the first pillar's node has the block, or the longest chain does.
    pub(super) fn has(&self, hash: &Hash) -> bool {
        let mut waiting = self.nodes[0].pool.values().flatten();
        waiting.any(|block| block.hash == *hash)
            || self.longest().ledger.confirmed.contains_key(hash)
    }

    pub(super) fn entry(&self, id: &Hash) -> Option<&Entry> {
        self.longest().ledger.contract.entries.get(id)
    }

    /// An entry of `creator` that the first pillar's node has, maybe not in a
    /// momentum yet.
    pub(super) fn entry_of(&self, creator: &Address) -> Option<Hash> {
        let contract = self.nodes[0].contract();
        let mut entries = contract.entries.iter();
        let own = entries.find(|(_, entry)| entry.creator == *creator);
        own.map(|(id, _)| *id)
    }

    /// A call of the contract that any node has and that is `wanted`.
    pub(super) fn finds_a_call(&self, wanted: impl Fn(&Block) -> bool) -> Option<Rc<Block>> {
        let nodes = self.nodes.iter();
        let waiting = nodes.flat_map(|node| node.pool.values().flatten());
        let mut calls = waiting.chain(&self.longest().ledger.calls);
        let call = calls.find(|block| block.to == PTLC_CONTRACT && wanted(block));
        call.cloned()
    }

    /// Hand `node` so many calls of `user`, one upon the other, as a peer does.
    /// It does not pass them on. Returns how many it took.
    pub(super) fn hands(
        &mut self,
        node: usize,
        user: &Account,
        data: &[u8],
        count: usize,
    ) -> usize {
        let taken = (0..count).filter(|_| {
            let position = next_position(self, node, user);
            let block = Template::send(position, PTLC_CONTRACT, [0; 32], ZNN, data.to_vec());
            let block = user.sign(block.with_fused_plasma(20_000)).unwrap();
            let block = Block::read(&block.rpc_json()).unwrap();
            self.take(node, &block).is_ok()
        });
        taken.count()
    }

    /// Whether no node has a momentum that is not in the longest chain.
    pub(super) fn agrees(&self) -> bool {
        let longest = self.longest();
        self.nodes.iter().all(|node| {
            let mut at = longest;
            while at.height > node.head().height {
                at = &self.momentums[&at.previous];
            }
            at.hash == node.head().hash
        })
    }

    fn slot(&mut self, at: i64) {
        let pillar = self.rng.range(0, self.pillars as i64 - 1) as usize;
        let pillar = self.turns.pop().unwrap_or(pillar);
        let up = self.nodes[pillar].up && !self.rng.one_in(self.missed);
        if pillar == 0 && self.idles {
            return;
        }
        if pillar == 0 && up {
            self.fork();
        }
        if up && !self.makes_a_loser_too_long(pillar) {
            self.produce(pillar, at / 1_000);
        }
    }

    /// The first pillar gives up the newest momentum if another one made it and
    /// it has a block of the peer.
    fn fork(&mut self) {
        let head = Rc::clone(self.nodes[0].head());
        let Some(shunned) = self.shuns.filter(|_| self.forks) else {
            return;
        };
        let theirs = head.blocks.iter().any(|block| block.account == shunned);
        // Nobody else may have a longer branch, or this one is for nothing.
        let newest = self.longest().height == head.height;
        if head.by == 0 || head.height < 3 || !theirs || !newest || self.longest_loser == 0 {
            return;
        }
        self.nodes[0].give_up();
        self.forked += 1;
    }

    /// The oldest block of the shunned account that the first pillar has kept,
    /// that its owner has replaced, and that fits on its chain now.
    fn oldest_kept(&self) -> Option<Rc<Block>> {
        let node = &self.nodes[0];
        let (ledger, head) = (node.ledger(), node.head());
        let fits = |block: &&Rc<Block>| {
            let chain = ledger.chain(&block.account);
            let previous = chain.last().map_or([0; 32], |last| last.hash);
            let acknowledged = node.momentum_at(block.momentum.1).map(|m| m.hash);
            let fused = self.fused.get(&block.account).copied().unwrap_or(0);
            let taken: u64 = chain
                .iter()
                .filter(|b| ledger.confirmed[&b.hash] > block.momentum.1)
                .map(|b| b.fused)
                .sum();
            let received = block.receives()
                && (ledger.received.contains_key(&block.from)
                    || ledger
                        .confirmed
                        .get(&block.from)
                        .is_none_or(|at| *at > block.momentum.1));
            let current = node.waiting(&block.account).first();
            block.height == chain.len() as u64 + 1
                && block.previous == previous
                && acknowledged == Some(block.momentum.0)
                && chain
                    .last()
                    .is_none_or(|b| b.momentum.1 <= block.momentum.1)
                && block.fused + taken <= fused
                && !received
                && head.prices.paid_by(block, SCALE)
                && current.is_none_or(|current| current.hash != block.hash)
        };
        self.hoard.iter().find(fits).cloned()
    }

    /// Whether one more momentum of `pillar` leaves two branches, both of which
    /// are longer than one that loses may be.
    fn makes_a_loser_too_long(&self, pillar: usize) -> bool {
        let own = &self.nodes[pillar].chain;
        self.nodes[..self.pillars].iter().any(|other| {
            let mut same = own.len().min(other.chain.len());
            while own[same - 1].hash != other.chain[same - 1].hash {
                same -= 1;
            }
            let branches = (own.len() + 1 - same, other.chain.len() - same);
            branches.0.min(branches.1) > self.longest_loser
        })
    }

    /// The time of the momentum of the longest chain at `height`, in seconds, or
    /// of its newest one.
    pub(super) fn time_at(&self, height: u64) -> i64 {
        let mut at = self.longest();
        while at.height > height {
            at = &self.momentums[&at.previous];
        }
        at.time
    }

    /// The longest time between `from` and `until`, in seconds, in which none of
    /// `pillars` made a momentum of the longest chain.
    pub(super) fn longest_wait(&self, pillars: &[usize], from: i64, until: i64) -> i64 {
        let mut at = self.longest();
        let (mut next, mut longest) = (until, 0);
        while at.time > from {
            if at.time < until && pillars.contains(&at.by) {
                longest = longest.max(next - at.time);
                next = at.time;
            }
            at = &self.momentums[&at.previous];
        }
        longest.max(next - from)
    }

    /// At which height the longest chain has a call of `account` whose data
    /// begins with `selector`, if it has one.
    pub(super) fn called_at(&self, account: &Address, selector: &[u8]) -> Option<u64> {
        let ledger = &self.longest().ledger;
        let mut calls = ledger.chain(account).iter();
        let call = calls.rfind(|block| block.data.starts_with(selector))?;
        Some(ledger.confirmed[&call.hash])
    }

    /// At which height an Unlock ended the entry in the longest chain, whoever sent
    /// it, if one did.
    pub(super) fn unlocked_at(&self, id: &Hash) -> Option<u64> {
        let is_unlocked = |at: &&Rc<Momentum>| {
            let end = at.ledger.contract.ended.get(id);
            end.is_some_and(|(_, end)| *end == End::Unlocked)
        };
        let mut at = Some(self.longest()).filter(is_unlocked)?;
        while let Some(below) = self.momentums.get(&at.previous).filter(is_unlocked) {
            at = below;
        }
        Some(at.height)
    }

    /// The ledger of the longest chain without its newest momentums.
    pub(super) fn below(&self, momentums: usize) -> Rc<Ledger> {
        let mut at = self.longest();
        for _ in 0..momentums {
            at = self.momentums.get(&at.previous).unwrap_or(at);
        }
        Rc::clone(&at.ledger)
    }

    /// What `account` has won or lost of `token` in the longest chain.
    pub(super) fn change(&self, account: &Address, token: TokenStandard) -> i128 {
        let ledger = &self.longest().ledger;
        let moved = ledger.chain(account).iter().map(|block| {
            let (block, sign) = match block.receives() {
                true => (ledger.find(&block.from).unwrap(), 1),
                false => (block, -1),
            };
            let amount = i128::from_be_bytes(block.amount[16..].try_into().unwrap());
            if block.token == token {
                sign * amount
            } else {
                0
            }
        });
        moved.sum()
    }

    /// `pillar` makes a momentum at `time`, and then the contract's receives.
    fn produce(&mut self, pillar: usize, time: i64) {
        let shunned = self.shuns.filter(|_| pillar == 0);
        let waits = |account| !self.nodes[pillar].waiting(&account).is_empty();
        self.left_out += u32::from(shunned.is_some_and(waits));
        let old = match pillar == 0 && self.hoards {
            true => self.oldest_kept(),
            false => None,
        };
        self.old_ones += u32::from(old.is_some());
        let momentum = self.make(pillar, time, old);
        self.momentums.insert(momentum.hash, Rc::clone(&momentum));
        self.nodes[pillar].follow(momentum);
        self.announce(pillar, None);
        self.look_at_pool(pillar);
        while let Some(blocks) = self.next_receive(pillar) {
            let waiting = self.nodes[pillar].pool.entry(PTLC_CONTRACT).or_default();
            waiting.extend(blocks.iter().cloned());
            self.offer(pillar, &blocks);
        }
    }

    /// The momentum that `pillar` makes on its newest one.
    fn make(&self, pillar: usize, time: i64, old: Option<Rc<Block>>) -> Rc<Momentum> {
        let node = &self.nodes[pillar];
        let (head, prices) = (node.head(), node.head().prices);
        let mut blocks = node.waiting(&PTLC_CONTRACT).to_vec();
        let mut accounts: Vec<&[Rc<Block>]> = node
            .pool
            .iter()
            .filter(|(account, _)| **account != PTLC_CONTRACT)
            .filter(|(account, _)| pillar > 0 || self.shuns != Some(**account))
            .map(|(_, waiting)| waiting.as_slice())
            .collect();
        let others = self.traffic;
        let (mut used, mut fused, mut work) = (0, 0, 0);
        if let Some(old) = old {
            used += old.base;
            fused += old.base;
            blocks.push(old);
        }
        let mut others_came = false;
        let come = |used: &mut u64, fused: &mut u64, work: &mut u64| {
            let room = ROOM - *used;
            let all = (others.fused + others.work).max(1);
            let volume = room.min(others.fused + others.work);
            *used += volume;
            *fused += volume * others.fused / all;
            *work += volume * others.work / all;
        };
        while let Some(best) =
            (0..accounts.len()).max_by(|a, b| prices.compare(&accounts[*a][0], &accounts[*b][0]))
        {
            let block = &accounts[best][0];
            if !others_came && !prices.paid_by(block, others.pays + 1) {
                others_came = true;
                come(&mut used, &mut fused, &mut work);
            }
            if !prices.paid_by(block, SCALE) || used + block.base > ROOM {
                // The account's other blocks are built on this one.
                accounts.remove(best);
                continue;
            }
            used += block.base;
            let share = prices.fused_share(block);
            fused += share;
            work += block.base - share;
            blocks.push(Rc::clone(block));
            accounts[best] = &accounts[best][1..];
            if accounts[best].is_empty() {
                accounts.remove(best);
            }
        }
        if !others_came {
            come(&mut used, &mut fused, &mut work);
        }
        let mut hash = Sha256::new();
        hash.update(head.hash);
        hash.update(time.to_be_bytes());
        hash.update([pillar as u8]);
        for block in &blocks {
            hash.update(block.hash);
        }
        let height = head.height + 1;
        Rc::new(Momentum {
            hash: hash.finalize().into(),
            previous: head.hash,
            height,
            time,
            by: pillar,
            prices: prices.next(fused, work),
            ledger: match blocks.is_empty() {
                true => Rc::clone(&head.ledger),
                false => Rc::new(self.ledger_with(node, &blocks, height)),
            },
            blocks,
        })
    }

    /// The ledger of `node` with the blocks of the next momentum.
    fn ledger_with(&self, node: &Node, blocks: &[Rc<Block>], height: u64) -> Ledger {
        let mut ledger = node.ledger().clone();
        for block in blocks {
            let chain = ledger.chains.entry(block.account).or_default();
            assert_eq!(block.height, chain.len() as u64 + 1);
            chain.push(Rc::clone(block));
            ledger.confirmed.insert(block.hash, height);
            if block.receives() {
                ledger.received.insert(block.from, Rc::clone(block));
            }
            if block.kind == CONTRACT_RECEIVE {
                let call = Rc::clone(&ledger.calls[ledger.contract.received]);
                let time = node.momentum_at(block.momentum.1).unwrap().time;
                ledger.contract.receive(&call, time);
            }
        }
        let calls = blocks.iter().filter(|block| block.to == PTLC_CONTRACT);
        ledger.calls.extend(calls.cloned());
        ledger
    }

    /// The contract's receive of the next call that waits for it at `node`,
    /// with the sends that go with it.
    fn next_receive(&self, node: usize) -> Option<Vec<Rc<Block>>> {
        let node = &self.nodes[node];
        let mut contract = node.contract();
        let call = node.ledger().calls.get(contract.received)?;
        let at = node
            .momentum_at(node.ledger().confirmed[&call.hash])
            .unwrap();
        let chain = node.chain_of(&PTLC_CONTRACT);
        let mut block = Block {
            hash: [0; 32],
            kind: CONTRACT_SEND,
            account: PTLC_CONTRACT,
            height: chain.len() as u64 + 1,
            previous: chain.last().map_or([0; 32], |block| block.hash),
            momentum: (at.hash, at.height),
            to: [0; 20],
            amount: [0; 32],
            token: [0; 10],
            from: [0; 32],
            data: Vec::new(),
            fused: 0,
            difficulty: 0,
            nonce: [0; 8],
            base: 0,
            payouts: Vec::new(),
        };
        let mut blocks = Vec::new();
        if let Some((to, token, amount)) = contract.receive(call, at.time) {
            let payout = Block {
                to,
                token,
                amount,
                ..block.clone()
            }
            .sealed();
            block.height += 1;
            block.previous = payout.hash;
            block.payouts.push(Rc::clone(&payout));
            blocks.push(payout);
        }
        block.kind = CONTRACT_RECEIVE;
        block.from = call.hash;
        blocks.push(block.sealed());
        Some(blocks)
    }

    /// Offer blocks to every peer that has not had them.
    fn offer(&mut self, from: usize, blocks: &[Rc<Block>]) {
        for to in self.nodes[from].peers.clone() {
            let known = &mut self.nodes[from].known;
            let new = blocks.iter().filter(|block| known.insert((to, block.hash)));
            let blocks: Vec<_> = new.cloned().collect();
            if !blocks.is_empty() {
                self.send(Event::Blocks { to, from, blocks });
            }
        }
    }

    fn announce(&mut self, from: usize, except: Option<usize>) {
        for to in self.nodes[from].peers.clone() {
            if Some(to) != except {
                let momentum = Rc::clone(self.nodes[from].head());
                self.send(Event::Momentum { to, from, momentum });
            }
        }
    }

    fn hear_blocks(&mut self, node: usize, from: usize, blocks: &[Rc<Block>]) {
        let hashes = blocks.iter().map(|block| (from, block.hash));
        self.nodes[node].known.extend(hashes);
        let passes_on = self.nodes[node].v1.is_some();
        let mut new = Vec::new();
        for block in blocks {
            let had = self.nodes[node].holds(block);
            match self.admit(node, block, true) {
                Ok(()) if !had => new.push(Rc::clone(block)),
                Ok(()) => {}
                Err(_) if passes_on => {}
                Err(_) => break,
            }
        }
        if passes_on && !new.is_empty() {
            self.passed_on += 1;
            self.offer(node, &new);
        }
    }

    fn hear_momentum(&mut self, node: usize, from: usize, momentum: &Rc<Momentum>) {
        let at = &mut self.nodes[node];
        if momentum.height <= at.head().height {
            return;
        }
        let mut branch = vec![Rc::clone(momentum)];
        loop {
            let lowest = branch.last().unwrap();
            let below = at.momentum_at(lowest.height - 1);
            if below.is_some_and(|below| below.hash == lowest.previous) {
                break;
            }
            branch.push(Rc::clone(&self.momentums[&lowest.previous]));
        }
        let kept = branch.last().unwrap().height as usize - 1;
        if at.chain.len() - kept > DEEPEST {
            return;
        }
        self.deepest = self.deepest.max(at.chain.len() - kept);
        while at.chain.len() > kept {
            at.give_up();
        }
        for momentum in branch.into_iter().rev() {
            at.follow(momentum);
        }
        self.announce(node, Some(from));
        self.look_at_pool(node);
    }

    fn look_at_pool(&mut self, node: usize) {
        let (blocks, forgotten) = self.nodes[node].looks_at_its_pool(self.now);
        self.forgotten += forgotten;
        if blocks.is_empty() {
            return;
        }
        self.offered_again += 1;
        for to in self.nodes[node].peers.clone() {
            let hashes = blocks.iter().map(|block| (to, block.hash));
            self.nodes[node].known.extend(hashes);
            let (from, blocks) = (node, blocks.clone());
            self.send(Event::Blocks { to, from, blocks });
        }
    }

    /// Put a block into a node's pool. Nothing changes if it is there.
    fn take(&mut self, node: usize, block: &Rc<Block>) -> Result<(), &'static str> {
        self.admit(node, block, false)
    }

    /// The same, for a block that a peer `gave` it, or that came in over its RPC.
    fn admit(&mut self, node: usize, block: &Rc<Block>, gave: bool) -> Result<(), &'static str> {
        let at = &self.nodes[node];
        if at.holds(block) {
            return Ok(());
        }
        if block.account == PTLC_CONTRACT {
            // A node knows what the next one has to be.
            let next = self.next_receive(node).unwrap_or_default();
            return match next.iter().any(|next| next.hash == block.hash) {
                true if block.kind == CONTRACT_SEND => Ok(()),
                true => {
                    let waiting = self.nodes[node].pool.entry(PTLC_CONTRACT).or_default();
                    waiting.extend(next);
                    Ok(())
                }
                false => Err("not the contract's next block"),
            };
        }
        let confirmed = at.ledger().chain(&block.account).len() as u64;
        if block.height <= confirmed {
            return Err("previous block has a cemented block on top");
        }
        let acknowledged = at.momentum_at(block.momentum.1).map(|m| m.hash);
        if acknowledged != Some(block.momentum.0) {
            return Err("momentum-acknowledged is missing");
        }
        let chain = at.chain_of(&block.account);
        let below = (block.height as usize)
            .checked_sub(2)
            .map(|at| chain.get(at));
        match below {
            None if block.previous == [0; 32] => {}
            Some(Some(below)) if below.hash == block.previous => {
                if below.momentum.1 > block.momentum.1 {
                    return Err("momentum-acknowledged is below that of the previous block");
                }
            }
            _ => return Err("previous block is missing"),
        }
        if block.kind == USER_RECEIVE {
            let send = at.ledger().confirmed.get(&block.from);
            if send.is_none_or(|height| *height > block.momentum.1) {
                return Err("from block is missing");
            }
            if at.ledger().find(&block.from).unwrap().to != block.account {
                return Err("from block is for another account");
            }
            let mut before = chain.iter().take(block.height as usize - 1);
            if before.any(|b| b.receives() && b.from == block.from) {
                return Err("from block was received");
            }
        }
        if block.to == PTLC_CONTRACT && Call::read(&block.data, &block.amount).is_none() {
            return Err("the contract cannot read the call");
        }
        let work = pow::data_hash(&block.account, &block.previous);
        if block.difficulty > 0 && !pow::meets(&block.nonce, &work, block.difficulty) {
            return Err("the proof of work is not valid");
        }
        let fused = self.fused.get(&block.account).copied().unwrap_or(0);
        if block.fused > at.plasma(&block.account, block.height, block.momentum.1, fused) {
            return Err("not enough plasma");
        }
        if block.fused + block.work() < block.base {
            return Err("not enough total plasma");
        }
        let place = (block.height - confirmed) as usize - 1;
        if let Some(rival) = at.waiting(&block.account).get(place) {
            at.head().prices.prefers(block, rival)?;
        } else if at.v1.is_some() {
            let before = at.head().height - 1;
            let before = at.momentum_at(before).filter(|_| gave);
            let mut prices = [Some(at.head()), before].into_iter().flatten();
            if !prices.any(|momentum| momentum.prices.paid_by(block, SCALE)) {
                self.too_cheap += 1;
                return Err("block price is too small");
            }
        }
        let waiting = self.nodes[node].pool.entry(block.account).or_default();
        let is_first = waiting.is_empty();
        waiting.truncate(place);
        waiting.push(Rc::clone(block));
        let at = &mut self.nodes[node];
        let height = at.head().height;
        if let Some(accounts) = at.v1.as_mut().filter(|_| place == 0) {
            // A block that takes the place of another one does not come later.
            let before = accounts.get(&block.account).filter(|_| !is_first);
            let came = before.map_or(self.now, |waits| waits.came);
            accounts.insert(block.account, Waits::new(block, height, came));
        }
        if node == 0 && self.hoards && self.shuns == Some(block.account) {
            self.hoard.push(Rc::clone(block));
        }
        Ok(())
    }

    /// A block with what the node's chain adds to it.
    fn shown(&self, node: &Node, block: &Block) -> Value {
        let ledger = node.ledger();
        let detail = |hash: &Hash| {
            let at = node.momentum_at(*ledger.confirmed.get(hash)?)?;
            Some(json!({
                "numConfirmations": node.head().height - at.height + 1,
                "momentumHeight": at.height,
                "momentumHash": encode::hex(&at.hash),
                "momentumTimestamp": at.time,
            }))
        };
        let paired = match block.receives() {
            true => ledger.find(&block.from),
            false => ledger.received.get(&block.hash),
        };
        let mut shown = block.json();
        shown["confirmationDetail"] = json!(detail(&block.hash));
        if let Some(paired) = paired {
            shown["pairedAccountBlock"] = paired.json();
            shown["pairedAccountBlock"]["confirmationDetail"] = json!(detail(&paired.hash));
        }
        shown
    }

    /// Answer a call of the node's RPC.
    pub(super) fn call(
        &mut self,
        node: usize,
        method: &str,
        params: &Value,
    ) -> Result<Value, &'static str> {
        let at = &self.nodes[node];
        let account =
            |index: usize| -> Address { as_bech32(params[index].as_str().unwrap(), "z").unwrap() };
        let hash = |index: usize| -> Hash { as_hex(params[index].as_str().unwrap()).unwrap() };
        let number = |index: usize| params[index].as_u64().unwrap();
        let momentum = |momentum: &Momentum| {
            json!({
                "chainIdentifier": CHAIN,
                "hash": encode::hex(&momentum.hash),
                "height": momentum.height,
                "timestamp": momentum.time,
                "nextFusionPrice": momentum.prices.fusion,
                "nextWorkPrice": momentum.prices.work,
            })
        };
        let list = |blocks: Vec<Value>| json!({"count": blocks.len(), "list": blocks});
        Ok(match method {
            "ledger.getFrontierMomentum" => momentum(at.head()),
            "ledger.getMomentumsByHeight" => {
                let height = number(0);
                let found = (height..height + number(1)).filter_map(|at_| at.momentum_at(at_));
                list(found.map(|found| momentum(found)).collect())
            }
            "ledger.getFrontierAccountBlock" => match at.chain_of(&account(0)).last() {
                Some(top) => self.shown(at, top),
                None => Value::Null,
            },
            "ledger.getAccountBlockByHash" => match at.ledger().find(&hash(0)) {
                Some(block) => self.shown(at, block),
                None => Value::Null,
            },
            "ledger.getAccountBlocksByHeight" => {
                let chain = at.chain_of(&account(0));
                let from = number(1) as usize - 1;
                let page = chain.iter().skip(from).take(number(2) as usize);
                list(page.map(|block| self.shown(at, block)).collect())
            }
            "ledger.getUnreceivedBlocksByAddress" => {
                let account = account(0);
                let chain = at.chain_of(&account);
                let received = |send: &&Rc<Block>| {
                    let mut blocks = chain.iter();
                    blocks.any(|block| block.receives() && block.from == send.hash)
                };
                let sends = at.ledger().sends_to(&account);
                let mut sends: Vec<_> = sends.filter(|send| !received(send)).collect();
                sends.sort_by_key(|send| send.hash);
                let (page, size) = (number(1) as usize, number(2) as usize);
                let page = sends.into_iter().skip(page * size).take(size);
                list(page.map(|block| self.shown(at, block)).collect())
            }
            "embedded.ptlc.getById" => {
                let id = hash(0);
                let contract = at.contract();
                let entry = contract.entries.get(&id).ok_or("data non existent")?;
                json!({
                    "id": encode::hex(&id),
                    "timeLocked": encode::address(&entry.creator),
                    "tokenStandard": encode::token(&entry.token),
                    "amount": encode::amount(&entry.amount),
                    "expirationTime": entry.expiry,
                    "pointType": entry.lock.kind,
                    "pointLock": STANDARD.encode(&entry.lock.point),
                    "destination": encode::address(&entry.destination),
                })
            }
            "embedded.plasma.get" => {
                let fused = self.fused.get(&account(0)).copied().unwrap_or(0);
                json!({"currentPlasma": 0, "maxPlasma": fused, "qsrAmount": "0"})
            }
            "embedded.plasma.getRequiredPoWForAccountBlock" => {
                let asked = &params[0];
                let account = as_bech32(asked["address"].as_str().unwrap(), "z").unwrap();
                let to = as_bech32(asked["toAddress"].as_str().unwrap(), "z").unwrap();
                let data = decode64(asked["data"].as_str().unwrap()).unwrap();
                // What a call says is not out before its block is.
                assert!(data.iter().skip(4).all(|byte| *byte == 0), "{data:?}");
                let base = base_plasma(asked["blockType"].as_u64().unwrap(), &to, &data);
                let fused = self.fused.get(&account).copied().unwrap_or(0);
                let head = at.head();
                let available = at.plasma(&account, u64::MAX, head.height, fused);
                let Prices { fusion, work } = head.prices;
                let required = (base * fusion).div_ceil(SCALE);
                let difficulty = if available >= required {
                    0
                } else {
                    let short = base - available * SCALE / fusion;
                    (short * work).div_ceil(SCALE) * pow::DIFFICULTY_PER_PLASMA
                };
                json!({
                    "availablePlasma": available,
                    "basePlasma": base,
                    "requiredDifficulty": difficulty,
                    "requiredFusedPlasma": required,
                })
            }
            "ledger.publishRawTransaction"
                if self.no_loose == Some(node)
                    && (params[0]["blockType"] == json!(USER_RECEIVE)
                        || params[0]["toAddress"] == params[0]["address"]) =>
            {
                self.refused += 1;
                return Err("refused");
            }
            "ledger.publishRawTransaction" => {
                let block = Block::read(&params[0]).ok_or("the block is malformed")?;
                let (had, is_v1) = (at.holds(&block), at.v1.is_some());
                self.take(node, &block)?;
                if is_v1 && had {
                    return Ok(Value::Null);
                }
                if is_v1 {
                    // It may have had the block before, and its peers too.
                    let known = &mut self.nodes[node].known;
                    known.retain(|(_, hash)| *hash != block.hash);
                }
                self.offer(node, &[block]);
                Value::Null
            }
            other => panic!("no answer for {other}"),
        })
    }
}

/// A network without a momentum but the first. The tests make each one.
fn still(pillars: usize, nodes: usize) -> Nom {
    let mut nom = Nom::new(pillars, nodes, 1_800_000_000_000, Rng::new(1));
    nom.missed = 1;
    nom
}

/// `pillar` makes a momentum, and every message arrives.
fn momentum(nom: &mut Nom, pillar: usize) {
    nom.advance(nom.now + SLOT);
    nom.produce(pillar, nom.now / 1_000);
    nom.advance(nom.now + 1_000);
}

/// A user's account, and the plasma of the QSR fused for it.
fn user(nom: &mut Nom, seed: u8, fused: u64) -> Account {
    let account = Account::from_seed(&mut [seed; 32]);
    nom.fused.insert(account.address(), fused);
    account
}

/// Where the user's next block goes at `node`.
fn next_position(nom: &Nom, node: usize, user: &Account) -> Position {
    let at = &nom.nodes[node];
    let chain = at.chain_of(&user.address());
    Position {
        chain_id: CHAIN,
        previous_hash: chain.last().map_or([0; 32], |below| below.hash),
        height: chain.len() as u64 + 1,
        momentum_hash: at.head().hash,
        momentum_height: at.head().height,
    }
}

/// Publish the user's next send at `node`, which pays `fused` plasma.
fn send(
    nom: &mut Nom,
    node: usize,
    user: &Account,
    (to, amount, data): (Address, u128, Vec<u8>),
    fused: u64,
) -> Result<Hash, &'static str> {
    let position = next_position(nom, node, user);
    let block = Template::send(position, to, amount_from_u128(amount), ZNN, data);
    let block = user.sign(block.with_fused_plasma(fused)).unwrap();
    let block = (block.hash(), block.rpc_json());
    nom.call(node, "ledger.publishRawTransaction", &json!([block.1]))?;
    Ok(block.0)
}

const NOTHING: (Address, u128, Vec<u8>) = ([0; 20], 0, Vec::new());

fn confirmed(nom: &Nom, hash: &Hash) -> bool {
    nom.longest().ledger.confirmed.contains_key(hash)
}

/// The nodes that a block came to do not pass it on, and its first node offers
/// it to each peer once. A real devnet did the same, with a node that had no
/// pillar for a peer: it followed the chain, and its block never got into it.
#[test]
fn a_block_goes_once_to_the_peers_of_the_node_that_it_came_in_at() {
    let mut nom = still(1, 3);
    let (pillar, between, far) = (0, 1, 2);
    nom.connect(pillar, between);
    nom.connect(between, far);
    let user = user(&mut nom, 1, 1_000);
    let hash = send(&mut nom, far, &user, NOTHING, 21).unwrap();
    let waits = |nom: &Nom| {
        [pillar, between, far].map(|node| nom.nodes[node].waiting(&user.address()).len())
    };
    for _ in 0..3 {
        momentum(&mut nom, pillar);
        assert_eq!(nom.nodes[far].head().hash, nom.longest().hash);
        assert_eq!((waits(&nom), confirmed(&nom, &hash)), ([0, 1, 1], false));
    }
    // A new connection gets the whole pool.
    nom.connect(pillar, far);
    nom.advance(nom.now + 1_000);
    assert_eq!(waits(&nom), [1, 1, 1]);
    nom.forget_elsewhere(far, &user.address(), 0);
    momentum(&mut nom, pillar);
    assert_eq!((waits(&nom), confirmed(&nom, &hash)), ([0, 0, 1], false));
    nom.disconnect(pillar, far);
    nom.connect(pillar, far);
    nom.advance(nom.now + 1_000);
    momentum(&mut nom, pillar);
    assert_eq!((waits(&nom), confirmed(&nom, &hash)), ([0, 0, 0], true));
}

/// go-zenon-v1 passes on what a peer has given it, so a block gets to a pillar
/// that is no peer of its first node. The live test of such a node saw the same.
#[test]
fn a_new_node_passes_a_block_on() {
    let mut nom = still(1, 3);
    let (pillar, between, far) = (0, 1, 2);
    nom.renew(between);
    nom.connect(pillar, between);
    nom.connect(between, far);
    let user = user(&mut nom, 1, 1_000);
    let hash = send(&mut nom, far, &user, NOTHING, 21).unwrap();
    momentum(&mut nom, pillar);
    assert!(confirmed(&nom, &hash) && nom.passed_on == 1);
}

/// go-zenon-v1 takes no block below the price, where the original node lets it
/// wait. It still takes one that a peer gave it if that pays the price of the
/// momentum before, and one in the place of another that pays less.
#[test]
fn a_new_node_refuses_a_block_below_the_price() {
    for new in [false, true] {
        let mut nom = still(1, 1);
        if new {
            nom.renew(0);
        }
        let [first, second] = [1, 2].map(|seed| user(&mut nom, seed, 1_000));
        nom.traffic = Traffic {
            fused: ROOM,
            work: 0,
            pays: 2_000,
        };
        momentum(&mut nom, 0);
        assert_eq!(nom.longest().prices.fusion, 1_100);
        // A block without data has 21 of base plasma.
        let low = send(&mut nom, 0, &first, NOTHING, 23);
        assert_eq!(low.err(), new.then_some("block price is too small"));
        assert_eq!(nom.too_cheap, u32::from(new));
        send(&mut nom, 0, &second, NOTHING, 24).unwrap();
        momentum(&mut nom, 0);
        assert_eq!(nom.longest().prices.fusion, 1_210);

        let waits = nom.nodes[0].waiting(&second.address())[0].clone();
        let pays = |fused: u64| {
            Block {
                fused,
                ..(*waits).clone()
            }
            .sealed()
        };
        nom.take(0, &pays(25)).unwrap();
        nom.nodes[0].pool.clear();
        assert_eq!(nom.take(0, &pays(25)).is_err(), new);
        nom.nodes[0].pool.clear();
        nom.admit(0, &pays(24), true).unwrap();
        nom.nodes[0].pool.clear();
        assert_eq!(nom.admit(0, &pays(23), true).is_err(), new);
    }
}

/// A new connection gets nothing that waits at a go-zenon-v1 node. That node
/// offers it to all of its peers again after two momentums, and so a pillar that
/// has forgotten a block gets it back.
#[test]
fn a_new_node_offers_a_block_again() {
    let mut nom = still(1, 3);
    let (pillar, node, late) = (0, 1, 2);
    nom.renew(node);
    nom.connect(pillar, node);
    let user = user(&mut nom, 1, 1_000);
    nom.advance(nom.now + 1_000);
    let hash = send(&mut nom, node, &user, NOTHING, 21).unwrap();
    nom.advance(nom.now + 1_000);
    nom.forget_elsewhere(node, &user.address(), 0);
    nom.connect(node, late);
    momentum(&mut nom, pillar);
    let waits = |nom: &Nom, node: usize| nom.nodes[node].waiting(&user.address()).len();
    assert_eq!([pillar, node, late].map(|at| waits(&nom, at)), [0, 1, 0]);
    momentum(&mut nom, pillar);
    assert_eq!([pillar, node, late].map(|at| waits(&nom, at)), [1, 1, 1]);
    assert_eq!(nom.offered_again, 1);
    momentum(&mut nom, pillar);
    assert!(confirmed(&nom, &hash));
}

/// go-zenon-v1 forgets what waits for an account after an hour. While it waits,
/// the node offers it again less and less often, and not for ever.
#[test]
fn a_new_node_forgets_what_waits_for_an_hour() {
    let mut nom = still(1, 2);
    let (pillar, node) = (0, 1);
    nom.renew(node);
    nom.connect(pillar, node);
    let user = user(&mut nom, 1, 1_000);
    nom.shuns = Some(user.address());
    nom.advance(nom.now + 1_000);
    send(&mut nom, node, &user, NOTHING, 21).unwrap();
    let mut offered = Vec::new();
    for height in 1.. {
        momentum(&mut nom, pillar);
        if nom.offered_again as usize > offered.len() {
            offered.push(height);
        }
        if nom.nodes[node].waiting(&user.address()).is_empty() {
            assert_eq!((height, nom.forgotten), (FORGETS_AFTER, 1));
            break;
        }
    }
    assert_eq!(offered[..6], [2, 5, 11, 23, 47, 71]);
    assert_eq!(offered.len(), OFFERS as usize);
}

/// While others fill its pool, a go-zenon-v1 node forgets a block once as many
/// of them have come as it has room for, whatever that pays. One that takes its
/// place does not come later. The original node has no such limit.
#[test]
fn a_new_node_makes_room_in_a_full_pool() {
    for new in [false, true] {
        let mut nom = still(1, 1);
        if new {
            nom.renew(0);
        }
        let user = user(&mut nom, 1, 1_000);
        nom.fill_pools(Some(5_000));
        let start = nom.now;
        send(&mut nom, 0, &user, NOTHING, 100).unwrap();
        nom.advance(start + 3_000);
        let first = Rc::clone(&nom.nodes[0].waiting(&user.address())[0]);
        let more = Block {
            fused: 1_000,
            ..(*first).clone()
        };
        nom.take(0, &more.sealed()).unwrap();
        nom.advance(start + 4_999);
        assert_eq!(nom.blocks(0, &user.address()), 1);
        nom.advance(start + 5_000);
        assert_eq!(nom.blocks(0, &user.address()), usize::from(!new));
        assert_eq!(nom.pushed_out, u32::from(new));

        nom.fill_pools(None);
        if new {
            send(&mut nom, 0, &user, NOTHING, 100).unwrap();
        }
        nom.advance(start + 60_000);
        assert_eq!(nom.blocks(0, &user.address()), 1);
    }
}

/// A node changes to a longer branch, not to one of the same length, and
/// forgets the blocks of the momentums that it gives up.
#[test]
fn a_branch_that_loses_takes_its_blocks_with_it() {
    let mut nom = still(2, 3);
    let (first, second, node) = (0, 1, 2);
    nom.connect(first, node);
    let user = user(&mut nom, 1, 1_000);
    let hash = send(&mut nom, node, &user, NOTHING, 21).unwrap();
    momentum(&mut nom, first);
    momentum(&mut nom, second);
    nom.connect(first, second);
    nom.advance(nom.now + 1_000);
    assert!(!nom.agrees());
    assert_eq!(nom.nodes[node].head().hash, nom.nodes[first].head().hash);
    momentum(&mut nom, second);
    assert!(nom.agrees() && nom.deepest == 1);
    assert!(!confirmed(&nom, &hash));
    let waits = [first, second, node].map(|node| nom.nodes[node].pool.len());
    assert_eq!(waits, [0, 0, 0]);
    // Another block takes its place.
    let other = send(&mut nom, node, &user, NOTHING, 22).unwrap();
    assert_ne!(other, hash);
    momentum(&mut nom, first);
    assert!(confirmed(&nom, &other));
}

/// The time of the momentum that confirms a call decides, whenever the
/// contract receives it. A Create that comes too late is paid back.
#[test]
fn the_contract_goes_by_the_momentum_that_confirmed_a_call() {
    use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};

    let secret = SecretKey::from_slice(&[7; 32]).unwrap();
    let lock = PublicKey::from_secret_key(&Secp256k1::signing_only(), &secret).serialize();
    // The momentum with the later calls comes after 21 seconds.
    for (expires, unlocks, end) in [
        (21, false, End::Reclaimed),
        (21, true, End::Reclaimed),
        (22, true, End::Unlocked),
    ] {
        let mut nom = still(1, 1);
        let [alice, bob] = [1, 2].map(|seed| user(&mut nom, seed, 1_000));
        let expiry = nom.now / 1_000 + expires;
        let create = |expiry, to: &Account| {
            let data = abi::create(expiry, PointType::Secp256k1Point, &lock, &to.address());
            (PTLC_CONTRACT, 5, data.unwrap())
        };
        let id = send(&mut nom, 0, &alice, create(expiry, &bob), 200).unwrap();
        momentum(&mut nom, 0);
        assert_eq!(nom.nodes[0].contract().entries.len(), 1);
        assert!(nom.longest().ledger.contract.entries.is_empty());
        let wrong = abi::unlock(&id, PointType::Secp256k1Point, &[8; 32]).unwrap();
        let right = abi::unlock(&id, PointType::Secp256k1Point, &[7; 32]).unwrap();
        for data in [wrong, right] {
            if unlocks {
                send(&mut nom, 0, &bob, (PTLC_CONTRACT, 0, data), 200).unwrap();
            }
        }
        let reclaim = (PTLC_CONTRACT, 0, abi::reclaim(&id));
        send(&mut nom, 0, &alice, reclaim, 200).unwrap();
        momentum(&mut nom, 0);
        momentum(&mut nom, 0);
        let contract = &nom.longest().ledger.contract;
        assert_eq!(contract.ended[&id].1, end, "{expires} {unlocks}");
        let paid = if end == End::Unlocked { &bob } else { &alice };
        assert_eq!(nom.longest().ledger.waiting_for(&paid.address()), 1);

        let late = create(nom.now / 1_000, &bob);
        send(&mut nom, 0, &alice, late, 200).unwrap();
        momentum(&mut nom, 0);
        momentum(&mut nom, 0);
        let ledger = &nom.longest().ledger;
        assert!(ledger.contract.entries.is_empty());
        let back = 1 + usize::from(end == End::Reclaimed);
        assert_eq!(ledger.waiting_for(&alice.address()), back);
    }
}

/// A pillar takes what pays the most first, and nothing below the price. Full
/// momentums raise the prices by a tenth each, and empty ones lower them by a
/// twentieth. In the place of a block that waits a node takes one that pays
/// more.
#[test]
fn a_momentum_takes_the_blocks_that_pay_the_most() {
    let mut nom = still(1, 1);
    let [rich, poor] = [1, 2].map(|seed| user(&mut nom, seed, 1_000));
    nom.traffic = Traffic {
        fused: ROOM,
        work: 0,
        pays: 2_000,
    };
    let low = send(&mut nom, 0, &poor, NOTHING, 42).unwrap();
    let high = send(&mut nom, 0, &rich, NOTHING, 43).unwrap();
    momentum(&mut nom, 0);
    assert_eq!(
        [low, high].map(|hash| confirmed(&nom, &hash)),
        [false, true]
    );
    assert_eq!(
        nom.longest().prices,
        Prices {
            fusion: 1_100,
            work: 1_000
        }
    );
    let before = nom.nodes[0].waiting(&poor.address())[0].clone();
    let instead = |fused: u64| {
        Block {
            fused,
            ..(*before).clone()
        }
        .sealed()
    };
    assert!(nom.take(0, &instead(41)).is_err());
    nom.take(0, &instead(47)).unwrap();
    nom.traffic = Traffic::default();
    momentum(&mut nom, 0);
    assert_eq!(nom.longest().prices.fusion, 1_100 - 1_100 / 20 + 1);
    assert_eq!(nom.longest().ledger.chain(&poor.address())[0].fused, 47);

    let price = |fusion, used| {
        Prices {
            fusion,
            work: LEAST,
        }
        .next(used, 0)
        .fusion
    };
    assert_eq!(
        [0, TARGET, 3 * TARGET, ROOM].map(|used| price(2_000, used)),
        [1_900, 2_000, 2_200, 2_200]
    );
    assert_eq!(price(LEAST, 0), LEAST);
    // An account has the plasma of its blocks back once they are confirmed.
    assert_eq!(
        send(&mut nom, 0, &poor, NOTHING, 1_001),
        Err("not enough plasma")
    );
    send(&mut nom, 0, &poor, NOTHING, 990).unwrap();
    assert_eq!(
        send(&mut nom, 0, &poor, NOTHING, 11),
        Err("not enough plasma")
    );
    assert_eq!(
        send(&mut nom, 0, &poor, NOTHING, 10),
        Err("not enough total plasma")
    );
}
