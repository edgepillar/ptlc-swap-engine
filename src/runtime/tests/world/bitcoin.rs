//! A Bitcoin network in memory: the parties' nodes and a miner's.
//!
//! Each is a [`Core`], with a chain, a mempool and a wallet of its own. Blocks
//! come at random. The price of a place in the next one goes up and down,
//! and now and then a branch of a few blocks loses. A node passes a
//! transaction on when it takes it, and again when its party sends it again,
//! as Bitcoin Core does. A node that was away misses what came meanwhile, but
//! for the blocks.

use std::collections::BTreeMap;

use bitcoin::{OutPoint, ScriptBuf, Transaction, Txid, consensus::encode::deserialize_hex};
use serde_json::Value;

use super::super::fake_node::core::{Core, Refusal};
use crate::session::{agreement::BitcoinAgreement, tests::Rng};

const MINER: usize = 2;

enum Event {
    Block,
    /// A transaction arrives, after the one it spends if that waits too.
    Transactions(usize, Vec<Transaction>),
    /// A node learns of the miner's chain.
    Chain(usize),
}

pub(super) struct Bitcoin {
    /// In milliseconds.
    now: i64,
    /// Those of Alice, Bob and the miner.
    pub(super) nodes: [Core; 3],
    up: [bool; 3],
    linked: [bool; 3],
    events: BTreeMap<(i64, u64), Event>,
    numbered: u64,
    rng: Rng,
    /// How many seconds a block takes on average.
    spacing: i64,
    /// The least and the most that a place in a block costs, in sat/vB.
    pub(super) prices: (i64, i64),
    market: i64,
    /// One block in so many ends a branch that loses, of so many blocks at
    /// most.
    pub(super) branches: u64,
    pub(super) longest_branch: i64,
    /// One block in so many leaves out what pays to one of these scripts.
    pub(super) shuns: Option<(u64, Vec<ScriptBuf>)>,
    /// How many blocks left something out.
    pub(super) left_out: u32,
    /// One block in so many takes the place of the newest one if that has
    /// something of theirs, and leaves it out.
    pub(super) undoes: u64,
    pub(super) undone: u32,
    /// One block in three says that it is as early or as late as nodes accept.
    pub(super) odd_times: bool,
    /// From when on every block says that it is two hours later, in seconds.
    pub(super) ahead_from: i64,
}

/// The most that a node lets a block be ahead of its clock, in seconds.
const AHEAD: i64 = 7_200;

impl Bitcoin {
    pub(super) fn new(agreement: &BitcoinAgreement, spacing: i64, now: i64, rng: Rng) -> Self {
        let node = || Core::new(agreement, None, now / 1_000);
        let mut network = Self {
            now,
            nodes: [node(), node(), node()],
            up: [true; 3],
            linked: [true; 3],
            events: BTreeMap::new(),
            numbered: 0,
            rng,
            spacing,
            prices: (1, 5),
            market: 1,
            branches: u64::MAX,
            longest_branch: 1,
            shuns: None,
            left_out: 0,
            undoes: u64::MAX,
            undone: 0,
            odd_times: false,
            ahead_from: i64::MAX,
        };
        let first = network.gap();
        network.schedule(now + first, Event::Block);
        network
    }

    fn schedule(&mut self, at: i64, event: Event) {
        self.numbered += 1;
        self.events.insert((at, self.numbered), event);
    }

    /// The milliseconds until the next block: blocks come independently of
    /// each other.
    fn gap(&mut self) -> i64 {
        let share = (self.rng.next() >> 11) as f64 / (1u64 << 53) as f64;
        let seconds = -(1.0 - share).ln() * self.spacing as f64;
        (seconds * 1_000.0) as i64 + 1
    }

    /// Let everything happen that does until `now`.
    pub(super) fn advance(&mut self, now: i64) {
        while let Some(next) = self.events.first_entry() {
            if next.key().0 > now {
                break;
            }
            let ((at, _), event) = next.remove_entry();
            self.tick(at);
            match event {
                Event::Block => self.block(at),
                Event::Transactions(to, transactions) => self.hear(to, &transactions),
                Event::Chain(to) => self.follow(to),
            }
        }
        self.tick(now);
    }

    fn tick(&mut self, now: i64) {
        self.now = now;
        for node in &mut self.nodes {
            node.now = now / 1_000;
        }
    }

    /// The miner finds a block, or two that take the place of one or more.
    fn block(&mut self, at: i64) {
        let step = self.rng.range(-10, 10);
        self.market = (self.market + step).clamp(self.prices.0, self.prices.1);
        let least = 1_000 * self.rng.range(1, self.market) as u64;
        let losing = match self.rng.one_in(self.branches) {
            true => self.rng.range(1, self.longest_branch),
            false => 0,
        };
        let theirs = self.shuns.as_ref().is_some_and(|(_, scripts)| {
            let newest = self.nodes[MINER].blocks.last().unwrap();
            let mut all = newest.txdata.iter().skip(1);
            all.any(|tx| scripts.contains(&tx.output[0].script_pubkey))
        });
        let undoes = theirs && self.rng.one_in(self.undoes);
        self.undone += u32::from(undoes);
        let losing = if undoes { 1 } else { losing };
        let miner = &mut self.nodes[MINER];
        miner.market = self.market as u64;
        miner.minimum = least;
        miner.evict();
        let mut dropped = Vec::new();
        for _ in 0..losing {
            dropped.extend(miner.blocks.pop().unwrap().txdata.into_iter().skip(1));
        }
        for transaction in dropped {
            // Some miners have not seen it.
            if !undoes && self.rng.one_in(2) {
                let _ = self.nodes[MINER].accept(&transaction, None);
            }
        }
        // What was built on the others has no input any more.
        self.nodes[MINER].prune();
        let left_out = self.leave_out();
        // Its own blocks can say any time that nodes accept, one by one.
        let odd = self.odd_times && self.rng.one_in(3);
        for block in 0..=losing {
            let time = at / 1_000 - losing + block;
            let ahead = if time < self.ahead_from { 0 } else { AHEAD };
            let time = match odd {
                false => time + ahead,
                true if self.rng.one_in(2) => time + AHEAD,
                true => self.nodes[MINER].median() + 1,
            };
            self.nodes[MINER].mine(time.max(self.nodes[MINER].median() + 1));
        }
        for transaction in left_out {
            let _ = self.nodes[MINER].accept(&transaction, None);
        }
        for party in 0..MINER {
            let arrives = at + self.rng.range(100, 5_000);
            self.schedule(arrives, Event::Chain(party));
        }
        let next = self.gap();
        self.schedule(at + next, Event::Block);
    }

    /// Take out of the miner's mempool what this block leaves out: each such
    /// transaction, and then what spends it.
    fn leave_out(&mut self) -> Vec<Transaction> {
        let Some((one_in, scripts)) = &self.shuns else {
            return Vec::new();
        };
        if !self.rng.one_in(*one_in) {
            return Vec::new();
        }
        let mempool = &mut self.nodes[MINER].mempool;
        let pays = |tx: &Transaction| scripts.contains(&tx.output[0].script_pubkey);
        let (mut out, mut children) = (Vec::new(), Vec::new());
        let own: Vec<Txid> = mempool
            .values()
            .filter(|tx| pays(tx))
            .map(Transaction::compute_txid)
            .collect();
        mempool.retain(|txid, tx| {
            let mut inputs = tx.input.iter();
            if own.contains(txid) {
                out.push(tx.clone());
            } else if inputs.any(|input| own.contains(&input.previous_output.txid)) {
                children.push(tx.clone());
            } else {
                return true;
            }
            false
        });
        out.extend(children);
        self.left_out += u32::from(!out.is_empty());
        out
    }

    /// Whether what is locked until `locktime` can be in the next block.
    pub(super) fn is_over(&self, locktime: i64) -> bool {
        self.nodes[MINER].median() > locktime
    }

    /// A node takes over the miner's chain. The transactions of the blocks
    /// that it gives up go back to its mempool.
    fn follow(&mut self, node: usize) {
        if !self.up[node] || !self.linked[node] {
            return;
        }
        let chain = self.nodes[MINER].blocks.clone();
        let own = &mut self.nodes[node];
        let same = |index: usize| {
            let hash =
                |blocks: &[bitcoin::Block]| blocks.get(index).map(|block| block.block_hash());
            hash(&own.blocks) == hash(&chain)
        };
        let kept = (0..own.blocks.len())
            .take_while(|index| same(*index))
            .count();
        let given_up = own.blocks.split_off(kept);
        own.blocks.extend_from_slice(&chain[kept..]);
        own.market = self.market as u64;
        own.minimum = 1_000 * self.rng.range(1, self.market) as u64;
        for (height, block) in (kept + 1..).zip(given_up) {
            for transaction in &block.txdata[1..] {
                let _ = own.accept(transaction, None);
            }
            own.stale.insert(block.block_hash(), (height, block));
        }
        own.prune();
        own.evict();
    }

    fn hear(&mut self, node: usize, transactions: &[Transaction]) {
        if !self.up[node] || !self.linked[node] {
            return;
        }
        let own = &mut self.nodes[node];
        match transactions {
            [parent, child] if own.mined(&parent.compute_txid()).is_none() => {
                own.package(parent, child);
            }
            others => {
                for transaction in others {
                    let _ = own.accept(transaction, None);
                }
            }
        }
    }

    /// Whether a party's node is there, and connected to the others.
    pub(super) fn set(&mut self, party: usize, up: bool, linked: bool) {
        self.up[party] = up;
        self.linked[party] = linked;
        // It asks for the blocks that it missed.
        let arrives = self.now + self.rng.range(100, 5_000);
        self.schedule(arrives, Event::Chain(party));
    }

    pub(super) fn is_up(&self, party: usize) -> bool {
        self.up[party]
    }

    /// Answer a call of a party to its node.
    pub(super) fn call(
        &mut self,
        party: usize,
        method: &str,
        params: &Value,
    ) -> Result<Value, Refusal> {
        let answer = self.nodes[party].handle(method, params)?;
        let hex = |transaction: &Value| -> Transaction {
            deserialize_hex(transaction.as_str().unwrap()).unwrap()
        };
        let sent = match method {
            "sendrawtransaction" => {
                let sent = hex(&params[0]);
                let mempool = &self.nodes[party].mempool;
                let parent = mempool.get(&sent.input[0].previous_output.txid).cloned();
                parent.into_iter().chain([sent]).collect()
            }
            "submitpackage" if answer["package_msg"] == "success" => {
                vec![hex(&params[0][0]), hex(&params[0][1])]
            }
            _ => Vec::new(),
        };
        if !sent.is_empty() && self.linked[party] {
            for other in (0..=MINER).filter(|other| *other != party) {
                let arrives = self.now + self.rng.range(100, 5_000);
                self.schedule(arrives, Event::Transactions(other, sent.clone()));
            }
        }
        Ok(answer)
    }

    /// Hand a transaction to every node, with a child if there is one, unless the
    /// miner has it.
    pub(super) fn hand_in(&mut self, transaction: &Transaction, child: Option<&Transaction>) {
        let (miner, txid) = (&self.nodes[MINER], transaction.compute_txid());
        if miner.mempool.contains_key(&txid) || miner.mined(&txid).is_some() {
            return;
        }
        let all: Vec<_> = [transaction].into_iter().chain(child).cloned().collect();
        for node in 0..=MINER {
            let arrives = self.now + self.rng.range(100, 5_000);
            self.schedule(arrives, Event::Transactions(node, all.clone()));
        }
    }

    /// The transactions in the miner's chain that pay to `script`.
    pub(super) fn paid_to(&self, script: &[u8]) -> usize {
        let blocks = self.nodes[MINER].blocks.iter();
        let transactions = blocks.flat_map(|block| &block.txdata);
        let pays = |tx: &&Transaction| {
            let mut outputs = tx.output.iter();
            outputs.any(|output| output.script_pubkey.as_bytes() == script)
        };
        transactions.filter(pays).count()
    }

    /// The transaction that spends `output` in the miner's chain.
    pub(super) fn spender(&self, output: OutPoint) -> Option<&Transaction> {
        let blocks = self.nodes[MINER].blocks.iter();
        let mut transactions = blocks.flat_map(|block| &block.txdata);
        transactions.find(|tx| tx.input.iter().any(|input| input.previous_output == output))
    }

    /// How many blocks deep the spend of `output` is at a party's node.
    pub(super) fn depth_of_spend(&self, party: usize, output: OutPoint) -> Option<usize> {
        let mut blocks = self.nodes[party].blocks.iter().rev();
        let spends = |tx: &Transaction| {
            let mut inputs = tx.input.iter();
            inputs.any(|input| input.previous_output == output)
        };
        let above = blocks.position(|block| block.txdata.iter().any(spends))?;
        Some(above + 1)
    }

    pub(super) fn mined(&self, txid: &Txid) -> bool {
        self.nodes[MINER].mined(txid).is_some()
    }
}

/// Blocks come at the pace that was asked for, and some end a branch that
/// loses. A node follows the miner's chain through that, and catches up after
/// it was cut off. It still knows the blocks that lost their place.
#[test]
fn every_node_follows_the_miner_s_chain() {
    let start = 1_800_000_000_000;
    let agreement = crate::session::tests::bitcoin_swap::signet_agreement();
    let mut network = Bitcoin::new(&agreement, 600, start, Rng::new(3));
    (network.branches, network.longest_branch) = (4, 2);
    let tips = |network: &Bitcoin| {
        let tip = |node: &Core| node.blocks.last().unwrap().block_hash();
        network.nodes.each_ref().map(tip)
    };
    let before = network.nodes[MINER].blocks.len();
    network.set(1, true, false);
    network.advance(start + 500 * 600_000);
    let [alice, bob, miner] = tips(&network);
    assert!(alice == miner && bob != miner);
    let blocks = network.nodes[MINER].blocks.len() - before;
    assert!((420..580).contains(&blocks), "{blocks}");
    assert!(network.nodes[0].stale.len() > 50);

    network.set(1, true, true);
    network.advance(start + 500 * 600_000 + 5_000);
    let [alice, bob, miner] = tips(&network);
    assert!(alice == miner && bob == miner);
    let times = network.nodes[1].blocks.windows(2);
    let back = times
        .filter(|pair| pair[1].header.time < pair[0].header.time)
        .count();
    assert!(back < 20, "{back}");
}
