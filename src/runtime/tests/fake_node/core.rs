//! A small Bitcoin node with a chain and a mempool of its own.
//!
//! `Core` keeps real blocks and transactions. It has a mempool with a
//! minimum, replacement by fee, packages of a parent and a child, and the fee
//! ceiling of `sendrawtransaction`, as Bitcoin Core 28.0 to 32.1 apply them
//! (`src/validation.cpp`, `src/policy/rbf.cpp`, `src/node/transaction.cpp`,
//! `src/rpc/mempool.cpp`). `compared.rs` holds it against the real one. The
//! other fake node gives fixed answers. This one is for what follows from a
//! party's own transactions.

use std::{
    cell::RefCell,
    collections::{BTreeMap, HashMap},
};

use bitcoin::{
    Amount, Block, BlockHash, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxMerkleNode,
    TxOut, Txid, Witness,
    absolute::LockTime,
    block::{Header, Version as BlockVersion},
    consensus::encode::{deserialize_hex, serialize_hex},
    hashes::Hash as _,
    pow::CompactTarget,
    transaction::Version,
};

use super::{outage::Swap, *};
use crate::session::{
    agreement::BitcoinAgreement,
    tests::bitcoin_swap::{bitcoin_agreement, signet_agreement},
};

pub(crate) type Refusal = (i64, String);

/// Bitcoin Core's `DEFAULT_MAX_RAW_TX_FEE_RATE`: 0.10 BTC/kvB.
const CEILING: u64 = 10_000_000;

/// The first version whose mempool goes by clusters. It compares what miners
/// earn before and after a replacement, and a package can lift a transaction
/// over the relay floor.
const CLUSTERS: u64 = 310_000;

/// Why the mempool does not take a transaction.
enum No {
    Never(Refusal),
    /// It pays too little by itself. In a package it may do.
    Alone(Refusal),
}

impl From<No> for Refusal {
    fn from(no: No) -> Self {
        let (No::Never(refusal) | No::Alone(refusal)) = no;
        refusal
    }
}

/// What a transaction, or some that belong together, pays, and its vbytes.
type Price = (u64, u64);

/// `a` and `b` as one.
fn both(a: Price, b: Price) -> Price {
    (a.0 + b.0, a.1 + b.1)
}

/// What it pays for a thousand vbytes, in whole satoshis. A node before
/// [`CLUSTERS`] compares feerates like that (`CFeeRate`).
fn rate((fee, vsize): Price) -> u64 {
    fee * 1_000 / vsize
}

/// Whether `a` pays more for each vbyte than `b`.
fn dearer(a: Price, b: Price) -> bool {
    a.0 * b.1 > b.0 * a.1
}

/// What miners can take one after the other of transactions in a line, each of
/// which spends the one before: a cheap one goes with a dear one behind it.
fn chunks(line: &[Price]) -> Vec<Price> {
    let mut out: Vec<Price> = Vec::new();
    for price in line {
        let mut last = *price;
        while let Some(before) = out.pop_if(|before| dearer(last, *before)) {
            last = both(before, last);
        }
        out.push(last);
    }
    out
}

/// What the first `size` vbytes of a block earn, in shares of a satoshi of
/// `size` (`BuildDiagramFromChunks`): the dearest come first.
fn earned(chunks: &[Price], size: u64) -> f64 {
    let (mut fees, mut left) = (0.0, size);
    for (fee, vsize) in chunks {
        let taken = left.min(*vsize);
        fees += *fee as f64 * taken as f64 / *vsize as f64;
        left -= taken;
    }
    fees
}

/// Whether miners earn nowhere less with `new` than with `old`, and somewhere
/// more, however large a block is (`CompareChunks`).
fn improves(new: &[Price], old: &[Price]) -> bool {
    let sorted = |chunks: &[Price]| {
        let mut chunks = chunks.to_vec();
        chunks.sort_by(|a, b| (b.0 * a.1).cmp(&(a.0 * b.1)));
        chunks
    };
    let (new, old) = (sorted(new), sorted(old));
    let ends = [&new, &old].map(|chunks| {
        let sizes = chunks.iter().scan(0, |at, (_, vsize)| {
            *at += vsize;
            Some(*at)
        });
        sizes.collect::<Vec<_>>()
    });
    // Between two ends both go straight.
    let more = ends.concat().into_iter().map(|at| {
        let more = earned(&new, at) - earned(&old, at);
        if more.abs() < 1e-6 { 0.0 } else { more }
    });
    let more: Vec<_> = more.collect();
    more.iter().all(|more| *more >= 0.0) && more.iter().any(|more| *more > 0.0)
}

pub(crate) struct Core {
    pub(crate) chain: &'static str,
    pub(crate) genesis: String,
    pub(crate) version: u64,
    /// The block at height `n` is at index `n - 1`.
    pub(crate) blocks: Vec<Block>,
    pub(crate) mempool: BTreeMap<Txid, Transaction>,
    /// When a transaction entered the mempool last, and at which height.
    pub(crate) entered: BTreeMap<Txid, (i64, usize)>,
    pub(crate) now: i64,
    /// In sat/kvB: the relay floor, what a mempool that is full asks for, and
    /// what a transaction pays for its own way in the place of others.
    pub(crate) floor: u64,
    pub(crate) minimum: u64,
    pub(crate) incremental: u64,
    /// From which feerate on the next block takes a transaction, in sat/vB.
    pub(crate) market: u64,
    pub(crate) down: bool,
    /// A method that the node does not answer, and one that it carries out
    /// before its answer is lost.
    pub(crate) silent: Option<&'static str>,
    pub(crate) mute: Option<&'static str>,
    /// Whether the wallet is encrypted and locked.
    pub(crate) locked: bool,
    /// Whether the wallet holds the key of the party's output in a script
    /// leaf only. Bitcoin Core signs all the same, and says `complete`.
    pub(crate) in_a_leaf: bool,
    /// Until when an encrypted wallet stays unlocked.
    pub(crate) unlocked_until: Option<i64>,
    /// Whether the node has loaded the wallet, and whether it can.
    pub(crate) loaded: bool,
    /// Whether it has the address of its party's claim or refund.
    pub(crate) has_address: bool,
    pub(crate) wallet_file: bool,
    /// Whether the wallet has an active P2TR descriptor for change.
    pub(crate) change: Option<String>,
    /// `-txospenderindex`: whether it is there, and synced.
    pub(crate) spender_index: Option<bool>,
    pub(crate) calls: Vec<(String, Value)>,
    pub(crate) refused: Vec<String>,
    /// What the wallet funds with, and how long it takes for that.
    pub(crate) wallet_funding: Option<Vec<u8>>,
    pub(crate) wallet_takes: Duration,
    /// Something else locks each coin right after the wallet has chosen it.
    pub(crate) others_lock: bool,
    /// The wallet's coins, from before this chain begins.
    pub(crate) coins: BTreeMap<OutPoint, u64>,
    /// Those that the wallet does not choose by itself.
    pub(crate) reserved: Vec<OutPoint>,
    /// Every transaction that spent one of the wallet's coins.
    pub(crate) wallet_transactions: BTreeMap<Txid, Transaction>,
    /// Whether the transaction index is synced.
    pub(crate) index: bool,
    /// The hash of each header that was asked for, by its height and time. A
    /// long run asks for the same ones again and again.
    hashes: RefCell<HashMap<(usize, u32), (Header, BlockHash)>>,
    /// Blocks that the node has given up for others, with their heights.
    pub(crate) stale: HashMap<BlockHash, (usize, Block)>,
}

fn coinbase(tag: u32) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(tag.to_le_bytes().to_vec()),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(1),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        }],
    }
}

impl Core {
    /// A chain of eleven blocks and one with `funding`, two deep at `at`.
    pub(crate) fn new(agreement: &BitcoinAgreement, funding: Option<&[u8]>, at: i64) -> Self {
        let mut core = Self {
            chain: agreement.bitcoin.network.chain(),
            genesis: encode::hex(&agreement.bitcoin.genesis),
            version: 320_100,
            blocks: Vec::new(),
            mempool: BTreeMap::new(),
            entered: BTreeMap::new(),
            now: at,
            floor: 1_000,
            minimum: 1_000,
            incremental: 100,
            market: 1,
            down: false,
            silent: None,
            mute: None,
            locked: false,
            in_a_leaf: false,
            unlocked_until: None,
            loaded: true,
            has_address: true,
            wallet_file: true,
            change: Some(p2tr_address(agreement)),
            spender_index: None,
            calls: Vec::new(),
            refused: Vec::new(),
            wallet_funding: None,
            wallet_takes: Duration::ZERO,
            others_lock: false,
            coins: BTreeMap::new(),
            reserved: Vec::new(),
            wallet_transactions: BTreeMap::new(),
            index: true,
            hashes: RefCell::default(),
            stale: HashMap::new(),
        };
        for index in 0..11 {
            core.block(at - 600 * (13 - index), Vec::new());
        }
        let funding = funding.map(|bytes| bitcoin::consensus::deserialize(bytes).unwrap());
        core.block(at - 1_200, funding.into_iter().collect());
        core.block(at - 600, Vec::new());
        core
    }

    pub(crate) fn block(&mut self, time: i64, transactions: Vec<Transaction>) {
        let mut txdata = vec![coinbase(self.blocks.len() as u32)];
        txdata.extend(transactions);
        let previous = self
            .blocks
            .last()
            .map_or(BlockHash::all_zeros(), Block::block_hash);
        let mut block = Block {
            header: Header {
                version: BlockVersion::TWO,
                prev_blockhash: previous,
                merkle_root: TxMerkleNode::all_zeros(),
                time: time as u32,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 0,
            },
            txdata,
        };
        block.header.merkle_root = block.compute_merkle_root().unwrap();
        self.blocks.push(block);
    }

    /// The hash of the block at `height`.
    fn hash_at(&self, height: usize) -> BlockHash {
        let header = self.blocks[height - 1].header;
        let mut hashes = self.hashes.borrow_mut();
        let known = hashes.entry((height, header.time));
        let known = known.or_insert_with(|| (header, header.block_hash()));
        if known.0 != header {
            *known = (header, header.block_hash());
        }
        known.1
    }

    pub(crate) fn median(&self) -> i64 {
        let mut times: Vec<_> = self
            .blocks
            .iter()
            .rev()
            .take(11)
            .map(|block| block.header.time)
            .collect();
        times.sort_unstable();
        i64::from(times[times.len() / 2])
    }

    /// The height of the block that holds `txid`.
    pub(crate) fn height_of(&self, txid: &Txid) -> Option<usize> {
        self.blocks
            .iter()
            .position(|block| block.txdata.iter().any(|tx| tx.compute_txid() == *txid))
            .map(|index| index + 1)
    }

    pub(crate) fn mined(&self, txid: &Txid) -> Option<&Transaction> {
        let mut all = self.blocks.iter().flat_map(|block| &block.txdata);
        all.find(|tx| tx.compute_txid() == *txid)
    }

    pub(crate) fn spent_in_a_block(&self, output: OutPoint) -> bool {
        self.blocks
            .iter()
            .flat_map(|block| &block.txdata)
            .any(|tx| tx.input.iter().any(|input| input.previous_output == output))
    }

    pub(crate) fn output(&self, output: OutPoint) -> Option<TxOut> {
        let tx = self
            .mempool
            .get(&output.txid)
            .or_else(|| self.mined(&output.txid));
        let coin = self.coins.get(&output).map(|value| TxOut {
            value: Amount::from_sat(*value),
            script_pubkey: ScriptBuf::new(),
        });
        tx.and_then(|tx| tx.output.get(output.vout as usize).cloned())
            .or(coin)
    }

    pub(crate) fn fee(&self, tx: &Transaction) -> Option<u64> {
        let mut value = 0;
        for input in &tx.input {
            if self.spent_in_a_block(input.previous_output) {
                return None;
            }
            value += self.output(input.previous_output)?.value.to_sat();
        }
        let out: u64 = tx.output.iter().map(|output| output.value.to_sat()).sum();
        value.checked_sub(out)
    }

    pub(crate) fn spender(&self, output: OutPoint) -> Option<Txid> {
        self.mempool
            .iter()
            .find(|(_, tx)| tx.input.iter().any(|input| input.previous_output == output))
            .map(|(txid, _)| *txid)
    }

    /// The transactions that `tx` would take the place of, with those built
    /// on them.
    fn conflicts(&self, tx: &Transaction) -> Vec<Txid> {
        let mut out: Vec<Txid> = tx
            .input
            .iter()
            .filter_map(|input| self.spender(input.previous_output))
            .collect();
        let mut index = 0;
        while index < out.len() {
            let txid = out[index];
            let outputs = self.mempool[&txid].output.len() as u32;
            for vout in 0..outputs {
                if let Some(child) = self.spender(OutPoint::new(txid, vout))
                    && !out.contains(&child)
                {
                    out.push(child);
                }
            }
            index += 1;
        }
        out
    }

    /// Take a transaction as `sendrawtransaction` does.
    pub(crate) fn accept(&mut self, tx: &Transaction, ceiling: Option<u64>) -> Result<(), Refusal> {
        if self.mempool.contains_key(&tx.compute_txid()) {
            return Ok(());
        }
        let gone = self.judge(tx, true)?;
        let (fee, vsize) = self.price(tx).unwrap();
        if ceiling.is_some_and(|ceiling| fee > ceiling * vsize / 1_000) {
            let reason = "Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)";
            return Err((-25, reason.to_owned()));
        }
        self.replace(&gone, &[tx]);
        Ok(())
    }

    /// What `tx` pays. `None` if an input of it is missing.
    fn price(&self, tx: &Transaction) -> Option<Price> {
        Some((self.fee(tx)?, tx.vsize() as u64))
    }

    /// The transactions that the mempool gives up for `tx`, which it takes by
    /// itself. One from a block that lost its place need not pay the floor or
    /// the minimum: it does not come from the network (`asks`).
    fn judge(&self, tx: &Transaction, asks: bool) -> Result<Vec<Txid>, No> {
        let never = |code, reason: &str| Err(No::Never((code, reason.to_owned())));
        let alone = |reason: &str| Err(No::Alone((-26, reason.to_owned())));
        let txid = tx.compute_txid();
        if self.mined(&txid).is_some()
            && !(0..tx.output.len() as u32)
                .all(|vout| self.spent_in_a_block(OutPoint::new(txid, vout)))
        {
            return never(-27, "Transaction outputs already in utxo set");
        }
        if !self.is_final(tx) {
            return never(-26, "non-final");
        }
        let Some((fee, vsize)) = self.price(tx) else {
            return never(-25, "bad-txns-inputs-missingorspent");
        };
        if asks && fee * 1_000 < self.floor * vsize {
            let reason = "min relay fee not met";
            return match self.version < CLUSTERS {
                true => never(-26, reason),
                false => alone(reason),
            };
        }
        if asks && fee * 1_000 < self.minimum * vsize {
            return alone("mempool min fee not met");
        }
        let gone = self.conflicts(tx);
        if gone.is_empty() {
            return Ok(gone);
        }
        let old = self.held(&gone);
        if self.version < CLUSTERS {
            let spends = |txid: &&Txid| {
                let mut coins = tx.input.iter().map(|input| input.previous_output);
                let other = &self.mempool[*txid];
                coins.any(|coin| {
                    other
                        .input
                        .iter()
                        .any(|input| input.previous_output == coin)
                })
            };
            let mut direct = gone.iter().filter(spends).map(|txid| self.held(&[*txid]));
            if direct.any(|other| rate((fee, vsize)) <= rate(other)) {
                return alone("insufficient fee, rejecting replacement: feerate");
            }
        }
        if !self.pays_its_way((fee, vsize), old) {
            return alone("insufficient fee, rejecting replacement");
        }
        if self.version >= CLUSTERS && !self.helps_miners(&gone, &[(tx, (fee, vsize))]) {
            return alone("replacement-failed");
        }
        Ok(gone)
    }

    /// What some of the mempool's transactions pay together.
    fn held(&self, txids: &[Txid]) -> Price {
        let prices = txids.iter().map(|txid| self.price(&self.mempool[txid]));
        prices.fold((0, 0), |sum, price| both(sum, price.unwrap()))
    }

    /// `PaysForRBF`.
    fn pays_its_way(&self, new: Price, old: Price) -> bool {
        new.0 >= old.0 + (self.incremental * new.1).div_ceil(1_000)
    }

    /// Whether miners earn more with `new`, transactions in a line, in the
    /// place of the mempool's transactions `gone` (`ImprovesFeerateDiagram`).
    /// It looks at everything that hangs together with one of them.
    fn helps_miners(&self, gone: &[Txid], new: &[(&Transaction, Price)]) -> bool {
        let parent = |tx: &Transaction| {
            let mut parents = tx.input.iter().map(|input| input.previous_output.txid);
            parents.find(|txid| self.mempool.contains_key(txid))
        };
        // Up from each to the first of its line, and down to the last.
        let line = |from: Txid| {
            let mut first = from;
            while let Some(above) = parent(&self.mempool[&first]) {
                first = above;
            }
            let mut line = vec![first];
            while let Some(next) = self.child_of(line.last().unwrap()) {
                line.push(next);
            }
            line
        };
        let above = parent(new[0].0);
        let mut lines: Vec<Vec<Txid>> = gone.iter().chain(&above).map(|txid| line(*txid)).collect();
        lines.sort();
        lines.dedup();
        let price = |txid: &Txid| self.price(&self.mempool[txid]).unwrap();
        let old = lines.iter().flat_map(|line| {
            let prices: Vec<_> = line.iter().map(price).collect();
            chunks(&prices)
        });
        let old: Vec<_> = old.collect();
        let mut own = new.iter().map(|(_, price)| *price).collect::<Vec<_>>();
        let mut left = Vec::new();
        for line in &lines {
            let kept = line.iter().filter(|txid| !gone.contains(txid));
            let kept: Vec<_> = kept.map(price).collect();
            if above.is_some_and(|above| line.contains(&above)) {
                own = [kept, own].concat();
            } else {
                left.extend(chunks(&kept));
            }
        }
        left.extend(chunks(&own));
        improves(&left, &old)
    }

    /// What spends an output of `txid` in the mempool. There is one at most.
    fn child_of(&self, txid: &Txid) -> Option<Txid> {
        let outputs = self.mempool[txid].output.len() as u32;
        let mut spenders = (0..outputs).filter_map(|vout| self.spender(OutPoint::new(*txid, vout)));
        let child = spenders.next();
        assert!(spenders.next().is_none(), "the model knows lines only");
        child
    }

    fn is_final(&self, tx: &Transaction) -> bool {
        tx.lock_time == LockTime::ZERO || i64::from(tx.lock_time.to_consensus_u32()) < self.median()
    }

    /// `new` enters in the place of `gone`.
    fn replace(&mut self, gone: &[Txid], new: &[&Transaction]) {
        for txid in gone {
            self.mempool.remove(txid);
        }
        for tx in new {
            self.enter(tx);
        }
    }

    fn enter(&mut self, tx: &Transaction) {
        let txid = tx.compute_txid();
        let mut spent = tx.input.iter().map(|input| input.previous_output);
        if spent.any(|coin| self.coins.contains_key(&coin)) {
            self.wallet_transactions.insert(txid, tx.clone());
        }
        self.mempool.insert(txid, tx.clone());
        self.entered.insert(txid, (self.now, self.blocks.len()));
    }

    pub(crate) fn package(&mut self, parent: &Transaction, child: &Transaction) -> Value {
        // Each has its chance by itself first. What fails for its price alone
        // is looked at once more, with the other one if that failed too.
        let mut failed = Vec::new();
        for tx in [parent, child] {
            if self.mempool.contains_key(&tx.compute_txid()) {
                continue;
            }
            match self.judge(tx, true) {
                Ok(gone) => self.replace(&gone, &[tx]),
                Err(no) => failed.push(no),
            }
        }
        // Without its parent, the child has no input.
        let outcome = match failed.as_slice() {
            [No::Alone(_), No::Never((-25, _))] => self.take_both(parent, child),
            [] => Ok(()),
            _ => Err(Refusal::from(failed.remove(0)).1),
        };
        match outcome {
            Ok(()) => json!({"package_msg": "success", "tx-results": {}}),
            Err(reason) => {
                self.refused.push(format!("package: {reason}"));
                let error = json!({"error": reason});
                let ids = [parent, child].map(|tx| tx.compute_wtxid().to_string());
                json!({"package_msg": "transaction failed",
                    "tx-results": {ids[0].clone(): error, ids[1].clone(): error}})
            }
        }
    }

    /// Take a parent and its child, neither of which the mempool takes by
    /// itself (`AcceptMultipleTransactions`, `PackageRBFChecks`).
    fn take_both(&mut self, parent: &Transaction, child: &Transaction) -> Result<(), String> {
        let sum = |tx: &Transaction| -> u64 {
            let values = tx.output.iter().map(|output| output.value.to_sat());
            values.sum()
        };
        let own = self.price(parent).unwrap();
        let spent = parent.output[child.input[0].previous_output.vout as usize].value;
        let above = (spent.to_sat() - sum(child), child.vsize() as u64);
        let whole = both(own, above);
        let pays = |(fee, vsize): Price, rate: u64| fee * 1_000 >= rate * vsize;
        if self.version < CLUSTERS && !pays(above, self.floor) {
            return Err("min relay fee not met".to_owned());
        }
        if !pays(whole, self.floor.max(self.minimum)) {
            return Err("mempool min fee not met".to_owned());
        }
        let gone = self.conflicts(parent);
        if !gone.is_empty() {
            let failed = |reason: &str| Err(format!("package RBF failed: {reason}"));
            // `CheckConflictTopology`: what goes has one transaction beside it.
            if self.version < CLUSTERS && gone.len() > 2 {
                return failed("exceeding cluster limit of 2");
            }
            if !self.pays_its_way(whole, self.held(&gone)) {
                return failed("insufficient anti-DoS fees");
            }
            let lifts = match self.version < CLUSTERS {
                true => rate(whole) > rate(own),
                false => dearer(whole, own),
            };
            if !lifts {
                return failed("package feerate is less than or equal to parent feerate");
            }
            if !self.helps_miners(&gone, &[(parent, own), (child, above)]) {
                return failed("insufficient feerate: does not improve feerate diagram");
            }
        }
        self.replace(&gone, &[parent, child]);
        Ok(())
    }

    /// A block at `time` takes what pays the market, alone or with a child.
    pub(crate) fn mine(&mut self, time: i64) {
        let mut taken = Vec::new();
        for (txid, tx) in &self.mempool {
            if tx
                .input
                .iter()
                .any(|input| self.mempool.contains_key(&input.previous_output.txid))
            {
                continue;
            }
            let (fee, vsize) = (self.fee(tx).unwrap(), tx.vsize() as u64);
            let child = self.spender(OutPoint::new(*txid, 0));
            let both = child.map(|child| {
                let child = &self.mempool[&child];
                (fee + self.fee(child).unwrap(), vsize + child.vsize() as u64)
            });
            let pays = |(fee, vsize): (u64, u64)| fee >= self.market * vsize;
            if both.is_some_and(pays) {
                taken.extend([*txid, child.unwrap()]);
            } else if pays((fee, vsize)) {
                taken.push(*txid);
            }
        }
        let transactions: Vec<_> = taken
            .iter()
            .map(|txid| self.mempool.remove(txid).unwrap())
            .collect();
        self.block(time, transactions);
        self.prune();
    }

    /// A spend that pays less than the minimum with its child leaves the
    /// mempool, and the child with it.
    pub(crate) fn evict(&mut self) {
        let mut poor = Vec::new();
        for (txid, tx) in &self.mempool {
            let parents = tx.input.iter().map(|input| input.previous_output.txid);
            if parents.into_iter().any(|id| self.mempool.contains_key(&id)) {
                continue;
            }
            let child = self.spender(OutPoint::new(*txid, 0));
            let both = child.iter().map(|child| &self.mempool[child]).chain([tx]);
            let (fee, vsize) = both.fold((0, 0), |(fee, vsize), tx| {
                (fee + self.fee(tx).unwrap(), vsize + tx.vsize() as u64)
            });
            if fee * 1_000 < self.minimum * vsize {
                poor.extend(child.into_iter().chain([*txid]));
            }
        }
        for txid in poor {
            self.mempool.remove(&txid);
        }
    }

    /// How deep the transaction is that spends `output`, or 0.
    pub(crate) fn depth_of_the_spend(&self, output: OutPoint) -> usize {
        let spends = |block: &Block| {
            let mut inputs = block.txdata.iter().flat_map(|tx| &tx.input);
            inputs.any(|input| input.previous_output == output)
        };
        let above = self.blocks.iter().rev().position(spends);
        above.map_or(0, |above| above + 1)
    }

    /// Take over another chain. The transactions of the blocks that the node
    /// gives up go back to its mempool, whatever they pay
    /// (`MaybeUpdateMempoolForReorg`).
    pub(crate) fn follow(&mut self, chain: &[Block]) {
        let hash = |blocks: &[Block], index: usize| blocks.get(index).map(Block::block_hash);
        let kept = (0..self.blocks.len())
            .take_while(|index| hash(&self.blocks, *index) == hash(chain, *index))
            .count();
        let given_up = self.blocks.split_off(kept);
        self.blocks.extend_from_slice(&chain[kept..]);
        let mut waits = std::mem::take(&mut self.mempool);
        for (height, block) in (kept + 1..).zip(given_up) {
            for tx in &block.txdata[1..] {
                if self.judge(tx, false).is_ok_and(|gone| gone.is_empty()) {
                    self.enter(tx);
                }
            }
            self.stale.insert(block.block_hash(), (height, block));
        }
        // What was in the mempool already stays, unless its input is gone.
        waits.retain(|_, tx| {
            let coins = tx.input.iter().map(|input| input.previous_output);
            !coins.into_iter().any(|coin| self.spender(coin).is_some())
        });
        self.mempool.append(&mut waits);
        self.prune();
    }

    /// What a block spends, what spends an output that is gone, and what is
    /// locked again leaves the mempool.
    pub(crate) fn prune(&mut self) {
        while let Some(txid) = self
            .mempool
            .iter()
            .find(|(_, tx)| self.fee(tx).is_none() || !self.is_final(tx))
            .map(|(txid, _)| *txid)
        {
            self.mempool.remove(&txid);
        }
    }

    pub(crate) fn handle(&mut self, method: &str, params: &Value) -> Result<Value, Refusal> {
        if self.down {
            return Err((-28, "Loading block index…".to_owned()));
        }
        self.calls.push((method.to_owned(), params.clone()));
        if self.silent == Some(method) {
            return Err((-1, "silent".to_owned()));
        }
        let outcome = self.answer(method, params);
        if let Err((code, reason)) = &outcome
            && *code != -5
        {
            self.refused.push(format!("{method}: {reason}"));
        }
        outcome
    }

    fn answer(&mut self, method: &str, params: &Value) -> Result<Value, Refusal> {
        let text = |index: usize| params[index].as_str().unwrap().to_owned();
        let txid = |index: usize| text(index).parse::<Txid>().unwrap();
        let height = self.blocks.len();
        let hash_at = |height: usize| self.hash_at(height).to_string();
        // A node still knows the blocks that are not in its chain any more.
        let block_of = |hash: String| {
            let hash = hash.parse::<BlockHash>().unwrap();
            let active = (1..=height).find(|at| self.hash_at(*at) == hash);
            let active = active.map(|at| (at, &self.blocks[at - 1], (height - at + 1) as i64));
            active.or_else(|| self.stale.get(&hash).map(|(at, block)| (*at, block, -1)))
        };
        let wallet = [
            "getwalletinfo",
            "getrawchangeaddress",
            "signrawtransactionwithwallet",
            "createrawtransaction",
            "fundrawtransaction",
            "lockunspent",
            "gettransaction",
            "getaddressinfo",
            "listtransactions",
        ];
        if wallet.contains(&method) && !self.loaded {
            let reason = "Requested wallet does not exist or is not loaded";
            return Err((-18, reason.to_owned()));
        }
        Ok(match method {
            "loadwallet" if !self.wallet_file => {
                return Err((-18, "Wallet file verification failed.".to_owned()));
            }
            // An encrypted wallet is locked once it is loaded.
            "loadwallet" => {
                self.loaded = true;
                self.locked |= self.unlocked_until.is_some();
                json!({"name": params[0]})
            }
            "getwalletinfo" if self.locked => json!({"unlocked_until": 0}),
            "getwalletinfo" => json!({"unlocked_until": self.unlocked_until}),
            "getmempoolentry" => match self.mempool.contains_key(&txid(0)) {
                true => {
                    let (time, height) = self.entered[&txid(0)];
                    json!({"time": time, "height": height})
                }
                false => return Err((-5, "Transaction not in mempool".to_owned())),
            },
            "getblockchaininfo" => {
                json!({"chain": self.chain, "blocks": height, "mediantime": self.median(),
                "time": self.blocks[height - 1].header.time, "bestblockhash": hash_at(height),
                "initialblockdownload": false})
            }
            "getblockcount" => json!(height),
            "getbestblockhash" => json!(hash_at(height)),
            "getblockhash" => match params[0].as_u64().unwrap() as usize {
                0 => json!(self.genesis),
                at => json!(hash_at(at)),
            },
            "getblockheader" => {
                let missing = (-5, "Block not found".to_owned());
                let (at, block, confirmations) = block_of(text(0)).ok_or(missing)?;
                let previous = (at > 1).then(|| block.header.prev_blockhash.to_string());
                json!({"confirmations": confirmations, "height": at,
                    "time": block.header.time, "previousblockhash": previous})
            }
            "getblock" => json!(serialize_hex(block_of(text(0)).unwrap().1)),
            "getnetworkinfo" => json!({"version": self.version}),
            "getindexinfo" => {
                json!({"txindex": {"synced": self.index, "best_block_height": height}})
            }
            "getmempoolinfo" => {
                json!({"minrelaytxfee": self.floor as f64 / 1e8,
                    "mempoolminfee": self.floor.max(self.minimum) as f64 / 1e8})
            }
            "estimatesmartfee" => {
                json!({"errors": ["Insufficient data or no feerate found"], "blocks": 2})
            }
            "getrawtransaction" => {
                let txid = txid(0);
                let left = |(_, block): &(usize, Block)| {
                    let mut all = block.txdata.iter();
                    let tx = all.find(|tx| tx.compute_txid() == txid)?;
                    Some((tx.clone(), Some((block.block_hash().to_string(), 0))))
                };
                let (tx, block) = match (self.mempool.get(&txid), self.height_of(&txid)) {
                    (Some(tx), _) => (tx.clone(), None),
                    (None, Some(at)) if self.index => {
                        let depth = height - at + 1;
                        (
                            self.mined(&txid).unwrap().clone(),
                            Some((hash_at(at), depth)),
                        )
                    }
                    // The index also has the blocks that lost their place.
                    (None, _) => {
                        let left = self.stale.values().filter(|_| self.index).find_map(left);
                        let unknown = "No such mempool or blockchain transaction";
                        left.ok_or((-5, unknown.to_owned()))?
                    }
                };
                match (params[1] == json!(true), block) {
                    (false, _) => json!(serialize_hex(&tx)),
                    (true, None) => json!({"txid": txid.to_string()}),
                    (true, Some((block, depth))) => {
                        json!({"txid": txid.to_string(), "blockhash": block, "confirmations": depth})
                    }
                }
            }
            "gettxout" => {
                assert_eq!(params[2], json!(false));
                let output = OutPoint::new(txid(0), params[1].as_u64().unwrap() as u32);
                match self.mined(&output.txid) {
                    Some(_) if !self.spent_in_a_block(output) => json!({"confirmations": 1}),
                    _ => Value::Null,
                }
            }
            "gettxspendingprevout" => {
                let asked = &params[0][0];
                let output = OutPoint::new(
                    asked["txid"].as_str().unwrap().parse().unwrap(),
                    asked["vout"].as_u64().unwrap() as u32,
                );
                match (self.spender(output), self.spender_index) {
                    (Some(spender), _) => {
                        json!([{"txid": asked["txid"], "vout": asked["vout"],
                            "spendingtxid": spender.to_string()}])
                    }
                    // src/rpc/mempool.cpp, from 31.0 on.
                    (None, Some(false)) if params[1]["mempool_only"] != json!(true) => {
                        return Err((
                            -1,
                            "Mempool lacks a relevant spend, and txospenderindex is unavailable."
                                .to_owned(),
                        ));
                    }
                    (None, _) => json!([{"txid": asked["txid"], "vout": asked["vout"]}]),
                }
            }
            "sendrawtransaction" => {
                let tx: Transaction = deserialize_hex(&text(0)).unwrap();
                let ceiling = match params[1].as_u64() {
                    Some(0) => None,
                    Some(other) => Some(other * 100_000_000),
                    None => Some(CEILING),
                };
                self.accept(&tx, ceiling)?;
                json!(tx.compute_txid().to_string())
            }
            "submitpackage" => {
                let [parent, child] = [0, 1].map(|index| {
                    deserialize_hex::<Transaction>(params[0][index].as_str().unwrap()).unwrap()
                });
                self.package(&parent, &child)
            }
            "getrawchangeaddress" => match &self.change {
                Some(address) => json!(address),
                None => {
                    return Err((-4, "Error: This wallet has no available keys".to_owned()));
                }
            },
            "signrawtransactionwithwallet" if self.locked => {
                return Err((
                    -13,
                    "Error: Please enter the wallet passphrase with walletpassphrase first."
                        .to_owned(),
                ));
            }
            "signrawtransactionwithwallet" if params[1].is_null() => {
                json!({"complete": true, "hex": params[0]})
            }
            "signrawtransactionwithwallet" if self.in_a_leaf => {
                let mut tx: Transaction = deserialize_hex(&text(0)).unwrap();
                tx.input[0].witness = Witness::from_slice(&[&[7; 64][..], &[1; 34], &[2; 33]]);
                json!({"complete": true, "hex": serialize_hex(&tx)})
            }
            "signrawtransactionwithwallet" => wallet_signed(&params[0]),
            "createrawtransaction" => json!("00"),
            "getaddressinfo" => json!({"address": text(0), "ismine": self.has_address}),
            "fundrawtransaction" => {
                thread::sleep(self.wallet_takes);
                let funding = self.wallet_funding.clone().unwrap();
                let tx: Transaction = bitcoin::consensus::deserialize(&funding).unwrap();
                for input in &tx.input {
                    if self.reserved.contains(&input.previous_output) {
                        return Err((-4, "Insufficient funds".to_owned()));
                    }
                    if params[1]["lockUnspents"] == json!(true) || self.others_lock {
                        self.reserved.push(input.previous_output);
                    }
                }
                json!({"hex": encode::hex(&funding), "fee": 0.0001, "changepos": 1})
            }
            "lockunspent" => {
                let frees = params[0].as_bool().unwrap();
                for coin in params[1].as_array().unwrap() {
                    let coin = OutPoint::new(
                        coin["txid"].as_str().unwrap().parse().unwrap(),
                        coin["vout"].as_u64().unwrap() as u32,
                    );
                    match self.reserved.iter().position(|other| *other == coin) {
                        Some(at) if frees => drop(self.reserved.remove(at)),
                        None if !frees => self.reserved.push(coin),
                        Some(_) => {
                            let reason = "Invalid parameter, output already locked";
                            return Err((-8, reason.to_owned()));
                        }
                        None => {
                            let reason = "Invalid parameter, expected locked output";
                            return Err((-8, reason.to_owned()));
                        }
                    }
                }
                json!(true)
            }
            "gettransaction" => {
                let Some(tx) = self.wallet_transactions.get(&txid(0)) else {
                    return Err((-5, "Invalid or non-wallet transaction id".to_owned()));
                };
                let spends = |other: &&Transaction| {
                    let mut coins = other.input.iter().map(|input| input.previous_output);
                    coins.any(|coin| tx.input.iter().any(|input| input.previous_output == coin))
                };
                let others = self.wallet_transactions.values().filter(spends);
                let others = others.map(|other| other.compute_txid().to_string());
                let others: Vec<_> = others.filter(|other| *other != text(0)).collect();
                json!({"hex": serialize_hex(tx), "walletconflicts": others})
            }
            // One entry for each output, the last block's last.
            "listtransactions" => {
                let network: bitcoin::Network = self.chain.parse().unwrap();
                let spent = |coin: &OutPoint| {
                    let mut mined = self.blocks.iter().flat_map(|block| &block.txdata);
                    mined.any(|tx| tx.input.iter().any(|input| input.previous_output == *coin))
                };
                let depth = |tx: &Transaction| {
                    let txid = tx.compute_txid();
                    let at = self.blocks.iter().rposition(|block| {
                        block
                            .txdata
                            .iter()
                            .any(|other| other.compute_txid() == txid)
                    });
                    match at {
                        Some(at) => (height - at) as i64,
                        // A block has another transaction in its place.
                        None if tx.input.iter().any(|input| spent(&input.previous_output)) => -1,
                        // It waits in the mempool, or is in neither.
                        None => 0,
                    }
                };
                let mut own: Vec<_> = self.wallet_transactions.values().collect();
                own.sort_by_key(|tx| std::cmp::Reverse(depth(tx).max(0)));
                let entries = own.into_iter().flat_map(|tx| {
                    let (txid, confirmations) = (tx.compute_txid().to_string(), depth(tx));
                    tx.output.iter().map(move |output| {
                        let script = &output.script_pubkey;
                        let address = bitcoin::Address::from_script(script, network);
                        json!({"category": "send", "txid": txid, "abandoned": false,
                            "address": address.map(|address| address.to_string()).ok(),
                            "confirmations": confirmations})
                    })
                });
                json!(entries.collect::<Vec<_>>())
            }
            other => panic!("no answer for {other}"),
        })
    }
}

pub(crate) fn p2tr_address(agreement: &BitcoinAgreement) -> String {
    let key = bitcoin::secp256k1::XOnlyPublicKey::from_slice(&agreement.bitcoin.bob_output_key);
    let key = bitcoin::key::TweakedPublicKey::dangerous_assume_tweaked(key.unwrap());
    bitcoin::Address::p2tr_tweaked(key, agreement.bitcoin.network.network()).to_string()
}

/// Serve `core`, and return its URL.
fn core_node(core: Arc<Mutex<Core>>) -> String {
    simulated::serve(move |body| {
        let request: Value = serde_json::from_slice(body).unwrap();
        let method = request["method"].as_str().unwrap();
        let mut core = core.lock().unwrap();
        let outcome = core.handle(method, &request["params"]);
        if core.mute == Some(method) {
            return None;
        }
        let (result, error) = match outcome {
            Ok(result) => (result, Value::Null),
            Err((code, message)) => (Value::Null, json!({"code": code, "message": message})),
        };
        let response = json!({"result": result, "error": error, "id": request["id"]});
        Some(answer_with(&response, &mut None))
    })
}

/// A swap whose parties use a `Core` that has Alice's funding two deep.
pub(super) fn swap_on_core(
    agreement: BitcoinAgreement,
    funded: bool,
    at: i64,
) -> (Swap, Arc<Mutex<Core>>) {
    let mut swap = Swap::new(agreement);
    let funding = funded.then_some(swap.funding.as_slice());
    let core = Arc::new(Mutex::new(Core::new(&swap.agreement, funding, at)));
    swap.bitcoin_url = core_node(Arc::clone(&core));
    (swap, core)
}

/// Everything the runtime noted, each line once.
pub(super) fn notes(runtime: &mut Runtime<Mailbox>) -> Vec<String> {
    let mut notes = runtime.take_notes();
    notes.dedup();
    notes
}

/// Alice's journal starts anew, on the terms that `swap` has now, as one that
/// an older engine began.
fn begin_again(swap: &Swap) {
    let folder = &swap.folders[Role::Alice as usize];
    std::fs::remove_file(folder.join("session-v1.journal")).unwrap();
    SessionJournal::begin(folder, Role::Alice, Terms::V1b(swap.agreement.clone())).unwrap();
}

/// Run Alice from `at` until long after the refund's locktime, with a block
/// every ten minutes. Returns the refund in the chain, and the error that
/// ended her run before that, if one did.
fn alice_waits(
    swap: &Swap,
    core: &Mutex<Core>,
    at: i64,
) -> Result<Option<Transaction>, RuntimeError> {
    let mut alice = swap.start_at(Role::Alice, at)?;
    let locktime = swap.agreement.bitcoin.locktime;
    let mut now = at;
    while now < i64::from(locktime) + 4 * 3_600 {
        swap.node.lock().unwrap().now = now as u64;
        if let Err(error) = alice.round(now)
            && !alice.goes_on_after(&error)
        {
            return Err(error);
        }
        if (now - at) % 600 < 100 {
            core.lock().unwrap().mine(now);
        }
        now += 100;
    }
    let core = core.lock().unwrap();
    let mut all = core.blocks.iter().flat_map(|block| &block.txdata);
    let refund = all.find(|tx| tx.lock_time.to_consensus_u32() == locktime);
    Ok(refund.cloned())
}

/// Bob can name the swap's own output as his address: Alice's card and terms
/// give him its keys. No engine signs a claim, or a refund, that pays back
/// into it. New terms like that are refused. On older ones Alice finds out
/// before she funds, and if she has funded, she still gets her refund: a
/// message that cannot be built does not end her run.
#[test]
fn an_address_in_the_swap_s_own_output_costs_alice_nothing() {
    for (own, funded) in [
        (None, false),
        (None, true),
        (Some(Role::Alice), false),
        (Some(Role::Bob), false),
        (Some(Role::Bob), true),
    ] {
        let start = 1_800_000_000 - 3_000;
        let (mut swap, core) = swap_on_core(bitcoin_agreement(), funded, start);
        if let Some(party) = own {
            let script = swap.agreement.contract().commitment().script_pubkey();
            let leg = &mut swap.agreement.bitcoin;
            let key = match party {
                Role::Alice => &mut leg.alice_output_key,
                Role::Bob => &mut leg.bob_output_key,
            };
            let old = encode::hex(key);
            key.copy_from_slice(&script[2..]);
            // Her keystore names the address too.
            let keys = swap.folders[party as usize].join("keys-v1.json");
            let text = std::fs::read_to_string(&keys).unwrap();
            assert_eq!(text.matches(&old).count(), 1);
            std::fs::write(&keys, text.replace(&old, &encode::hex(key))).unwrap();
            begin_again(&swap);
        }
        let terms = Terms::V1b(swap.agreement.clone());
        terms.validate().unwrap();
        let new = SessionJournal::create(&directory(), Role::Alice, terms);
        assert_eq!(new.is_err(), own.is_some());

        let at = if funded {
            swap.alice_funds()
        } else {
            let at = swap.agreement.alice_fund_deadline() - 300;
            swap.alice_may_fund(at);
            let mut core = core.lock().unwrap();
            let funding: Transaction = bitcoin::consensus::deserialize(&swap.funding).unwrap();
            let coin = swap.agreement.bitcoin.amount_sat + 5_000;
            core.coins.insert(funding.input[0].previous_output, coin);
            core.wallet_funding = Some(swap.funding.clone());
            at
        };
        let refund = alice_waits(&swap, &core, at);
        let core = core.lock().unwrap();
        let out = core.mined(&Txid::from_byte_array(swap.txid)).is_some();
        if own.is_some() && !funded {
            let ended = refund.unwrap_err();
            assert!(
                matches!(ended, RuntimeError::BitcoinTransaction(_)),
                "{ended}"
            );
            assert!(!out && core.mempool.is_empty());
        } else {
            assert!(refund.unwrap().is_some(), "{own:?} {funded}");
            assert!(out);
        }
    }
}

/// Alice writes `skew`, and Bob's limits do not look at it. However long it
/// is, he locks nothing through a node that has seen no momentum for minutes:
/// he would not see her Unlock there.
#[test]
fn no_skew_lets_bob_lock_through_a_node_that_is_behind() {
    let now = 1_800_000_000;
    for (skew, behind, locks) in [
        (10, 70, true),
        (10, 71, false),
        (60, 120, true),
        (3_800, 120, true),
        (3_800, 121, false),
        (3_800, 3_700, false),
    ] {
        let mut agreement = signet_agreement();
        agreement.timing.skew = skew;
        agreement.timing.alice_window = skew + 100;
        agreement.timing.btc_window = skew + 100;
        agreement.nom.expiry = now + 10_000;
        agreement.bitcoin.locktime = (now + 40_000) as u32;
        let (swap, _core) = swap_on_core(agreement, true, now);
        let mut bob = swap.bob_may_create(now);
        swap.node.lock().unwrap().now = (now + 100 - behind) as u64;
        let _ = bob.round(now + 100);
        let context = format!("{skew} {behind}: {:?}", notes(&mut bob));
        assert_eq!(swap.contract_sends() == 1, locks, "{context}");
    }
}
