//! A small Bitcoin node with a chain and a mempool of its own.
//!
//! `Core` keeps real blocks and transactions. It has a mempool with a
//! minimum, replacement by fee, packages of a parent and a child, and the fee
//! ceiling of `sendrawtransaction`, as Bitcoin Core 28.0 to 32.1 apply them
//! (`src/node/transaction.cpp`, `src/rpc/mempool.cpp`). The other fake node
//! gives fixed answers. This one is for what follows from a party's own
//! transactions.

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
    /// In sat/kvB.
    pub(crate) floor: u64,
    pub(crate) minimum: u64,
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
            market: 1,
            down: false,
            silent: None,
            mute: None,
            locked: false,
            in_a_leaf: false,
            unlocked_until: None,
            loaded: true,
            wallet_file: true,
            change: Some(p2tr_address(agreement)),
            spender_index: None,
            calls: Vec::new(),
            refused: Vec::new(),
            wallet_funding: None,
            wallet_takes: Duration::ZERO,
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

    pub(crate) fn accept(&mut self, tx: &Transaction, ceiling: Option<u64>) -> Result<(), Refusal> {
        let refuse = |code, reason: &str| Err((code, reason.to_owned()));
        let txid = tx.compute_txid();
        if self.mined(&txid).is_some()
            && !(0..tx.output.len() as u32)
                .all(|vout| self.spent_in_a_block(OutPoint::new(txid, vout)))
        {
            return refuse(-27, "Transaction outputs already in utxo set");
        }
        if self.mempool.contains_key(&txid) {
            return Ok(());
        }
        let Some(fee) = self.fee(tx) else {
            return refuse(-25, "bad-txns-inputs-missingorspent");
        };
        if i64::from(tx.lock_time.to_consensus_u32()) >= self.median()
            && tx.lock_time != LockTime::ZERO
        {
            return refuse(-26, "non-final");
        }
        let vsize = tx.vsize() as u64;
        if fee * 1_000 < self.floor.max(self.minimum) * vsize {
            return refuse(-26, "mempool min fee not met");
        }
        let gone = self.conflicts(tx);
        let paid: u64 = gone
            .iter()
            .map(|txid| self.fee(&self.mempool[txid]).unwrap())
            .sum();
        if !gone.is_empty() && fee < paid + vsize.div_ceil(10) {
            return refuse(-26, "insufficient fee, rejecting replacement");
        }
        if ceiling.is_some_and(|ceiling| fee > ceiling * vsize / 1_000) {
            return refuse(
                -25,
                "Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)",
            );
        }
        for txid in gone {
            self.mempool.remove(&txid);
        }
        self.enter(tx);
        Ok(())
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
        let ids = [parent, child].map(|tx| tx.compute_wtxid().to_string());
        let alone = self.accept(parent, None);
        let outcome = match alone {
            Ok(()) => self.accept(child, None),
            // A package of a parent and a child takes the place of what they
            // conflict with if it pays more in all (`PackageRBFChecks`).
            Err((-26, reason)) if reason.contains("insufficient fee") => {
                let gone = self.conflicts(parent);
                let conflicting = gone
                    .iter()
                    .map(|txid| self.fee(&self.mempool[txid]).unwrap());
                let conflicting: u64 = conflicting.sum();
                let paid = self.fee(parent).unwrap() + parent.output[0].value.to_sat()
                    - child.output[0].value.to_sat();
                let vsize = (parent.vsize() + child.vsize()) as u64;
                if paid >= conflicting + vsize.div_ceil(10) {
                    gone.iter().for_each(|txid| {
                        self.mempool.remove(txid);
                    });
                    self.enter(parent);
                    self.enter(child);
                    Ok(())
                } else {
                    Err((
                        -26,
                        "package RBF failed: insufficient anti-DoS fees".to_owned(),
                    ))
                }
            }
            Err((-26, reason)) if reason.contains("min fee") => {
                let fee = self.fee(parent).unwrap();
                let kept = child.output[0].value.to_sat();
                let paid = parent.output[0].value.to_sat() - kept;
                let vsize = (parent.vsize() + child.vsize()) as u64;
                if (fee + paid) * 1_000 >= self.minimum * vsize {
                    self.enter(parent);
                    self.enter(child);
                    Ok(())
                } else {
                    Err((-26, reason))
                }
            }
            Err(error) => Err(error),
        };
        match outcome {
            Ok(()) => json!({"package_msg": "success", "tx-results": {}}),
            Err((_, reason)) => {
                self.refused.push(format!("package: {reason}"));
                json!({"package_msg": "transaction failed",
                    "tx-results": {ids[0].clone(): {"error": reason.clone()}, ids[1].clone(): {"error": reason}}})
            }
        }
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

    /// What a block spends, or what spends an output that is gone, leaves the
    /// mempool.
    pub(crate) fn prune(&mut self) {
        while let Some(txid) = self
            .mempool
            .iter()
            .find(|(_, tx)| self.fee(tx).is_none())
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
            "fundrawtransaction" => {
                thread::sleep(self.wallet_takes);
                let funding = self.wallet_funding.clone().unwrap();
                let tx: Transaction = bitcoin::consensus::deserialize(&funding).unwrap();
                for input in &tx.input {
                    if self.reserved.contains(&input.previous_output) {
                        return Err((-4, "Insufficient funds".to_owned()));
                    }
                    self.reserved.push(input.previous_output);
                }
                json!({"hex": encode::hex(&funding), "fee": 0.0001, "changepos": 1})
            }
            "lockunspent" => {
                assert_eq!(params[0], json!(true));
                for coin in params[1].as_array().unwrap() {
                    let coin = OutPoint::new(
                        coin["txid"].as_str().unwrap().parse().unwrap(),
                        coin["vout"].as_u64().unwrap() as u32,
                    );
                    let Some(at) = self.reserved.iter().position(|other| *other == coin) else {
                        let reason = "Invalid parameter, expected locked output";
                        return Err((-8, reason.to_owned()));
                    };
                    self.reserved.remove(at);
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
            other => panic!("no answer for {other}"),
        })
    }
}

pub(crate) fn p2tr_address(agreement: &BitcoinAgreement) -> String {
    let key = bitcoin::secp256k1::XOnlyPublicKey::from_slice(&agreement.bitcoin.bob_output_key);
    let key = bitcoin::key::TweakedPublicKey::dangerous_assume_tweaked(key.unwrap());
    bitcoin::Address::p2tr_tweaked(key, agreement.bitcoin.network.network()).to_string()
}

/// Serve `core` over HTTP.
fn core_node(core: Arc<Mutex<Core>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut length = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            let request: Value = serde_json::from_slice(&body).unwrap();
            let method = request["method"].as_str().unwrap();
            let outcome = core.lock().unwrap().handle(method, &request["params"]);
            if core.lock().unwrap().mute == Some(method) {
                continue;
            }
            let (result, error) = match outcome {
                Ok(result) => (result, Value::Null),
                Err((code, message)) => (Value::Null, json!({"code": code, "message": message})),
            };
            let response = json!({"result": result, "error": error, "id": request["id"]});
            let _ = stream.write_all(&answer_with(&response, &mut None));
        }
    });
    url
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
