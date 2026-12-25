//! The model of a Bitcoin node in `core.rs` against Bitcoin Core itself.
//!
//! Both get the same blocks and transactions: a swap's claim and refund,
//! children that pay for them, packages, blocks, and branches that lose. After
//! each step both must have answered alike, and hold the same transactions.
//! Many of the fees are at the edge of a rule, or one satoshi beside it.
//!
//! Ignored by default, since it needs `bitcoind`. It starts two of its own on
//! regtest, each with a new folder, a port on this machine and no peer:
//!
//! ```text
//! cargo test --release --lib -- --ignored the_model_answers_as_bitcoin_core_does
//! ```
//!
//! `PTLC_BITCOIND` names another binary than the one in the path,
//! `PTLC_COMPARED_RUNS` says how many swaps there are, `PTLC_COMPARED_FROM`
//! the seed of the first one, and `PTLC_COMPARED_STORY=1` tells every step.

use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    io::{BufRead, BufReader, Read},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    process::{Child, Command, Stdio},
};

use bitcoin::{
    Amount, Block, OutPoint, ScriptBuf, Sequence, TapSighashType, Transaction, TxIn, TxOut, Txid,
    Witness,
    absolute::LockTime,
    consensus::{
        encode::{deserialize_hex, serialize_hex},
        serialize,
    },
    hashes::Hash as _,
    secp256k1::{Keypair, Message, Secp256k1, SecretKey},
    sighash::{Prevouts, SighashCache},
    transaction::Version,
};
use ptlc_crypto_core::{AdaptorPoint, CompletionSecret, PreSignature, VerificationKey, signing};

use super::{
    core::{Core, Refusal},
    *,
};
use crate::session::{
    agreement::BitcoinAgreement,
    tests::{
        Rng,
        bitcoin_swap::{bitcoin_agreement, x_only},
    },
    v1b,
};

/// The secrets of the fixtures' keys, and of the coins that fund the swaps.
const ALICE: [u8; 32] = [0x71; 32];
const BOB: [u8; 32] = [0x72; 32];
const BOB_OUTPUT: [u8; 32] = [0x73; 32];
const ALICE_OUTPUT: [u8; 32] = [0x74; 32];
const COINS: [u8; 32] = [0x75; 32];
const T: [u8; 32] = [0x41; 32];

/// What one swap is funded with, and what fills a block's worth of mempool.
const COIN: u64 = 4_000_000;
const FILLER: u64 = 20_000_000;

/// A Bitcoin Core on regtest that stops with the test.
struct Node {
    process: Child,
    folder: PathBuf,
    port: u16,
    connection: Option<BufReader<TcpStream>>,
}

impl Node {
    fn start(options: &[&str]) -> Self {
        let folder = directory();
        // One that is free. The listener has to be gone when the node starts.
        let port = {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let binary = env::var("PTLC_BITCOIND").unwrap_or_else(|_| "bitcoind".to_owned());
        let process = Command::new(binary)
            .arg(format!("-datadir={}", folder.display()))
            .arg(format!("-rpcport={port}"))
            .args([
                "-regtest",
                "-listen=0",
                "-connect=0",
                "-txindex=1",
                "-disablewallet",
            ])
            .args(["-rpcuser=test", "-rpcpassword=test"])
            .args(["-datacarriersize=100000", "-persistmempool=0"])
            .args(options)
            .stdout(Stdio::null())
            .spawn()
            .expect("bitcoind in the path, or PTLC_BITCOIND");
        let mut node = Self {
            process,
            folder,
            port,
            connection: None,
        };
        let started = Instant::now();
        while node.ask("getblockcount", &json!([])).is_none() {
            assert!(started.elapsed() < Duration::from_secs(60), "no answer");
            thread::sleep(Duration::from_millis(100));
        }
        node
    }

    /// One call on the connection that is there: a new one for each would use
    /// up the ports of this machine. `None` without an answer.
    fn ask(&mut self, method: &str, params: &Value) -> Option<Result<Value, Refusal>> {
        // One whose answer was not read to its end is of no more use.
        let mut connection = match self.connection.take() {
            Some(connection) => connection,
            None => {
                let stream = TcpStream::connect(("127.0.0.1", self.port)).ok()?;
                let patience = Some(Duration::from_secs(60));
                stream.set_read_timeout(patience).unwrap();
                BufReader::new(stream)
            }
        };
        let body = json!({"id": 1, "method": method, "params": params}).to_string();
        let user = STANDARD.encode("test:test");
        let head = format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {user}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let sent = connection
            .get_mut()
            .write_all(format!("{head}{body}").as_bytes());
        let mut length = None;
        let mut line = String::new();
        while sent.is_ok() && line != "\r\n" {
            line.clear();
            if connection.read_line(&mut line).ok()? == 0 {
                return None;
            }
            if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = value.trim().parse().ok();
            }
        }
        let mut answer = vec![0; length?];
        connection.read_exact(&mut answer).ok()?;
        self.connection = Some(connection);
        let answer: Value = serde_json::from_slice(&answer).ok()?;
        let error = &answer["error"];
        Some(match error["code"].as_i64() {
            // It is still starting.
            Some(-28) => return None,
            Some(code) => Err((code, error["message"].as_str()?.to_owned())),
            None => Ok(answer["result"].clone()),
        })
    }

    fn call(&mut self, method: &str, params: Value) -> Result<Value, Refusal> {
        self.ask(method, &params)
            .unwrap_or_else(|| panic!("no answer to {method}"))
    }

    fn get(&mut self, method: &str, params: Value) -> Value {
        self.call(method, params)
            .unwrap_or_else(|error| panic!("{method}: {error:?}"))
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

fn p2tr(secret: &[u8; 32]) -> ScriptBuf {
    ScriptBuf::from_bytes([[0x51, 0x20].as_slice(), &x_only(secret)].concat())
}

/// A transaction that spends `coin`, an output of `value` that pays `secret`'s
/// key, to `outputs`.
fn spend(coin: OutPoint, value: u64, secret: &[u8; 32], outputs: Vec<TxOut>) -> Transaction {
    let mut tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: coin,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: outputs,
    };
    let spent = [TxOut {
        value: Amount::from_sat(value),
        script_pubkey: p2tr(secret),
    }];
    let sighash = SighashCache::new(&tx)
        .taproot_key_spend_signature_hash(0, &Prevouts::All(&spent), TapSighashType::Default)
        .unwrap();
    let secp = Secp256k1::new();
    let key = Keypair::from_secret_key(&secp, &SecretKey::from_slice(secret).unwrap());
    let message = Message::from_digest(sighash.to_byte_array());
    let signature = secp.sign_schnorr_with_aux_rand(&message, &key, &[0xaa; 32]);
    tx.input[0].witness = Witness::from_slice(&[signature.as_ref()]);
    tx
}

fn output(value: u64, script_pubkey: ScriptBuf) -> TxOut {
    TxOut {
        value: Amount::from_sat(value),
        script_pubkey,
    }
}

/// An output that carries so many bytes and no value.
fn ballast(bytes: usize) -> TxOut {
    let data = [
        &[0x6a, 0x4e][..],
        &(bytes as u32).to_le_bytes(),
        &vec![0; bytes],
    ];
    output(0, ScriptBuf::from_bytes(data.concat()))
}

/// The two nodes and the blocks that both have.
struct Pair {
    /// The one that the model has to equal.
    node: Node,
    /// The one that finds the blocks. It hands them over one by one, so that a
    /// longer branch arrives as from a peer.
    miner: Node,
    chain: Vec<Block>,
    now: i64,
    /// How far the miner's clock is behind, in seconds.
    behind: i64,
    /// How many blocks it has looked for.
    looked: u32,
    coins: Vec<OutPoint>,
    version: u64,
}

impl Pair {
    fn new(options: &[&str], swaps: usize, fillers: usize) -> Self {
        let mut pair = Self {
            node: Node::start(options),
            miner: Node::start(&[]),
            chain: Vec::new(),
            now: 1_800_000_000,
            behind: 0,
            looked: 0,
            coins: Vec::new(),
            version: 0,
        };
        pair.version = pair.node.get("getnetworkinfo", json!([]))["version"]
            .as_u64()
            .unwrap();
        pair.pass(0);
        let coins = pair.mine_to(&p2tr(&COINS), &[]).unwrap();
        for _ in 0..100 {
            pair.mine(&[]).unwrap();
        }
        let value = coins.output[0].value.to_sat();
        let mut outputs = vec![output(COIN, p2tr(&COINS)); swaps];
        outputs.extend(vec![output(FILLER, p2tr(&COINS)); fillers]);
        let left = value - swaps as u64 * COIN - fillers as u64 * FILLER;
        outputs.push(output(left - 1_000_000, p2tr(&COINS)));
        let split = spend(
            OutPoint::new(coins.compute_txid(), 0),
            value,
            &COINS,
            outputs,
        );
        pair.mine(&[&split]).unwrap();
        let txid = split.compute_txid();
        pair.coins = (0..(swaps + fillers) as u32)
            .map(|vout| OutPoint::new(txid, vout))
            .collect();
        pair
    }

    fn pass(&mut self, seconds: i64) {
        self.now += seconds;
        let miners = self.now - self.behind;
        self.node.get("setmocktime", json!([self.now]));
        self.miner.get("setmocktime", json!([miners]));
    }

    /// The miner finds a block with these transactions, if it can.
    fn mine(&mut self, transactions: &[&Transaction]) -> Result<Transaction, Refusal> {
        // Each pays someone else. One just like a block that was given up would
        // be refused with it.
        self.looked += 1;
        let script = [&[0x51, 0x04][..], &self.looked.to_le_bytes()].concat();
        self.mine_to(&ScriptBuf::from_bytes(script), transactions)
    }

    fn mine_to(
        &mut self,
        script: &ScriptBuf,
        transactions: &[&Transaction],
    ) -> Result<Transaction, Refusal> {
        let raw: Vec<_> = transactions.iter().map(|tx| serialize_hex(*tx)).collect();
        let to = format!("raw({})", script.to_hex_string());
        let found = self.miner.call("generateblock", json!([to, raw]))?;
        let block = self.miner.get("getblock", json!([found["hash"], 0]));
        let block: Block = deserialize_hex(block.as_str().unwrap()).unwrap();
        self.chain.push(block.clone());
        let taken = self.node.get("submitblock", json!([serialize_hex(&block)]));
        // A block of a branch that is no longer than the other one yet.
        assert!(taken.is_null() || taken == "inconclusive", "{taken}");
        Ok(block.txdata[0].clone())
    }

    /// The miner gives up its newest blocks. The node learns of it once the
    /// new branch is longer.
    fn give_up(&mut self, blocks: usize) {
        let kept = self.chain.len() - blocks;
        let first = self.chain[kept].block_hash().to_string();
        self.miner.get("invalidateblock", json!([first]));
        self.chain.truncate(kept);
    }

    /// Fill the node's mempool, until it asks for more than its relay floor.
    /// Then a block takes some of that, so that there is room again.
    fn fill(&mut self, fillers: usize) {
        let first = self.coins.len() - fillers;
        let mut all = Vec::new();
        for (index, coin) in (0_u64..).zip(self.coins.split_off(first)) {
            let left = FILLER - 100_000 * (10 + 2 * index);
            let outputs = vec![output(left, p2tr(&COINS)), ballast(98_000)];
            let filler = spend(coin, FILLER, &COINS, outputs);
            let sent = json!([serialize_hex(&filler), 0]);
            let _ = self.node.call("sendrawtransaction", sent);
            all.push(filler);
        }
        let dearest: Vec<_> = all.iter().rev().take(5).collect();
        self.mine(&dearest).unwrap();
        let fees = self.node.get("getmempoolinfo", json!([]));
        let [asks, floor] = ["mempoolminfee", "minrelaytxfee"].map(|fee| rate(&fees[fee]));
        assert!(asks > 10 * floor, "the mempool is not full: {fees}");
    }
}

/// An amount in BTC per kvB, in satoshis.
fn rate(value: &Value) -> u64 {
    (value.as_f64().unwrap() * 100_000_000.0).round() as u64
}

/// One swap's transactions.
struct Spends {
    funding: Transaction,
    /// Bob's claim and Alice's refund, with the secrets of their outputs.
    all: [(Transaction, [u8; 32]); 2],
    fee_sat: u64,
    /// The children, and theirs, that there have been.
    children: Vec<Transaction>,
}

fn terms(rng: &mut Rng, median: i64) -> BitcoinAgreement {
    let mut agreement = bitcoin_agreement();
    let leg = &mut agreement.bitcoin;
    leg.amount_sat = [100_000, 200_000, 3_000_000][rng.range(0, 2) as usize];
    leg.fee_sat = match rng.range(0, 3) {
        // Less than one satoshi per vbyte, and just that.
        0 => rng.range(10, 170) as u64,
        1 => rng.range(170, 3_000) as u64,
        _ => rng.range(1_000, 20_000) as u64,
    };
    leg.locktime = (median + rng.range(-40, 30)) as u32;
    agreement
}

impl Spends {
    fn new(agreement: &BitcoinAgreement, coin: OutPoint) -> Self {
        let leg = &agreement.bitcoin;
        let script = agreement.contract().commitment().script_pubkey();
        let outputs = vec![output(
            leg.amount_sat,
            ScriptBuf::from_bytes(script.to_vec()),
        )];
        let funding = spend(coin, COIN, &COINS, outputs);
        let bytes = serialize(&funding);
        let alice = signing::SigningKey::from_mut_bytes(&mut ALICE.clone()).unwrap();
        let (vout, template, pre) =
            v1b::pre_sign_claim(agreement, &bytes, &alice, &[0xaa; 32]).unwrap();
        let sighash = v1b::verify_claim_offer(agreement, &bytes, vout, &template, &pre).unwrap();
        let key = VerificationKey::from_bytes(leg.alice_key).unwrap();
        let adaptor = AdaptorPoint::from_bytes(agreement.adaptor).unwrap();
        let pre = PreSignature::from_bytes(&pre).unwrap();
        let pre = pre.verify(&key, &adaptor, &sighash).unwrap();
        let secret = CompletionSecret::from_mut_bytes(&mut T.clone()).unwrap();
        let signature = pre.complete(&secret).unwrap();
        let claim =
            v1b::sign_claim(agreement, &bytes, &template, &signature, &BOB, &[0xaa; 32]).unwrap();
        let refund = v1b::sign_refund(agreement, &bytes, &ALICE, &[0xaa; 32]).unwrap();
        let parse = |bytes: &[u8]| bitcoin::consensus::deserialize(bytes).unwrap();
        Self {
            all: [(parse(&claim), BOB_OUTPUT), (parse(&refund), ALICE_OUTPUT)],
            fee_sat: leg.fee_sat,
            funding,
            children: Vec::new(),
        }
    }

    fn ids(&self) -> BTreeSet<Txid> {
        let spends = self.all.iter().map(|(tx, _)| tx);
        spends
            .chain(&self.children)
            .map(Transaction::compute_txid)
            .collect()
    }

    fn name(&self, txid: &Txid) -> String {
        let children = self.children.iter().map(Transaction::compute_txid);
        let spends = self.all.iter().map(|(tx, _)| tx.compute_txid());
        let at = spends.chain(children).position(|own| own == *txid);
        match at {
            Some(0) => "claim".to_owned(),
            Some(1) => "refund".to_owned(),
            Some(at) => format!("child {}", at - 2),
            None => txid.to_string(),
        }
    }
}

/// Both sides of a comparison, and what happened so far.
struct Compared<'a> {
    pair: &'a mut Pair,
    model: Core,
    spends: Spends,
    rng: Rng,
    story: Vec<String>,
    /// In what they differed first.
    differs: Option<String>,
    /// How often the node said what.
    said: &'a mut BTreeMap<String, u32>,
}

impl Compared<'_> {
    /// Give both the node's own fees, which change as its mempool does.
    fn fees(&mut self) {
        let fees = self.pair.node.get("getmempoolinfo", json!([]));
        self.model.floor = rate(&fees["minrelaytxfee"]);
        self.model.minimum = rate(&fees["mempoolminfee"]);
        self.model.incremental = rate(&fees["incrementalrelayfee"]);
    }

    /// Both answer the same call. Returns whether they took it.
    fn both(&mut self, what: &str, method: &str, params: Value) -> bool {
        self.fees();
        let node = self.pair.node.call(method, params.clone());
        let model = self.model.handle(method, &params);
        let brief = |answer: &Result<Value, Refusal>| match answer {
            Ok(value) if value["package_msg"].is_string() => {
                let mut errors = value["tx-results"].as_object().into_iter().flatten();
                let failed = errors.find_map(|(_, result)| result["error"].as_str());
                (
                    value["package_msg"] == "success",
                    0,
                    failed.map(str::to_owned),
                )
            }
            Ok(_) => (true, 0, None),
            Err((code, reason)) => (false, *code, Some(reason.clone())),
        };
        let (node, model) = (brief(&node), brief(&model));
        // Without the names and figures of the case at hand.
        let reason = node.2.clone().unwrap_or("taken".to_owned());
        let reason = match reason.split_once("rejecting replacement ") {
            Some((_, why)) => &why[why.find([',', ';']).unwrap() + 2..],
            None => &reason,
        };
        let end = reason.find([',', ';', '(']).unwrap_or(reason.len());
        let end = reason.find(" 0.").unwrap_or(end).min(end);
        let reason = &reason[..end];
        *self.said.entry(format!("{method}: {reason}")).or_default() += 1;
        self.story
            .push(format!("{what}: {node:?}, the model {model:?}"));
        self.agree((node.0, node.1) == (model.0, model.1), "the answers differ");
        node.0
    }

    fn agree(&mut self, does: bool, what: &str) {
        if !does && self.differs.is_none() {
            self.differs = Some(what.to_owned());
        }
    }

    /// What the node's mempool has of this swap.
    fn held(&mut self) -> BTreeSet<Txid> {
        let own = self.spends.ids();
        let held = self.pair.node.get("getrawmempool", json!([]));
        let held = held.as_array().unwrap().iter();
        held.map(|txid| txid.as_str().unwrap().parse().unwrap())
            .filter(|txid| own.contains(txid))
            .collect()
    }

    /// Both have the same chain, and the same of this swap in their mempools.
    fn check(&mut self) {
        let node = self.held();
        let model: BTreeSet<Txid> = self.model.mempool.keys().copied().collect();
        let names = |all: &BTreeSet<Txid>| -> Vec<_> {
            all.iter().map(|txid| self.spends.name(txid)).collect()
        };
        let told = format!("  holds {:?}, the model {:?}", names(&node), names(&model));
        self.story.push(told);
        self.agree(node == model, "the mempools differ");
        for (method, fields) in [
            (
                "getblockchaininfo",
                &["blocks", "bestblockhash", "mediantime"][..],
            ),
            ("getindexinfo", &[]),
        ] {
            let node = self.pair.node.get(method, json!([]));
            let model = self.model.handle(method, &json!([])).unwrap();
            for field in fields {
                self.agree(node[field] == model[field], field);
            }
        }
    }

    /// A fee for `size` vbytes that go out with, or on top of, what pays
    /// `under` already. It is often at the edge of a rule.
    fn fee(&mut self, size: u64, own: u64, under: (u64, u64)) -> u64 {
        // Everything of this swap in the mempool, which it may have to beat.
        let held = self.model.mempool.values();
        let paid = held.fold((0, 0), |(fee, vsize), tx| {
            (fee + self.model.fee(tx).unwrap(), vsize + tx.vsize() as u64)
        });
        let whole = size + under.1;
        let asked = self.model.minimum.max(self.model.floor);
        let edge = match self.rng.range(0, 8) {
            // What it takes the place of, and its own way through the network.
            0 | 7 => paid.0 + (self.model.incremental * whole).div_ceil(1_000),
            1 => paid.0,
            // The feerate of what it takes the place of.
            2 if paid.1 > 0 => paid.0 * whole / paid.1,
            // What the node asks for, alone and with what is under it.
            3 => (asked * whole).div_ceil(1_000),
            4 => (asked * size).div_ceil(1_000) + under.0,
            5 if under.1 > 0 => under.0 * whole / under.1,
            _ => whole << self.rng.range(0, 10),
        };
        let edge = edge.saturating_add_signed(self.rng.range(-1, 1));
        edge.saturating_sub(under.0).clamp(1, own - 330)
    }

    /// A new child of a claim or refund, or of one of the children.
    fn child(&mut self, of: &Transaction, secret: &[u8; 32], under: (u64, u64)) -> Transaction {
        let own = of.output[0].value.to_sat();
        let coin = OutPoint::new(of.compute_txid(), 0);
        let size = [0, 0, 0, 40, 2_000, 30_000][self.rng.range(0, 5) as usize];
        let build = |fee: u64| {
            let mut outputs = vec![output(own - fee, p2tr(secret))];
            outputs.extend((size > 0).then(|| ballast(size)));
            spend(coin, own, secret, outputs)
        };
        let vsize = build(1).vsize() as u64;
        let fee = self.fee(vsize, own, under);
        let child = build(fee);
        if !self.spends.children.contains(&child) {
            self.spends.children.push(child.clone());
        }
        let name = self.spends.name(&child.compute_txid());
        let parent = self.spends.name(&of.compute_txid());
        self.story.push(format!(
            "{name} of the {parent}: {vsize} vB pay {fee} sat on {under:?}"
        ));
        child
    }

    fn send(&mut self, tx: &Transaction) {
        let name = self.spends.name(&tx.compute_txid());
        let ceiling = [json!(null), json!(0)][self.rng.range(0, 1) as usize].clone();
        let what = format!("send {name}, {ceiling}");
        self.both(
            &what,
            "sendrawtransaction",
            json!([serialize_hex(tx), ceiling]),
        );
    }

    /// One of the two spends, and its child if it has had one. While the
    /// mempool has one of them, it is more often the other.
    fn pick(&mut self) -> (Transaction, [u8; 32], Option<Transaction>) {
        let mut spends = self.spends.all.iter();
        let held = |(tx, _): &_| {
            self.model
                .mempool
                .contains_key(&Transaction::compute_txid(tx))
        };
        let mut index = self.rng.range(0, 1) as usize;
        if let Some(held) = spends.position(held)
            && self.rng.one_in(2)
        {
            index = 1 - held;
        }
        let (tx, secret) = self.spends.all[index].clone();
        let mut children = self.spends.children.iter().rev();
        let coin = OutPoint::new(tx.compute_txid(), 0);
        let child = children.find(|child| child.input[0].previous_output == coin);
        (tx, secret, child.cloned())
    }

    fn step(&mut self) {
        // A refund that has only just opened can be locked again by a branch.
        let refund = &self.spends.all[1].0;
        let locktime = i64::from(refund.lock_time.to_consensus_u32());
        let just_open = self.model.mempool.contains_key(&refund.compute_txid())
            && self.model.median() - locktime < 15;
        if just_open && self.rng.one_in(2) {
            self.branch(true);
            return self.check();
        }
        let (tx, secret, child) = self.pick();
        let own = (self.spends.fee_sat, tx.vsize() as u64);
        match self.rng.range(0, 11) {
            0..=2 => self.send(&tx),
            3 | 4 => {
                let child = self.child(&tx, &secret, own);
                self.send(&child);
            }
            5..=7 => {
                let child = match child {
                    Some(child) if self.rng.one_in(3) => child,
                    _ => self.child(&tx, &secret, own),
                };
                let what = format!(
                    "package of {} and {}",
                    self.spends.name(&tx.compute_txid()),
                    self.spends.name(&child.compute_txid())
                );
                let package = json!([[serialize_hex(&tx), serialize_hex(&child)], 0, 0]);
                self.both(&what, "submitpackage", package);
            }
            8 => {
                // One that has kept next to nothing can have none.
                let rich = child.filter(|child| child.output[0].value.to_sat() > 1_000);
                if let Some(child) = rich {
                    let fee = tx.output[0].value - child.output[0].value;
                    let under = (own.0 + fee.to_sat(), own.1 + child.vsize() as u64);
                    let next = self.child(&child, &secret, under);
                    self.send(&next);
                }
            }
            9 | 10 => self.block(),
            _ => self.branch(false),
        }
        self.check();
    }

    /// What a block may hold: nothing, a spend that the mempool need not have,
    /// or one with its child.
    fn taken(&mut self) -> Vec<Transaction> {
        let (tx, _, child) = self.pick();
        match self.rng.range(0, 3) {
            0 => vec![tx],
            1 => [tx].into_iter().chain(child).collect(),
            _ => Vec::new(),
        }
    }

    fn found(&mut self, empty: bool) {
        let seconds = self.rng.range(0, 20);
        self.pair.pass(seconds);
        let taken = if empty { Vec::new() } else { self.taken() };
        let names: Vec<_> = taken
            .iter()
            .map(|tx| self.spends.name(&tx.compute_txid()))
            .collect();
        let found = self.pair.mine(&taken.iter().collect::<Vec<_>>());
        if found.is_err() {
            // It cannot be in a block yet, or not any more.
            self.pair.mine(&[]).unwrap();
        }
        let empty = if found.is_err() { ", refused" } else { "" };
        self.story.push(format!("a block with {names:?}{empty}"));
    }

    fn block(&mut self) {
        self.found(false);
        self.fees();
        self.model.follow(&self.pair.chain);
    }

    /// A branch of one or two blocks loses against a longer one. The clock of
    /// its miner can be late, and the median time past go back with that. Such
    /// a one comes with empty blocks if it `locks`.
    fn branch(&mut self, locks: bool) {
        let lost = self.rng.range(1, 2) as usize;
        let funded = self.model.height_of(&self.spends.funding.compute_txid());
        if self.pair.chain.len() < funded.unwrap() + lost {
            return;
        }
        self.story.push(format!("{lost} blocks lose"));
        self.pair.give_up(lost);
        let late = self.rng.one_in(2);
        self.pair.behind = if locks || late { 100 } else { 0 };
        for _ in 0..=lost {
            self.found(locks);
        }
        self.pair.behind = 0;
        self.pair.pass(0);
        self.fees();
        self.model.follow(&self.pair.chain);
    }
}

fn number(name: &str, default: u64) -> u64 {
    env::var(name).map_or(default, |text| text.parse().unwrap())
}

/// The model of a node says yes and no when Bitcoin Core does, and holds what
/// Bitcoin Core holds. So what the tests on it show is not the model's kindness.
#[test]
#[ignore = "needs bitcoind"]
fn the_model_answers_as_bitcoin_core_does() {
    let runs = number("PTLC_COMPARED_RUNS", 300);
    let from = number("PTLC_COMPARED_FROM", 0);
    let fillers = 60;
    let (mut differ, mut said) = (Vec::new(), BTreeMap::new());
    for options in [
        &[][..],
        &["-minrelaytxfee=0.00005"],
        &["-maxmempool=5", "-maxmempool=5"],
    ] {
        let full = options.len() > 1;
        let mut pair = Pair::new(options, runs as usize, if full { fillers } else { 0 });
        if full {
            pair.fill(fillers);
        }
        for seed in from..from + runs {
            let mut rng = Rng::new(seed);
            let coin = pair.coins.pop().unwrap();
            let info = pair.node.get("getblockchaininfo", json!([]));
            let agreement = terms(&mut rng, info["mediantime"].as_i64().unwrap());
            let spends = Spends::new(&agreement, coin);
            pair.mine(&[&spends.funding]).unwrap();
            let mut model = Core::new(&agreement, None, pair.now);
            model.version = pair.version;
            model.blocks.clone_from(&pair.chain);
            let leg = &agreement.bitcoin;
            let story = vec![format!(
                "seed {seed}, {options:?}, {} sat, a fee of {}, locked until {}",
                leg.amount_sat, leg.fee_sat, leg.locktime
            )];
            let mut compared = Compared {
                pair: &mut pair,
                model,
                spends,
                rng,
                story,
                differs: None,
                said: &mut said,
            };
            compared.fees();
            for _ in 0..12 {
                if compared.differs.is_none() {
                    compared.step();
                }
            }
            if let Some(what) = &compared.differs {
                compared.story.push(format!("{what}\n"));
                differ.push(compared.story.join("\n"));
            } else if number("PTLC_COMPARED_STORY", 0) == 1 {
                println!("{}\n", compared.story.join("\n"));
            }
            // Leave room for the next one.
            let left = compared.held();
            let all = compared.spends.all.iter().map(|(tx, _)| tx);
            let all = all.chain(&compared.spends.children);
            let left = all.filter(|tx| left.contains(&tx.compute_txid()));
            let left: Vec<_> = left.cloned().collect();
            // A child comes after what it spends.
            pair.mine(&left.iter().collect::<Vec<_>>()).unwrap();
        }
    }
    for (what, times) in &said {
        println!("{times:6} {what}");
    }
    let some: Vec<_> = differ.iter().take(5).cloned().collect();
    assert!(
        differ.is_empty(),
        "{} of {} swaps differ:\n{}",
        differ.len(),
        3 * runs,
        some.join("\n")
    );
}
