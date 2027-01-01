//! The model of a NoM network in `nom.rs` and `contract.rs` against the chain of
//! a real go-zenon devnet.
//!
//! A test publishes random calls of the PTLC contract there, most of them for
//! an entry of its own, and many of them wrong: a witness of someone else, a
//! Reclaim too early, a lock that is no key, a form that is not canonical. The
//! model has to refuse a call exactly when the node does. For some of them, it
//! then publishes a rival for the same place in the account's chain, which pays
//! about as much for its size. The node has to keep the one that the model
//! keeps. Then the whole chain
//! goes through the model, with whatever else is in it. For each call the
//! contract must have paid what the model pays, and to the same account, and
//! each momentum must name the prices that the model computes from its blocks.
//!
//! Ignored by default, since it needs a devnet, two of its accounts with fused
//! plasma, and some ZNN and QSR on both:
//!
//! ```text
//! PTLC_DEVNET_RPC=http://127.0.0.1:35997 \
//! PTLC_DEVNET_ALICE_SEED=<hex> PTLC_DEVNET_BOB_SEED=<hex> \
//! cargo test --release --lib -- --ignored --nocapture the_model_tells_a_devnet_s_chain
//! ```
//!
//! `PTLC_REPLAY_CALLS` says how many calls there are, `PTLC_REPLAY_SEED` which
//! ones. With no call, only the chain is read.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    env,
    thread::sleep,
    time::{Duration, Instant},
};

use serde_json::{Value, json};

use super::{
    contract::{Call, Contract, Entry, Key, reclaim_message, unlock_message},
    nom::{Block, Prices, full_plasma},
};
use crate::{
    http::Limits,
    nom::{
        Address, Hash, PTLC_CONTRACT, QSR, ZNN,
        abi::DecodedUnlock,
        amount_from_u128,
        block::{
            Account, CONTRACT_RECEIVE, Position, SignedBlock, Template, USER_RECEIVE, USER_SEND,
        },
        client::{NomClient, NomError},
        encode,
    },
    rpc::as_hex,
    session::tests::Rng,
};

/// The base plasma that leaves a price as it is: go-zenon's default.
const TARGET: u64 = 1_050_000;
/// How many momentums are read at once.
const PAGE: u64 = 20;
/// What go-zenon-v1 says when it keeps the block that it has, and what the
/// original node says for the same reason.
const IN_OTHER_WORDS: [(&str, &str); 2] = [
    (
        "chain: competing block lost uncommitted fork tie-break",
        "hash tie-break is worse for current block",
    ),
    (
        "block has a worse price",
        "block price is smaller for current block",
    ),
];

fn number(name: &str, default: u64) -> u64 {
    env::var(name).map_or(default, |text| text.parse().unwrap())
}

fn variable(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("set {name}"))
}

/// An entry that the test has made, with its keys.
struct Made {
    id: Hash,
    entry: Entry,
    key: Key,
    reclaim: Option<Key>,
}

/// A call that the test is about to make.
struct Next {
    what: &'static str,
    call: Call,
    amount: u128,
    /// The keys of the entry that it makes.
    keys: Option<(Key, Option<Key>)>,
}

struct Devnet {
    client: NomClient,
    chain: u64,
    accounts: [Account; 2],
    rng: Rng,
    made: Vec<Made>,
    /// How often the node took a call of each kind, and how often it did not.
    told: BTreeMap<String, u32>,
}

impl Devnet {
    fn connect(seed: u64) -> Self {
        let limits = Limits {
            max_body: 64 << 20,
            ..Limits::default()
        };
        let client = NomClient::new(&variable("PTLC_DEVNET_RPC"), limits).unwrap();
        let chain = client.frontier_momentum().unwrap().chain_id;
        assert_ne!(chain, 1, "refusing a mainnet chain identifier");
        let accounts = ["PTLC_DEVNET_ALICE_SEED", "PTLC_DEVNET_BOB_SEED"];
        let accounts =
            accounts.map(|name| Account::from_seed(&mut as_hex(&variable(name)).unwrap()));
        Self {
            client,
            chain,
            accounts,
            rng: Rng::new(seed),
            made: Vec::new(),
            told: BTreeMap::new(),
        }
    }

    fn key(&mut self) -> Key {
        let mut secret = [0x11; 32];
        secret[..8].copy_from_slice(&self.rng.next().to_be_bytes());
        // Below the order of secp256k1.
        secret[0] &= 0x7f;
        Key {
            kind: self.rng.range(0, 2) as u8,
            secret,
        }
    }

    /// A new entry. In one case of three something about it is wrong.
    fn create(&mut self, now: i64) -> Next {
        let key = self.key();
        let locked = self.rng.one_in(3).then(|| {
            let mut own = self.key();
            own.kind %= 2;
            own
        });
        let mut lock = key.lock();
        let mut reclaim = locked.map(Key::lock);
        let open = self.rng.one_in(4) && key.kind != 2;
        let mut destination = match open {
            true => [0; 20],
            false => self.accounts[self.rng.range(0, 1) as usize].address(),
        };
        let mut expiry = now + [15, 25, 45, 90, 600][self.rng.range(0, 4) as usize];
        let mut amount = self.rng.range(1, 1_000) as u128;
        let wrong = if self.rng.one_in(3) {
            self.rng.range(0, 8)
        } else {
            -1
        };
        match wrong {
            0 => lock.kind = 3 + self.rng.range(0, 5) as u8,
            1 => lock.point.push(2),
            2 => lock.point = vec![0xff; lock.point.len()],
            3 => destination = PTLC_CONTRACT,
            4 => amount = 0,
            5 => expiry = [now - 100, 0, -1, i64::MIN][self.rng.range(0, 3) as usize],
            6 => destination = [0; 20],
            7 => {
                if let Some(lock) = &mut reclaim {
                    lock.kind = 2;
                }
            }
            8 => {
                if let Some(lock) = &mut reclaim {
                    lock.point[31] ^= 1;
                    lock.point.truncate(31);
                }
            }
            _ => {}
        }
        Next {
            what: match &reclaim {
                Some(_) => "CreateWithReclaimLock",
                None => "Create",
            },
            call: Call::Create {
                expiry,
                lock,
                destination,
                reclaim,
            },
            amount,
            keys: Some((key, locked)),
        }
    }

    /// A call for an entry of an earlier one, by whoever.
    fn use_one(&mut self, by: usize) -> Next {
        let index = self.rng.range(0, self.made.len() as i64 - 1) as usize;
        let mut made = &self.made[index];
        let own = self.accounts[by].address();
        let mut id = made.id;
        if self.rng.one_in(12) {
            // The keys are those of another entry, or there is none like that.
            made = &self.made[0];
            id[31] ^= self.rng.range(0, 1) as u8;
        }
        let amount = u128::from(self.rng.one_in(15));
        let kind = self.rng.range(0, 5);
        if kind < 2 {
            let signed = made.reclaim.map(|key| {
                let message = reclaim_message(self.chain, key.kind, &made.entry);
                key.witness(message)
            });
            // Now and then with a signature that the entry does not ask for, or
            // without the one that it does.
            let signature = match self.rng.one_in(6) {
                true if signed.is_some() => None,
                true => Some(vec![7; 64]),
                false => signed,
            };
            let what = match signature {
                Some(_) => "ReclaimWithSignature",
                None => "Reclaim",
            };
            return Next {
                what,
                call: Call::Reclaim { id, signature },
                amount,
                keys: None,
            };
        }
        let others = self.accounts[1 - by].address();
        let destination = match self.rng.range(0, 5) {
            0 | 1 => Some(made.entry.destination),
            2 => Some(others),
            3 if self.rng.one_in(3) => Some(PTLC_CONTRACT),
            _ => None,
        };
        let paid = destination.unwrap_or(own);
        let message = unlock_message(self.chain, made.key.kind, &id, &paid);
        let mut witness = made.key.witness(message);
        match self.rng.range(0, 11) {
            0 => witness[5] ^= 1,
            1 => witness.truncate(31),
            2 => witness = vec![7; 96 - witness.len()],
            _ => {}
        }
        let what = match destination {
            Some(_) => "ProxyUnlock",
            None => "Unlock",
        };
        Next {
            what,
            call: Call::Unlock(DecodedUnlock {
                id,
                destination,
                witness,
            }),
            amount,
            keys: None,
        }
    }

    /// Publish a random call. The node takes it exactly if the model does.
    fn call(&mut self) {
        let by = self.rng.range(0, 1) as usize;
        let now = self.client.frontier_momentum().unwrap().timestamp as i64;
        let creates = self.made.len() < 4 || self.rng.one_in(3);
        let next = match creates {
            true => self.create(now),
            false => self.use_one(by),
        };
        let Next {
            what,
            call,
            amount,
            keys,
        } = next;
        let mut data = call.data();
        if self.rng.one_in(15) {
            // The contract could read it all the same, but it is not canonical.
            data.extend([0; 32]);
        }
        let account = &self.accounts[by];
        let address = account.address();
        let token = [ZNN, QSR][self.rng.range(0, 1) as usize];
        let amount = amount_from_u128(amount);
        let taken = Call::read(&data, &amount);
        let base = full_plasma(USER_SEND, &PTLC_CONTRACT, &data);
        self.wait_until("the plasma for a call", || {
            let to = &PTLC_CONTRACT;
            let quote = self.client.plasma_quote(&address, USER_SEND, to, &data);
            let quote = quote.unwrap();
            // A block that pays too little would wait, and keep its plasma.
            quote.available >= 2 * base && quote.required_fused <= 2 * base
        });
        let position = self.client.next_position(self.chain, &address).unwrap();
        let block = Template::send(position, PTLC_CONTRACT, amount, token, data);
        let block = account.sign(block.with_fused_plasma(2 * base)).unwrap();
        let reason = self.publish(what, &block);
        assert_eq!(reason == "taken", taken.is_some(), "{call:?}: {reason}");
        if taken.is_some() && self.rng.one_in(3) && self.rival(by, position, &block) {
            return;
        }
        if let (
            Some(Call::Create {
                expiry,
                lock,
                destination,
                reclaim,
            }),
            Some((key, own)),
        ) = (taken, keys)
        {
            self.made.push(Made {
                id: block.hash(),
                entry: Entry {
                    creator: address,
                    token,
                    amount,
                    expiry,
                    lock,
                    destination,
                    reclaim,
                },
                key,
                reclaim: own,
            });
        }
    }

    /// Publish a block that moves nothing at the same `position` as `block`.
    /// Returns whether the node now has that one instead.
    fn rival(&mut self, by: usize, position: Position, block: &SignedBlock) -> bool {
        let (height, prices) = self.head();
        let account = &self.accounts[by];
        let priced = |block: &SignedBlock| {
            let mut block = Block::shown(&block.rpc_json()).unwrap();
            block.base = full_plasma(block.kind, &block.to, &block.data);
            block
        };
        let old = priced(block);
        let data = vec![7; self.rng.range(0, 300) as usize];
        let (to, base) = (account.address(), full_plasma(USER_SEND, &[0; 20], &data));
        // As much for its size, give or take one unit of plasma.
        let fused = 2 * base * block.template().fused_plasma / (2 * old.base);
        let fused = fused.saturating_add_signed(self.rng.range(-1, 1)).max(base);
        let rival = Template::send(position, to, [0; 32], ZNN, data);
        let rival = account.sign(rival.with_fused_plasma(fused)).unwrap();
        let prefers = prices.unwrap().prefers(&priced(&rival), &old);
        let reason = self.publish("a rival", &rival);
        // A momentum may have come in between, with the first one or without.
        if self.head().0 == height {
            assert_eq!(reason, prefers.err().unwrap_or("taken"));
        }
        reason == "taken"
    }

    /// Publish a block, and note what the node says.
    fn publish(&mut self, what: &str, block: &SignedBlock) -> String {
        let reason = match self.client.publish(block) {
            Ok(()) => "taken".to_owned(),
            Err(NomError::Rpc { message, .. }) => {
                let same = IN_OTHER_WORDS.iter().find(|(new, _)| *new == message);
                same.map_or(message, |(_, original)| (*original).to_owned())
            }
            Err(error) => panic!("{error}"),
        };
        println!("{what}: {reason}");
        *self.told.entry(format!("{what}: {reason}")).or_default() += 1;
        reason
    }

    fn momentums(&self, from: u64) -> Vec<Value> {
        let page = json!([from, PAGE]);
        let page = self
            .client
            .call("ledger.getDetailedMomentumsByHeight", page);
        let page: Value = serde_json::from_str(page.unwrap().unwrap().get()).unwrap();
        page["list"].as_array().unwrap().clone()
    }

    /// Wait until so many more momentums are there.
    fn wait(&self, momentums: u64) {
        let from = self.height();
        self.wait_until("momentums", || self.height() >= from + momentums);
    }

    fn wait_until(&self, what: &str, there: impl Fn() -> bool) {
        let started = Instant::now();
        while !there() {
            assert!(started.elapsed() < Duration::from_secs(600), "no {what}");
            sleep(Duration::from_secs(1));
        }
    }

    fn height(&self) -> u64 {
        self.head().0
    }

    /// The height of the newest momentum, and the prices that it names.
    fn head(&self) -> (u64, Option<Prices>) {
        let head = self.client.call("ledger.getFrontierMomentum", json!([]));
        let head: Value = serde_json::from_str(head.unwrap().unwrap().get()).unwrap();
        (head["height"].as_u64().unwrap(), prices_of(&head))
    }
}

/// The prices that a momentum names. One from before them names none.
fn prices_of(momentum: &Value) -> Option<Prices> {
    let price = |name: &str| momentum[name].as_u64().filter(|price| *price > 0);
    Some(Prices {
        fusion: price("nextFusionPrice")?,
        work: price("nextWorkPrice")?,
    })
}

/// What the model has read of the chain.
struct Replay {
    contract: Contract,
    prices: Option<Prices>,
    /// The calls that wait for the contract, with the height and the time of
    /// the momentum that has each.
    calls: VecDeque<(Block, u64, i64)>,
    /// How often a call did what, and how many prices changed.
    told: BTreeMap<String, u32>,
}

impl Replay {
    /// The contract receives the calls in the order of the chain. It pays what
    /// the model pays.
    fn receive(&mut self, shown: &Value) {
        let (call, height, time) = self.calls.pop_front().expect("a call that waits");
        let hash = encode::hex(&call.hash);
        assert_eq!(shown["fromBlockHash"], json!(hash));
        assert_eq!(shown["momentumAcknowledged"]["height"], json!(height));
        let before = self.contract.ended.len();
        let payout = self.contract.receive(&call, time);
        let paid = shown["descendantBlocks"].as_array().cloned();
        let paid = paid.unwrap_or_default();
        let paid: Vec<_> = paid
            .iter()
            .map(|block| ["toAddress", "tokenStandard", "amount"].map(|field| block[field].clone()))
            .collect();
        let pays = payout.map(|(to, token, amount)| {
            [
                json!(encode::address(&to)),
                json!(encode::token(&token)),
                json!(encode::amount(&amount)),
            ]
        });
        assert_eq!(paid, Vec::from_iter(pays), "{hash} at {height}");
        let what = match Call::read(&call.data, &call.amount).unwrap() {
            Call::Create { .. } if payout.is_some() => "a Create that failed",
            Call::Create { .. } => "a Create",
            Call::Reclaim { .. } if self.contract.ended.len() > before => "a Reclaim",
            Call::Reclaim { .. } => "a Reclaim that failed",
            Call::Unlock(_) if self.contract.ended.len() > before => "an Unlock",
            Call::Unlock(_) => "an Unlock that failed",
        };
        *self.told.entry(what.to_owned()).or_default() += 1;
    }

    fn momentum(&mut self, shown: &Value) {
        let momentum = &shown["momentum"];
        let number = |value: &Value| value.as_u64().unwrap();
        let (height, time) = (number(&momentum["height"]), number(&momentum["timestamp"]));
        let (mut fused, mut work) = (0, 0);
        for shown in shown["blocks"].as_array().into_iter().flatten() {
            let kind = number(&shown["blockType"]);
            let account = shown["address"].as_str().unwrap();
            if account == encode::address(&PTLC_CONTRACT) {
                if kind == CONTRACT_RECEIVE {
                    self.receive(shown);
                }
                continue;
            }
            // Neither those of genesis nor of the other contracts.
            if !matches!(kind, USER_SEND | USER_RECEIVE) {
                continue;
            }
            let Some(mut block) = Block::shown(shown).filter(|block| block.account[0] == 0) else {
                continue;
            };
            block.base = number(&shown["basePlasma"]);
            if block.to[0] == 0 || block.to == PTLC_CONTRACT {
                let base = full_plasma(kind, &block.to, &block.data);
                assert_eq!(block.base, base, "{}", shown["hash"]);
            }
            if let Some(prices) = self.prices {
                assert!(prices.paid_by(&block, 1_000), "{}", shown["hash"]);
                let share = prices.fused_share(&block);
                fused += share;
                work += block.base - share;
            }
            if block.to == PTLC_CONTRACT {
                let read = Call::read(&block.data, &block.amount);
                assert!(read.is_some(), "{} is in the chain", shown["hash"]);
                self.calls.push_back((block, height, time as i64));
            }
        }
        let Some(named) = prices_of(momentum) else {
            return;
        };
        if let Some(prices) = self.prices {
            assert_eq!(prices.after(fused, work, TARGET), named, "at {height}");
            let what = if prices == named { "same" } else { "new" };
            *self.told.entry(format!("{what} prices")).or_default() += 1;
        }
        self.prices = Some(named);
    }
}

/// The model says what a call of the contract does, and what the next blocks
/// have to pay, as go-zenon does.
#[test]
#[ignore = "needs a devnet"]
fn the_model_tells_a_devnet_s_chain() {
    let mut devnet = Devnet::connect(number("PTLC_REPLAY_SEED", 1));
    for call in 1..=number("PTLC_REPLAY_CALLS", 60) {
        devnet.call();
        // The accounts have plasma for some blocks at a time only.
        if call % 6 == 0 {
            devnet.wait(1);
        }
    }
    // The newest momentums could still lose their place.
    devnet.wait(6);
    let head = devnet.height() - 3;
    let mut replay = Replay {
        contract: Contract {
            chain: devnet.chain,
            ..Contract::default()
        },
        prices: None,
        calls: VecDeque::new(),
        told: BTreeMap::new(),
    };
    let mut next = 1;
    while next <= head {
        for momentum in devnet.momentums(next) {
            assert_eq!(momentum["momentum"]["height"], json!(next));
            if next <= head {
                replay.momentum(&momentum);
            }
            next += 1;
        }
    }
    // The node still has the entries that the model has, and no other.
    let receives = &replay.contract;
    let open: HashMap<Hash, Address> = receives
        .entries
        .iter()
        .map(|(id, entry)| (*id, entry.creator))
        .collect();
    for id in receives.entries.keys().chain(receives.ended.keys()) {
        let shown = devnet.client.ptlc_entry(id).unwrap();
        let creator = shown.map(|entry| entry.creator);
        assert_eq!(creator, open.get(id).copied(), "{}", encode::hex(id));
    }
    for (what, times) in devnet.told.iter().chain(&replay.told) {
        println!("{times:6} {what}");
    }
    println!("{head} momentums");
}
