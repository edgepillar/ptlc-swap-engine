//! A party that starts, or goes on, while one of its nodes is down.

use std::net::TcpListener;

use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
    absolute::LockTime,
    consensus::{encode::deserialize_hex, serialize},
    hashes::Hash as _,
    transaction::Version,
};

use super::{damaged::Damage, *};
use crate::{
    nom::{abi, amount_from_u128},
    peer::envelope::Envelope,
    runtime::{
        ChainWatch, Placement, keystore::BitcoinOutput, mailbox::Transport, nodes::Nodes,
        tcp::TcpTransport,
    },
    session::{
        Action, EntryView, Event, Watch,
        agreement::BitcoinAgreement,
        message::Body,
        tests::bitcoin_swap::{bitcoin_agreement, signet_agreement},
        v1b,
    },
};

/// Both sides of a v1b session between a fake NoM node and a fake Bitcoin
/// node. Every party started here uses the same two nodes.
pub(super) struct Swap {
    pub(super) agreement: BitcoinAgreement,
    pub(super) folders: [std::path::PathBuf; 2],
    mail: std::path::PathBuf,
    pub(super) cookie: std::path::PathBuf,
    pub(super) node: Arc<Mutex<Node>>,
    url: String,
    answers: Arc<Mutex<HashMap<&'static str, Value>>>,
    /// What happens to the Bitcoin node's answers on their way.
    pub(super) bitcoin_damage: Arc<Mutex<Option<Damage>>>,
    pub(super) bitcoin_url: String,
    pub(super) funding: Vec<u8>,
    pub(super) txid: [u8; 32],
}

impl Swap {
    /// Nothing is journaled yet, and both nodes pass every check.
    pub(super) fn new(mut agreement: BitcoinAgreement) -> Self {
        let folders = [directory(), directory()];
        let network = agreement.bitcoin.network;
        let card = |role: Role, seed, key| {
            let output = Some(BitcoinOutput { network, key });
            Keystore::generate(&folders[role as usize], role, &[seed; 32], output)
                .unwrap()
                .card()
        };
        let alice = card(Role::Alice, 0x11, agreement.bitcoin.alice_output_key);
        let bob = card(Role::Bob, 0x22, agreement.bitcoin.bob_output_key);
        agreement.chain_id = 69;
        agreement.genesis = GENESIS;
        agreement.adaptor = alice.adaptor.unwrap();
        agreement.alice.identity = alice.identity;
        agreement.alice.account = alice.account;
        agreement.bitcoin.alice_key = alice.bitcoin_key;
        agreement.bob.identity = bob.identity;
        agreement.bob.account = bob.account;
        agreement.bitcoin.bob_key = bob.bitcoin_key;
        let terms = Terms::V1b(agreement.clone());
        terms.validate().unwrap();
        for role in [Role::Alice, Role::Bob] {
            SessionJournal::create(&folders[role as usize], role, terms.clone()).unwrap();
        }

        let script = agreement.contract().commitment().script_pubkey();
        let funding = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(bitcoin::Txid::from_byte_array([0x99; 32]), 3),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::from_slice(&[[0x01; 64]]),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(agreement.bitcoin.amount_sat),
                script_pubkey: ScriptBuf::from_bytes(script.to_vec()),
            }],
        };
        let node = Arc::new(Mutex::new(Node::default()));
        let answers = Arc::new(Mutex::new(HashMap::from([
            (
                "getblockhash",
                json!(encode::hex(&agreement.bitcoin.genesis)),
            ),
            ("getnetworkinfo", json!({"version": MIN_VERSION})),
            // The default of such a release: 1 sat/vB.
            (
                "getmempoolinfo",
                json!({"minrelaytxfee": 0.00001, "mempoolminfee": 0.00001}),
            ),
            ("getrawchangeaddress", json!(core::p2tr_address(&agreement))),
            // A wallet that is not encrypted.
            ("getwalletinfo", json!({"walletname": "test"})),
            ("lockunspent", json!(true)),
            // It has paid nobody yet.
            ("listtransactions", json!([])),
            // Nothing took the place of the wallet's funding.
            (
                "gettransaction",
                json!({"hex": "00", "walletconflicts": []}),
            ),
            // No block has the output unspent.
            ("gettxout", Value::Null),
            // Whatever is in the mempool came with the newest block, which is
            // far before any locktime.
            ("getmempoolentry", json!({"time": 1_000, "height": 200})),
            (
                "getblockheader",
                json!({"confirmations": 1, "height": 200, "time": 1_000}),
            ),
            ("sendrawtransaction", json!("00".repeat(32))),
            // Nothing in the mempool spends the claim or the refund.
            ("gettxspendingprevout", json!([{}])),
            ("getbestblockhash", json!("cd".repeat(32))),
            // Found in no block of the active chain, and not in the mempool.
            (
                "getrawtransaction",
                json!({"confirmations": 0, "blockhash": "ab".repeat(32)}),
            ),
        ])));
        let bitcoin_damage = Arc::default();
        let swap = Self {
            folders,
            mail: directory(),
            cookie: directory().join(".cookie"),
            url: serve(node.clone()),
            node,
            bitcoin_url: bitcoin_node(answers.clone(), Arc::clone(&bitcoin_damage)),
            answers,
            bitcoin_damage,
            txid: funding.compute_txid().to_byte_array(),
            funding: serialize(&funding),
            agreement,
        };
        swap.write_cookie();
        swap.index(true);
        swap.chain(1_000, false);
        swap
    }

    fn write_cookie(&self) {
        use std::{fs::OpenOptions, os::unix::fs::OpenOptionsExt};

        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&self.cookie)
            .unwrap()
            .write_all(b"__cookie__:node")
            .unwrap();
    }

    /// Stop both nodes and remove the folders.
    pub(super) fn end(self) {
        for url in [&self.url, &self.bitcoin_url] {
            simulated::stop(url);
        }
        let cookie = self.cookie.parent().unwrap();
        let [alice, bob] = &self.folders;
        for folder in [alice, bob, &self.mail, cookie] {
            std::fs::remove_dir_all(folder).unwrap();
        }
    }

    /// The folder in which the parties leave each other's messages.
    pub(super) fn mail(&self) -> &std::path::Path {
        &self.mail
    }

    /// Start `role` with a local clock that agrees with the NoM node's.
    pub(super) fn start(&self, role: Role) -> Result<Runtime<Mailbox>, RuntimeError> {
        let now = self.node.lock().unwrap().now as i64;
        self.start_at(role, now)
    }

    /// Start `role` when its local clock reads `now`.
    pub(super) fn start_at(&self, role: Role, now: i64) -> Result<Runtime<Mailbox>, RuntimeError> {
        let folder = &self.folders[role as usize];
        let mut runtime = Runtime::new(
            SessionJournal::open(folder).unwrap(),
            Keystore::open(folder).unwrap(),
            self.nom(),
            Some(self.bitcoin()),
            Mailbox::open(&self.mail, role).unwrap(),
            now,
        )?;
        // This node has no peers to hand a trial to.
        runtime.way.assumed = true;
        Ok(runtime)
    }

    pub(super) fn nom(&self) -> NomClient {
        NomClient::new(&self.url, Limits::default()).unwrap()
    }

    pub(super) fn bitcoin(&self) -> BitcoinClient {
        BitcoinClient::new(&self.bitcoin_url, &self.cookie, Some("alice")).unwrap()
    }

    fn nom_down(&self, down: bool) {
        self.node.lock().unwrap().down = down;
    }

    /// Which calls the Bitcoin node refuses: `all`, some methods, or none.
    pub(super) fn bitcoin_fails(&self, calls: Option<&str>) {
        self.answer("failing", json!(calls));
    }

    pub(super) fn answer(&self, method: &'static str, value: Value) {
        self.answers.lock().unwrap().insert(method, value);
    }

    fn index(&self, synced: bool) {
        self.answer(
            "getindexinfo",
            json!({"txindex": {"synced": synced, "best_block_height": 200}}),
        );
    }

    /// The chain's median time past, and whether the node says it is still
    /// downloading the chain.
    pub(super) fn chain(&self, median_time: u32, syncing: bool) {
        self.answer(
            "getblockchaininfo",
            json!({"chain": self.agreement.bitcoin.network.chain(), "blocks": 200,
                   "bestblockhash": "cd".repeat(32), "mediantime": median_time,
                   "initialblockdownload": syncing}),
        );
    }

    pub(super) fn journal(&self, role: Role, at: i64, events: impl IntoIterator<Item = Event>) {
        let mut journal = SessionJournal::open(&self.folders[role as usize]).unwrap();
        for event in events {
            assert!(journal.record(&event, at).unwrap(), "{event:?}");
        }
    }

    /// The transaction last broadcast to the Bitcoin node.
    pub(super) fn broadcast(&self) -> Option<Transaction> {
        let answers = self.answers.lock().unwrap();
        let sent = answers.get("sent")?;
        Some(deserialize_hex(sent.as_str().unwrap()).unwrap())
    }

    /// The transactions of the last package, in hex.
    pub(super) fn last_package(&self) -> Vec<String> {
        let answers = self.answers.lock().unwrap();
        serde_json::from_value(answers["package"].clone()).unwrap()
    }

    /// Whether the last broadcast spends the funding, and its locktime: the
    /// refund has the agreement's, the claim none.
    pub(super) fn spend_sent(&self) -> Option<u32> {
        let sent = self.broadcast()?;
        (sent.input[0].previous_output.txid.to_byte_array() == self.txid)
            .then(|| sent.lock_time.to_consensus_u32())
    }

    /// The sends to the PTLC contract that the NoM node holds.
    pub(super) fn contract_sends(&self) -> usize {
        let node = self.node.lock().unwrap();
        node.blocks
            .values()
            .chain(&node.published)
            .filter(|block| {
                block["blockType"] == 2 && block["toAddress"] == encode::address(&PTLC_CONTRACT)
            })
            .count()
    }

    /// Alice journaled her funding, and stopped before she broadcast it.
    /// Returns when.
    pub(super) fn alice_funds(&self) -> i64 {
        let at = self.agreement.alice_fund_deadline() - 300;
        self.node.lock().unwrap().now = at as u64;
        self.journal(
            Role::Alice,
            at,
            [
                Event::Sent {
                    body: Body::Offer {
                        agreement: Box::new(Terms::V1b(self.agreement.clone())),
                    },
                },
                Event::Received {
                    body: Body::Accept {},
                },
                Event::Prepared {
                    intent: Intent::FundBitcoin,
                    hash: self.txid,
                    signed: self.funding.clone(),
                },
            ],
        );
        at
    }

    /// The chain holds the funding, unspent, and is past the refund's
    /// locktime. Returns a time after it.
    pub(super) fn open_refund(&self) -> i64 {
        self.chain(self.agreement.bitcoin.locktime + 10, false);
        self.answer("only transaction", json!(crate::btc::txid_text(&self.txid)));
        self.answer(
            "getrawtransaction",
            json!({"confirmations": 5, "blockhash": "ab".repeat(32)}),
        );
        self.answer("getblockheader", json!({"confirmations": 5, "height": 196}));
        self.answer("gettxout", json!({"value": 0.001, "confirmations": 5}));
        i64::from(self.agreement.bitcoin.locktime) + 100
    }

    /// Bob, once he may lock his funds: he knows Alice's funding, and it is
    /// deep enough.
    pub(super) fn bob_may_create(&self, at: i64) -> Runtime<Mailbox> {
        self.node.lock().unwrap().now = at as u64;
        let alice = Keystore::open(&self.folders[Role::Alice as usize]).unwrap();
        let (vout, template, pre_signature) =
            v1b::pre_sign_claim(&self.agreement, &self.funding, alice.bitcoin(), &[0xaa; 32])
                .unwrap();
        let mut bob = self.start(Role::Bob).unwrap();
        for event in [
            Event::Sent {
                body: Body::Accept {},
            },
            Event::Received {
                body: Body::BtcFunded {
                    funding: self.funding.clone(),
                    vout,
                    template,
                    pre_signature,
                },
            },
            Event::Funding {
                txid: self.txid,
                vout,
                confirmations: 2,
                spent: false,
                spend: None,
            },
        ] {
            assert!(bob.record(event, at).unwrap());
        }
        bob
    }

    /// Bob journaled his Create, and stopped before he published it.
    /// Returns its hash, the entry's id.
    pub(super) fn bob_creates(&self, at: i64) -> [u8; 32] {
        let mut bob = self.bob_may_create(at);
        let create = Publish::Create { leg: LegId::Short };
        let (block, signed) = bob.build_block(create).unwrap();
        let hash = block.hash();
        let intent = Intent::CreateShort;
        assert!(
            bob.record(
                Event::Prepared {
                    intent,
                    hash,
                    signed
                },
                at
            )
            .unwrap()
        );
        assert_eq!(self.contract_sends(), 0);
        hash
    }

    /// Bob's entry `id` is live at `now`, on the chain and in his journal.
    pub(super) fn entry_is_live(&self, id: [u8; 32], at: i64, now: i64) {
        let confirmed = Event::Confirmed {
            intent: Intent::CreateShort,
            momentum_timestamp: at,
        };
        let told = Event::Sent {
            body: Body::NomFunded { entry_id: id },
        };
        self.journal(Role::Bob, at, [confirmed]);
        self.bob_has_seen_entry(id, at);
        self.journal(Role::Bob, at, [told]);
        self.entry_exists(id, now);
    }

    /// His journal has his entry `id` as live.
    pub(super) fn bob_has_seen_entry(&self, id: [u8; 32], at: i64) {
        let entry = EntryView {
            id,
            creator: self.agreement.bob.account,
            token: self.agreement.nom.token,
            amount: amount_from_u128(self.agreement.nom.amount),
            expiration_time: self.agreement.nom.expiry,
            point_type: 2,
            point_lock: self.agreement.adaptor.to_vec(),
            destination: self.agreement.alice.account,
        };
        let seen = Event::Entry {
            leg: LegId::Short,
            id,
            entry: Some(entry),
        };
        self.journal(Role::Bob, at, [seen]);
    }

    /// The chain holds Bob's entry `id` at `now`.
    pub(super) fn entry_exists(&self, id: [u8; 32], now: i64) {
        let id = encode::hex(&id);
        self.node.lock().unwrap().entries.insert(
            id.clone(),
            json!({"id": id, "timeLocked": encode::address(&self.agreement.bob.account),
                "tokenStandard": encode::token(&self.agreement.nom.token),
                "amount": self.agreement.nom.amount.to_string(),
                "expirationTime": self.agreement.nom.expiry, "pointType": 2,
                "pointLock": STANDARD.encode(self.agreement.adaptor),
                "destination": encode::address(&self.agreement.alice.account)}),
        );
        self.confirm(&id, now);
    }

    /// Whether a message to Alice names the entry `id`.
    pub(super) fn alice_told(&self, id: [u8; 32]) -> bool {
        let id = encode::hex(&id);
        std::fs::read_dir(self.mail.join("to-alice"))
            .unwrap()
            .any(|file| {
                std::fs::read_to_string(file.unwrap().path())
                    .unwrap()
                    .contains(&id)
            })
    }

    /// Alice's Offer is accepted, and her wallet can fund it.
    pub(super) fn alice_may_fund(&self, at: i64) {
        self.node.lock().unwrap().now = at as u64;
        self.journal(
            Role::Alice,
            at,
            [
                Event::Sent {
                    body: Body::Offer {
                        agreement: Box::new(Terms::V1b(self.agreement.clone())),
                    },
                },
                Event::Received {
                    body: Body::Accept {},
                },
            ],
        );
        self.answer("createrawtransaction", json!("00"));
        self.answer("fundrawtransaction", json!({"hex": "00"}));
        self.answer(
            "signrawtransactionwithwallet",
            json!({"complete": true, "hex": encode::hex(&self.funding)}),
        );
    }

    /// Bob learned `t` from Alice's Unlock of his entry `id`.
    pub(super) fn bob_learns_t(&self, id: [u8; 32], at: i64) {
        let alice = Keystore::open(&self.folders[Role::Alice as usize]).unwrap();
        let scalar = alice.adaptor_scalar().unwrap();
        let data = abi::unlock(&id, abi::PointType::Secp256k1Point, &*scalar).unwrap();
        self.journal(
            Role::Bob,
            at,
            [Event::UnlockSend {
                leg: LegId::Short,
                hash: [0x55; 32],
                sender: self.agreement.alice.account,
                amount: [0; 32],
                data,
                confirmed_at: Some(at),
            }],
        );
    }

    /// Bob's send `hash` to the contract is confirmed at `now`.
    fn confirm(&self, hash: &str, now: i64) {
        let mut node = self.node.lock().unwrap();
        node.now = now as u64;
        let detail = node.detail();
        node.blocks.insert(
            hash.to_owned(),
            json!({"hash": hash, "height": 1, "blockType": 2,
                "address": encode::address(&self.agreement.bob.account),
                "toAddress": encode::address(&PTLC_CONTRACT),
                "amount": "1", "confirmationDetail": detail,
                "pairedAccountBlock": {"height": 5, "descendantBlocks": []}}),
        );
    }

    /// A time at which Bob may still fund his leg.
    pub(super) fn early(&self) -> i64 {
        self.agreement.bob_fund_deadline() - 300
    }

    /// A time at which Bob may reclaim his leg.
    pub(super) fn late(&self) -> i64 {
        self.agreement.reclaim_from() + 60
    }
}

pub(super) fn noted<T: Transport>(runtime: &mut Runtime<T>, text: &str) -> bool {
    let notes = runtime.take_notes();
    notes.iter().any(|note| note.contains(text))
}

/// A signet node still downloading the chain stops a party that has
/// journaled no send. Once it has, its funds may be locked, and a refused
/// start would keep back its refund: it starts, with a note. Regtest reads
/// as syncing whenever no recent block was mined.
#[test]
fn a_syncing_node_stops_only_a_party_with_nothing_at_stake() {
    let regtest = Swap::new(bitcoin_agreement());
    regtest.chain(1_000, true);
    assert!(regtest.start(Role::Alice).unwrap().take_notes().is_empty());

    let signet = Swap::new(signet_agreement());
    signet.chain(1_000, true);
    assert!(matches!(
        signet.start(Role::Alice),
        Err(RuntimeError::BitcoinSyncing)
    ));
    signet.alice_funds();
    let notes = signet.start(Role::Alice).unwrap().take_notes();
    assert!(
        matches!(notes.as_slice(), [note] if note.contains("still downloading")),
        "{notes:?}"
    );
}

/// Alice restarts while her NoM node does not answer. With nothing
/// journaled she waits for it. Once her funding is journaled she starts,
/// and her refund goes out: it needs only the Bitcoin node. The NoM node is
/// checked again each round, and used once it passes.
#[test]
fn a_refund_goes_out_while_the_nom_node_is_down() {
    // A transaction index that is not ready does not keep it back either.
    let swap = Swap::new(bitcoin_agreement());
    swap.alice_funds();
    let late = swap.open_refund();
    swap.index(false);
    let mut alice = swap.start(Role::Alice).unwrap();
    assert!(matches!(alice.round(late), Err(RuntimeError::BitcoinIndex)));
    assert_eq!(swap.spend_sent(), Some(swap.agreement.bitcoin.locktime));

    let swap = Swap::new(bitcoin_agreement());
    swap.nom_down(true);
    assert!(matches!(
        swap.start(Role::Alice),
        Err(RuntimeError::Chain(_))
    ));

    swap.alice_funds();
    let late = swap.open_refund();
    let mut alice = swap.start(Role::Alice).unwrap();
    assert!(noted(&mut alice, "starting although a node is not ready"));
    assert!(matches!(alice.round(late), Err(RuntimeError::Chain(_))));
    assert_eq!(swap.spend_sent(), Some(swap.agreement.bitcoin.locktime));

    swap.nom_down(false);
    let _ = alice.round(late + 1);
    assert!(alice.round(late + 2).is_ok());
}

/// A node on another chain is a setup error, not an outage: it stops a
/// party with funds locked too, in a round and at a start. An outage of the
/// other node does not hide it.
#[test]
fn a_node_on_a_wrong_chain_stops_every_party() {
    let swap = Swap::new(bitcoin_agreement());
    swap.alice_funds();
    let late = swap.open_refund();
    swap.nom_down(true);
    let mut alice = swap.start(Role::Alice).unwrap();
    swap.nom_down(false);
    swap.node.lock().unwrap().chain = Some(70);
    assert!(matches!(alice.round(late), Err(RuntimeError::Network)));
    drop(alice);
    assert!(matches!(
        swap.start(Role::Alice),
        Err(RuntimeError::Network)
    ));

    swap.nom_down(true);
    swap.answer("getblockhash", json!(encode::hex(&[0x10; 32])));
    assert!(matches!(
        swap.start(Role::Alice),
        Err(RuntimeError::Network)
    ));
}

/// Bob knows `t`, and his claim has a deadline. It goes out while his NoM
/// node is down, and while his Bitcoin node still builds its transaction
/// index, which a broadcast does not need.
#[test]
fn a_claim_waits_neither_for_the_nom_node_nor_for_the_index() {
    for nom_down in [true, false] {
        let swap = Swap::new(bitcoin_agreement());
        let at = swap.early();
        let id = swap.bob_creates(at);
        swap.entry_is_live(id, at + 1, at + 1);
        swap.bob_learns_t(id, at + 2);
        swap.nom_down(nom_down);
        swap.index(nom_down);
        let mut bob = swap.start(Role::Bob).unwrap();
        assert!(bob.round(at + 3).is_err());
        assert_eq!(swap.spend_sent(), Some(0), "{:?}", bob.take_notes());
    }
}

/// Bob's entry has expired, and his Bitcoin node is down: his Reclaim needs
/// only the NoM node. A node that has stopped also leaves no cookie file.
#[test]
fn a_reclaim_goes_out_while_the_bitcoin_node_is_down() {
    for cookie in [true, false] {
        let swap = Swap::new(bitcoin_agreement());
        let (at, late) = (swap.early(), swap.late());
        let id = swap.bob_creates(at);
        swap.entry_is_live(id, at + 1, late);
        swap.bitcoin_fails(Some("all"));
        if !cookie {
            std::fs::remove_file(&swap.cookie).unwrap();
        }
        let before = swap.contract_sends();
        let mut bob = swap.start(Role::Bob).unwrap();
        assert!(matches!(bob.round(late), Err(RuntimeError::Bitcoin(_))));
        assert_eq!(swap.contract_sends(), before + 1, "{:?}", bob.take_notes());
    }
}

/// Bob's Create may be journaled and never published. While his Bitcoin
/// node is down it stays here: Alice could unlock the entry and Bob could
/// not claim. He signs no replacement either. The same holds while a signet
/// node is still downloading the chain, and when the node goes down in a
/// running process.
#[test]
fn a_journaled_create_waits_for_the_bitcoin_node() {
    for agreement in [bitcoin_agreement(), signet_agreement()] {
        let swap = Swap::new(agreement);
        let at = swap.early();
        let id = encode::hex(&swap.bob_creates(at));

        // The NoM node would refuse the block, so that Bob would replace it.
        {
            let mut node = swap.node.lock().unwrap();
            node.pool_only = true;
            node.evicted.push(id);
        }
        swap.bitcoin_fails(Some("all"));
        let mut bob = swap.start(Role::Bob).unwrap();
        for second in 1..=6 {
            swap.node.lock().unwrap().momentum += 1;
            assert!(bob.round(at + second).is_err());
            assert!(noted(&mut bob, "holding CreateShort"));
        }
        assert_eq!(swap.node.lock().unwrap().refused, 0);
        {
            let mut node = swap.node.lock().unwrap();
            node.pool_only = false;
            node.evicted.clear();
        }

        // The signet node is back, but does not know the newest blocks.
        if !swap.agreement.bitcoin.network.is_regtest() {
            swap.chain(1_000, true);
            swap.bitcoin_fails(None);
            let _ = bob.round(at + 7);
            let _ = bob.take_notes();
            let _ = bob.round(at + 8);
            assert!(noted(&mut bob, "holding CreateShort"));
        }
        drop(bob);

        // The node passes its checks and goes down again.
        swap.chain(1_000, false);
        swap.bitcoin_fails(None);
        let mut bob = swap.start(Role::Bob).unwrap();
        swap.bitcoin_fails(Some("all"));
        let _ = bob.round(at + 9);
        assert!(noted(&mut bob, "holding CreateShort"));
        assert_eq!(swap.contract_sends(), 0);

        swap.bitcoin_fails(None);
        let _ = bob.round(at + 10);
        assert_eq!(swap.contract_sends(), 1, "{:?}", bob.take_notes());
    }
}

/// Once the entry has expired, the contract refuses a Create and pays it
/// back. So the Create that never left goes out then, as a new block, whatever
/// the Bitcoin node does, and ends the leg.
#[test]
fn an_expired_create_commits_nothing_and_goes_out() {
    let swap = Swap::new(bitcoin_agreement());
    swap.bob_creates(swap.early());
    let late = swap.agreement.nom.expiry;
    swap.bitcoin_fails(Some("all"));
    let mut bob = swap.start(Role::Bob).unwrap();
    swap.node.lock().unwrap().now = late as u64 - 1;
    let _ = bob.round(late - 1);
    assert_eq!(swap.contract_sends(), 0);
    {
        let mut node = swap.node.lock().unwrap();
        node.now = late as u64;
        node.momentum += 1;
    }
    let _ = bob.round(late);
    assert_eq!(swap.contract_sends(), 1, "{:?}", bob.take_notes());
}

/// Bob's entry is live, and his Bitcoin node is down. He does not tell Alice
/// of it: she would unlock, and he could not claim. That holds for a message
/// he has journaled, too, at a start and each time it would go out again.
#[test]
fn bob_does_not_invite_an_unlock_while_the_bitcoin_node_is_down() {
    for journaled in [false, true] {
        let swap = Swap::new(bitcoin_agreement());
        let at = swap.early();
        let id = swap.bob_creates(at);
        if journaled {
            swap.entry_is_live(id, at + 1, at + 1);
        } else {
            let intent = Intent::CreateShort;
            swap.journal(
                Role::Bob,
                at + 1,
                [Event::Confirmed {
                    intent,
                    momentum_timestamp: at + 1,
                }],
            );
            swap.entry_exists(id, at + 1);
        }
        swap.bitcoin_fails(Some("all"));
        let mut bob = swap.start(Role::Bob).unwrap();
        for second in [2, 63, 124] {
            swap.node.lock().unwrap().now = (at + second) as u64;
            let _ = bob.round(at + second);
            assert!(
                noted(&mut bob, "holding the message about our entry")
                    || (journaled && second == 2)
            );
            assert!(!swap.alice_told(id));
        }

        swap.bitcoin_fails(None);
        for second in [125, 186] {
            swap.node.lock().unwrap().now = (at + second) as u64;
            let _ = bob.round(at + second);
        }
        assert!(swap.alice_told(id), "{:?}", bob.take_notes());
    }
}

/// A v1a swap once Bob's entry `id` is live, before he tells Alice of it.
pub(super) struct V1a {
    pub(super) node: Arc<Mutex<Node>>,
    pub(super) url: String,
    pub(super) alice: Runtime<Mailbox>,
    pub(super) bob: Runtime<Mailbox>,
    pub(super) agreement: Agreement,
    pub(super) id: [u8; 32],
    pub(super) at: i64,
}

impl V1a {
    pub(super) fn entry_is_live() -> Self {
        let at = now();
        let node = Arc::new(Mutex::new(Node {
            now: at as u64,
            ..Node::default()
        }));
        let url = serve(node.clone());
        let (mut alice, mut bob) = parties(&node, &url, 1);
        let Terms::V1a(agreement) = alice.terms.clone() else {
            unreachable!()
        };
        for _ in 0..20 {
            let _ = alice.round(at);
            let _ = bob.round(at);
            if !bob.journal.prepared_sends().is_empty() {
                break;
            }
        }
        let id = bob.journal.prepared_sends()[0].hash;
        let lock = crate::session::lock::lock(&agreement, LegId::Short).unwrap();
        let entry = EntryView {
            id,
            creator: agreement.bob.account,
            token: TOKEN,
            amount: amount_from_u128(agreement.short.amount),
            expiration_time: agreement.short.expiry,
            point_type: 1,
            point_lock: lock.to_vec(),
            destination: agreement.alice.account,
        };
        let live = Event::Entry {
            leg: LegId::Short,
            id,
            entry: Some(entry),
        };
        assert!(bob.journal.record(&live, at).unwrap());
        node.lock().unwrap().entries.insert(
            encode::hex(&id),
            json!({"id": encode::hex(&id), "timeLocked": encode::address(&agreement.bob.account),
                   "tokenStandard": encode::token(&TOKEN), "amount": agreement.short.amount.to_string(),
                   "expirationTime": agreement.short.expiry, "pointType": 1,
                   "pointLock": STANDARD.encode(lock),
                   "destination": encode::address(&agreement.alice.account)}),
        );
        Self {
            node,
            url,
            alice,
            bob,
            agreement,
            id,
            at,
        }
    }
}

/// The same in v1a, where Bob needs his NoM node both to read `t` and to
/// unlock the long leg, and where Alice cannot unlock without the
/// pre-signature in his message.
#[test]
fn bob_does_not_invite_a_v1a_unlock_while_the_nom_node_is_down() {
    for journaled in [false, true] {
        let V1a {
            node,
            url,
            mut bob,
            at,
            ..
        } = V1a::entry_is_live();
        let folder = bob.journal.directory().to_path_buf();
        if journaled {
            let _ = bob.round(at);
            assert!(noted(&mut bob, "sent ShortFunded"));
        }
        drop(bob);

        // The message has not reached Alice: her mailbox is empty.
        let mail = directory();
        let told = || {
            std::fs::read_dir(mail.join("to-alice"))
                .unwrap()
                .any(|file| {
                    std::fs::read_to_string(file.unwrap().path())
                        .unwrap()
                        .contains("short_funded")
                })
        };
        node.lock().unwrap().down = true;
        let mut bob = Runtime::new(
            SessionJournal::open(&folder).unwrap(),
            Keystore::open(&folder).unwrap(),
            NomClient::new(&url, Limits::default()).unwrap(),
            None,
            Mailbox::open(&mail, Role::Bob).unwrap(),
            at,
        )
        .unwrap();
        for second in [1, 62, 123] {
            let _ = bob.round(at + second);
            assert!(
                noted(&mut bob, "holding the message about our entry")
                    || (journaled && second == 1)
            );
            assert!(!told());
        }

        node.lock().unwrap().down = false;
        for second in [124, 185] {
            node.lock().unwrap().now = (at + second) as u64;
            let _ = bob.round(at + second);
        }
        assert!(told(), "{:?}", bob.take_notes());
    }
}

/// Alice is away when Bob tells her of his entry, and then his node goes down.
/// The message waits in the transport, and does not go out from there either
/// until the node answers. It does not matter who of them connects to whom, and
/// Bob waits for no message of hers by then.
#[test]
fn a_message_that_waits_for_the_peer_waits_for_the_node_too() {
    for she_calls in [false, true] {
        let V1a {
            node,
            url,
            alice,
            bob,
            agreement,
            at,
            ..
        } = V1a::entry_is_live();
        let folder = bob.journal.directory().to_path_buf();
        drop(bob);
        let listen = |address: &str| {
            let listener = TcpListener::bind(address).unwrap();
            let address = listener.local_addr().unwrap().to_string();
            (Some(listener), address)
        };
        let (his_port, his) = listen("127.0.0.1:0");
        let (_, hers) = listen("127.0.0.1:0");
        let keys = Keystore::open(&folder).unwrap();
        let line = keys.line(agreement.alice.identity);
        let to_her = (!she_calls).then_some(hers.as_str());
        let transport = TcpTransport::new(his_port, to_her, line).unwrap();
        let mut bob = Runtime::new(
            SessionJournal::open(&folder).unwrap(),
            keys,
            NomClient::new(&url, Limits::default()).unwrap(),
            None,
            transport.retry_after(Duration::ZERO),
            at,
        )
        .unwrap();
        let _ = bob.round(at);
        assert!(noted(&mut bob, "sent ShortFunded"));
        let actions = bob.session().actions();
        assert!(!actions.contains(&Action::Watch(Watch::Peer)));

        node.lock().unwrap().down = true;
        let line = alice.keys.line(agreement.bob.identity);
        let mut alice = match she_calls {
            true => TcpTransport::new(None, Some(&his), line).unwrap(),
            false => TcpTransport::new(listen(&hers).0, None, line).unwrap(),
        };
        let invites = |came: &[Envelope]| {
            came.iter()
                .any(|envelope| matches!(envelope.body, Body::ShortFunded { .. }))
        };
        // The transports have threads of their own, which a busy machine keeps waiting.
        let soon = || (0..100).map(|_| std::thread::sleep(Duration::from_millis(50)));
        // Not even as he looks for a message of hers, which he does not do by then.
        assert_eq!(alice.receive().unwrap(), []);
        std::thread::sleep(Duration::from_millis(50));
        bob.receive_messages(at + 1).unwrap();
        let mut came = soon().map(|()| alice.receive().unwrap());
        let came = came.find(|came| !came.is_empty()).expect("nothing came");
        assert!(!invites(&came), "{came:?}");
        // She says that she has the rest.
        let has_all = soon().any(|()| {
            let _ = bob.round(at + 2);
            std::thread::sleep(Duration::from_millis(50));
            alice.receive().unwrap().is_empty()
        });
        assert!(has_all);

        let mut told = |bob: &mut Runtime<TcpTransport>, second, invited: bool| {
            node.lock().unwrap().now = (at + second) as u64;
            let mut came = alice.receive().unwrap();
            for later in [0, 1] {
                std::thread::sleep(Duration::from_millis(50));
                let _ = bob.round(at + second + later);
                std::thread::sleep(Duration::from_millis(50));
                came.extend(alice.receive().unwrap());
            }
            let all_came = |came: &[Envelope]| !came.is_empty() && (invites(came) || !invited);
            let _ = all_came(&came)
                || soon().any(|()| {
                    came.extend(alice.receive().unwrap());
                    all_came(&came)
                });
            assert!(!came.is_empty(), "{:?}", bob.take_notes());
            assert_eq!(invites(&came), invited, "{second}: {came:?}");
        };
        told(&mut bob, 61, false);
        assert!(noted(&mut bob, "down. She may have it from an earlier try"));
        told(&mut bob, 122, false);
        // It goes out at once then, not only with those that go out each minute.
        node.lock().unwrap().down = false;
        told(&mut bob, 124, true);

        // She has it now, and may unlock. If his node goes away again, there is
        // nothing to hold.
        node.lock().unwrap().down = true;
        let _ = bob.take_notes();
        for second in [126, 128, 190] {
            let _ = bob.round(at + second);
        }
        assert!(!noted(&mut bob, "holding the message"));
    }
}

/// A mailbox whose first messages cannot be written.
struct Stumbling {
    mailbox: Mailbox,
    fails: usize,
}

impl Transport for Stumbling {
    fn send(&mut self, envelope: &Envelope) -> std::io::Result<()> {
        if self.fails > 0 {
            self.fails -= 1;
            return Err(std::io::ErrorKind::StorageFull.into());
        }
        self.mailbox.send(envelope)
    }

    fn receive(&mut self) -> std::io::Result<Vec<Envelope>> {
        self.mailbox.receive()
    }
}

/// Bob starts again after he has journaled the message about his entry, and
/// cannot write a message for a moment, be it that one or one before it. It goes
/// out in the next round, and not only a minute later.
#[test]
fn a_message_that_could_not_be_written_goes_out_in_the_next_round() {
    for fails in [1, 2] {
        let V1a {
            url, mut bob, at, ..
        } = V1a::entry_is_live();
        let folder = bob.journal.directory().to_path_buf();
        let _ = bob.round(at);
        assert!(noted(&mut bob, "sent ShortFunded"));
        assert_eq!(bob.journal.sent().len(), 2);
        drop(bob);

        let mail = directory();
        let mailbox = |role| Mailbox::open(&mail, role).unwrap();
        // The second failure is that of the message itself.
        let (mut alice, stumbling) = (
            mailbox(Role::Alice),
            Stumbling {
                mailbox: mailbox(Role::Bob),
                fails,
            },
        );
        let mut bob = Runtime::new(
            SessionJournal::open(&folder).unwrap(),
            Keystore::open(&folder).unwrap(),
            NomClient::new(&url, Limits::default()).unwrap(),
            None,
            stumbling,
            at,
        )
        .unwrap();
        assert!(noted(&mut bob, "could not deliver a message"));
        for second in 1..=fails as i64 {
            let _ = bob.round(at + second);
        }
        let came = alice.receive().unwrap();
        assert!(
            came.iter()
                .any(|envelope| matches!(envelope.body, Body::ShortFunded { .. })),
            "{fails}: {:?}",
            bob.take_notes()
        );
    }
}

/// Alice's funding, too, may be journaled and never broadcast. While her
/// NoM node is down she keeps it, also when she finds that her Bitcoin node
/// does not know it. A funding that was deep before is restored at once:
/// Bob may have locked his side for it.
#[test]
fn a_journaled_funding_waits_for_the_nom_node() {
    // The same holds when the node goes down after it passed its checks,
    // for a journaled funding and for a new one.
    for journaled in [true, false] {
        let swap = Swap::new(bitcoin_agreement());
        let at = swap.agreement.alice_fund_deadline() - 300;
        if journaled {
            swap.alice_funds();
        } else {
            swap.alice_may_fund(at);
        }
        let mut alice = swap.start(Role::Alice).unwrap();
        swap.nom_down(true);
        let _ = alice.round(at + 1);
        assert!(noted(&mut alice, "holding FundBitcoin"));
        assert!(swap.broadcast().is_none());
        swap.nom_down(false);
        let _ = alice.round(at + 2);
        assert!(swap.broadcast().is_some(), "{:?}", alice.take_notes());
    }

    for was_deep in [false, true] {
        let swap = Swap::new(bitcoin_agreement());
        let at = swap.alice_funds();
        swap.nom_down(true);
        let mut alice = swap.start(Role::Alice).unwrap();
        if was_deep {
            swap.answer("getblockheader", json!({"confirmations": 5, "height": 196}));
            let block = "ab".repeat(32);
            alice
                .track_place(
                    "the funding transaction",
                    &swap.txid,
                    Some(&(5, Some(block))),
                )
                .unwrap();
        }
        assert!(alice.round(at + 1).is_err());
        assert_eq!(swap.broadcast().is_some(), was_deep);
        assert!(noted(&mut alice, "holding FundBitcoin"));

        swap.nom_down(false);
        let _ = alice.round(at + 2);
        let _ = alice.round(at + 3);
        let sent = swap.broadcast().unwrap();
        assert_eq!(sent.compute_txid().to_byte_array(), swap.txid);
    }
}

/// A round begins before Alice's deadline to fund, and her NoM node takes
/// until after it to answer. The funding counts as ready only then, so it is
/// dropped, and the round goes on.
#[test]
fn a_funding_ready_after_its_deadline_is_dropped() {
    let swap = Swap::new(bitcoin_agreement());
    let deadline = swap.agreement.alice_fund_deadline();
    swap.alice_may_fund(deadline - 60);
    let mut alice = swap.start(Role::Alice).unwrap();
    swap.node.lock().unwrap().stall = Some(Duration::from_secs(2));
    let _ = alice.round(deadline - 1);
    assert!(noted(&mut alice, "dropped FundBitcoin"));
    assert!(swap.broadcast().is_none());
    assert!(alice.journal.prepared_sends().is_empty());
}

/// Bob's claim is below the relay floor, so it needs its child, and his
/// Bitcoin node still builds its index. The bump asks that node all the
/// same: here it gets as far as the wallet's address for the child.
#[test]
fn a_bump_does_not_wait_for_the_index() {
    let swap = Swap::new(bitcoin_agreement());
    let at = swap.early();
    let id = swap.bob_creates(at);
    swap.entry_is_live(id, at + 1, at + 1);
    swap.bob_learns_t(id, at + 2);
    swap.index(false);
    // No block spends the funding.
    swap.answer("gettxout", json!({"value": 0.001, "confirmations": 5}));
    swap.answer("estimatesmartfee", json!({"errors": ["no data"]}));
    swap.bitcoin_fails(Some("sendrawtransaction getrawchangeaddress"));
    let mut bob = swap.start(Role::Bob).unwrap();
    bob.bump_spends(crate::runtime::bump::Bump {
        after: 1,
        feerate: 10,
        max_fee_sat: 50_000,
    });
    let _ = bob.round(at + 3);
    let _ = bob.round(at + 100);
    assert!(noted(
        &mut bob,
        "could not bump ClaimBitcoin: Bitcoin RPC error"
    ));
}

/// Bob's claim is out, his NoM node is down, and his Bitcoin node still
/// builds its index at the start. Neither keeps him from watching that node,
/// or from a bump.
struct Bumping {
    swap: Swap,
    at: i64,
    /// The second of the last round.
    second: i64,
    bob: Runtime<Mailbox>,
}

impl Bumping {
    /// `place` is what the node says of the claim, and `tip` its newest
    /// block, as a name and a time after `at`.
    fn new(agreement: BitcoinAgreement, place: Value, tip: (&str, i64)) -> Self {
        let swap = Swap::new(agreement);
        let at = swap.early();
        let id = swap.bob_creates(at);
        swap.entry_is_live(id, at + 1, at + 1);
        swap.bob_learns_t(id, at + 2);
        swap.answer("getrawtransaction", place);
        // No block spends the funding.
        swap.answer("gettxout", json!({"value": 0.001, "confirmations": 5}));
        swap.answer("estimatesmartfee", json!({"errors": ["no data"]}));
        swap.index(false);
        swap.nom_down(true);
        let mut bob = swap.start(Role::Bob).unwrap();
        bob.bump_spends(crate::runtime::bump::Bump {
            after: 50,
            feerate: 10,
            max_fee_sat: 50_000,
        });
        let bumping = Self {
            swap,
            at,
            second: 0,
            bob,
        };
        bumping.tip(tip);
        bumping.away(false);
        bumping
    }

    fn tip(&self, (name, time): (&str, i64)) {
        let chain = self.swap.agreement.bitcoin.network.chain();
        let hash = format!("{:0>64}", encode::hex(name.as_bytes()));
        self.swap.answer(
            "getblockchaininfo",
            json!({"chain": chain, "blocks": 200, "mediantime": 1_000,
                   "bestblockhash": hash, "time": self.at + time}),
        );
    }

    /// The node answers nothing, or only refuses the wallet's address: the
    /// first call of a bump that comes after the check.
    fn away(&self, away: bool) {
        let refused = if away { "all" } else { "getrawchangeaddress" };
        self.swap.bitcoin_fails(Some(refused));
    }

    /// Run the round `second` seconds after `at`, in a process that ran all
    /// the time since the last one. Whether it tried to bump.
    fn round(&mut self, second: i64) -> bool {
        let ran = Duration::from_secs(u64::try_from(second - self.second).unwrap());
        self.bob.started = self.bob.started.checked_sub(ran).unwrap();
        self.round_after_sleep(second)
    }

    /// The same, but the machine slept since the last round.
    fn round_after_sleep(&mut self, second: i64) -> bool {
        self.second = second;
        let _ = self.bob.round(self.at + second);
        let notes = self.bob.take_notes().join("; ");
        let tried = notes.contains("could not bump ClaimBitcoin: Bitcoin RPC error");
        let held = notes.contains("not bumping ClaimBitcoin yet");
        assert!(!(tried && held), "{notes}");
        tried
    }
}

/// Bob's node was stopped for a while and is catching up. It still holds his
/// claim in its mempool, although the network may have confirmed it, and a
/// child would then pay its fee for nothing. The bump waits until the node
/// has caught up. On regtest it does not: blocks come there only when
/// someone mines.
#[test]
fn a_bump_waits_for_a_node_that_is_catching_up() {
    // In its mempool, or refused on its own and so bumped without a wait.
    for (place, at_once) in [
        (json!({"confirmations": 0}), false),
        (
            json!({"confirmations": 0, "blockhash": "ab".repeat(32)}),
            true,
        ),
    ] {
        for agreement in [signet_agreement(), bitcoin_agreement()] {
            let signet = !agreement.bitcoin.network.is_regtest();
            let mut bumping = Bumping::new(agreement, place.clone(), ("old", -9_000));
            assert_eq!(bumping.round(3), !signet && at_once);
            assert_eq!(bumping.round(100), !signet);
            bumping.tip(("later", -6_000));
            assert_eq!(bumping.round(290), !signet);
            assert_eq!(bumping.round(400), !signet);
            bumping.tip(("newest", 380));
            assert!(bumping.round(410));
        }
    }
}

/// A round can take minutes before it comes to the Bitcoin node, here behind
/// a slow NoM node. The watch begins when it does, not with the round.
#[test]
fn a_slow_round_does_not_count_as_watched_time() {
    let place = json!({"confirmations": 0});
    let mut bumping = Bumping::new(signet_agreement(), place, ("newest", 0));
    // Bob journals his claim while the node is away.
    bumping.away(true);
    assert!(!bumping.round(3));
    bumping.away(false);
    // A round that began at second 3 comes to the Bitcoin node at second 8.
    let (bob, ago) = (&mut bumping.bob, Duration::from_secs(5));
    bob.nodes.check(&bob.terms).unwrap_err();
    bob.round_started = Instant::now().checked_sub(ago).unwrap();
    bob.watch_tip(bumping.at + 3);
    assert!(bob.tip.is_some());
    // 302 seconds after that round began, and 297 after it saw the node.
    assert!(!bumping.round(305));
    assert!(bumping.round(320));
}

/// A node that does not say what its newest block is has not shown that it
/// has caught up, whatever else it answers.
#[test]
fn a_bump_waits_for_a_node_that_names_no_block() {
    let refused_alone = json!({"confirmations": 0, "blockhash": "ab".repeat(32)});
    let mut bumping = Bumping::new(signet_agreement(), refused_alone, ("newest", 0));
    let failing = Some("getblockchaininfo getrawchangeaddress");
    bumping.swap.bitcoin_fails(failing);
    assert!(!bumping.round(3));
}

/// The node stops while Bob's process goes on, and comes back behind. The
/// round that finds it back must not go by what was known before.
#[test]
fn a_bump_waits_for_a_node_that_was_away() {
    let place = json!({"confirmations": 0});
    let mut bumping = Bumping::new(signet_agreement(), place, ("before", 0));
    // A node that has passed every check is used in the round it is back.
    bumping.swap.index(true);
    assert!(!bumping.round(3));
    assert!(!bumping.round(200));
    assert!(bumping.round(310));

    bumping.away(true);
    for second in [400, 600, 800] {
        assert!(!bumping.round(second));
    }
    bumping.away(false);
    assert!(!bumping.round(810));
    assert!(!bumping.round(1_100));
    assert!(bumping.round(1_120));

    // A short outage costs nothing more.
    bumping.away(true);
    assert!(!bumping.round(1_200));
    bumping.away(false);
    assert!(bumping.round(1_400));

    // Nor does a slow round. The node was away, though, if the machine slept.
    assert!(bumping.round(1_800));
    assert!(!bumping.round_after_sleep(2_200));
}

/// A Bitcoin node that has not passed its checks gets no transaction,
/// although it would take one. Here it does not tell its release.
#[test]
fn an_unchecked_bitcoin_node_gets_no_transaction() {
    let swap = Swap::new(bitcoin_agreement());
    swap.alice_funds();
    let late = swap.open_refund();
    // The median time past is journaled, so that the refund is asked for.
    swap.journal(
        Role::Alice,
        late,
        [
            Event::BitcoinTx {
                intent: Intent::FundBitcoin,
                confirmations: Some(5),
            },
            Event::BitcoinTip {
                median_time: swap.agreement.bitcoin.locktime + 10,
            },
        ],
    );
    swap.bitcoin_fails(Some("getnetworkinfo"));
    let mut alice = swap.start(Role::Alice).unwrap();
    assert!(matches!(alice.round(late), Err(RuntimeError::Bitcoin(_))));
    assert!(swap.broadcast().is_none());

    swap.bitcoin_fails(None);
    let _ = alice.round(late + 1);
    let _ = alice.round(late + 2);
    assert_eq!(swap.spend_sent(), Some(swap.agreement.bitcoin.locktime));
}

/// Neither node is given out before it has passed its checks, also when it
/// answers and only its chain is wrong, and passing one does not free the
/// other. The checks before a held send go through the same guard: an
/// unchecked node is an error there, not a chain without the noted block.
#[test]
fn no_node_is_given_out_unchecked() {
    let unchecked = |error| matches!(error, RuntimeError::Unchecked);
    let swap = Swap::new(bitcoin_agreement());
    swap.answer("getblockheader", json!({"confirmations": 5, "height": 196}));
    swap.node.lock().unwrap().chain = Some(70);
    swap.index(false);
    let terms = Terms::V1b(swap.agreement.clone());
    let mut nodes = Nodes::new(swap.nom(), Some(swap.bitcoin()));
    let block = "ab".repeat(32);
    assert!(nodes.bitcoin_on_chain().is_err_and(unchecked));
    assert!(matches!(nodes.check(&terms), Err(RuntimeError::Network)));
    assert!(nodes.nom().is_err_and(unchecked));
    assert!(nodes.momentum_at(100).is_err_and(unchecked));
    assert!(nodes.momentum_of(&[1; 32]).is_err_and(unchecked));
    assert!(nodes.bitcoin().is_err_and(unchecked));
    assert!(nodes.block_active(&block).is_err_and(unchecked));
    assert!(nodes.bitcoin_on_chain().is_ok());

    swap.index(true);
    assert!(matches!(nodes.check(&terms), Err(RuntimeError::Network)));
    assert!(nodes.nom().is_err_and(unchecked));
    assert_eq!(nodes.block_active(&block).unwrap(), Some(true));

    swap.node.lock().unwrap().chain = None;
    assert!(nodes.check(&terms).is_ok());
    assert_eq!(nodes.momentum_at(100).unwrap(), Some([0xaa; 32]));
}

/// Bob's Reclaim lacks plasma while his Bitcoin node is down. The round
/// reports the plasma, which only he can fuse, and notes the node.
#[test]
fn a_node_outage_does_not_hide_missing_plasma() {
    let swap = Swap::new(bitcoin_agreement());
    let (at, late) = (swap.early(), swap.late());
    let id = swap.bob_creates(at);
    swap.entry_is_live(id, at + 1, late);
    {
        // Proof of work for this block is beyond what the engine does.
        let mut node = swap.node.lock().unwrap();
        (node.base, node.fused) = (Some(10_000_000), Some(0));
    }
    swap.bitcoin_fails(Some("all"));
    let mut bob = swap.start(Role::Bob).unwrap();
    let _ = bob.take_notes();
    assert!(matches!(bob.round(late), Err(RuntimeError::Plasma)));
    assert!(noted(&mut bob, "a node is not ready"));
}

/// Bob has reclaimed and nothing is left to do: the session ends although
/// his Bitcoin node is down.
#[test]
fn a_finished_session_ends_while_a_node_is_down() {
    let swap = Swap::new(bitcoin_agreement());
    let (at, late) = (swap.early(), swap.late());
    let id = swap.bob_creates(at);
    swap.entry_is_live(id, at + 1, late);
    let mut bob = swap.start(Role::Bob).unwrap();
    let reclaim = Publish::Reclaim {
        leg: LegId::Short,
        entry_id: id,
    };
    let intent = Intent::ReclaimShort;
    // Time must have passed for the session to ask for it.
    bob.record(Event::Tick, late).unwrap();
    let (block, signed) = bob.build_block(reclaim).unwrap();
    let hash = block.hash();
    drop(bob);
    swap.journal(
        Role::Bob,
        late,
        [
            Event::Prepared {
                intent,
                hash,
                signed,
            },
            Event::Confirmed {
                intent,
                momentum_timestamp: late,
            },
            Event::Entry {
                leg: LegId::Short,
                id,
                entry: None,
            },
            Event::Verdict {
                intent,
                executed: true,
            },
        ],
    );
    swap.bitcoin_fails(Some("all"));
    let mut bob = swap.start(Role::Bob).unwrap();
    // The NoM node does not know the Reclaim yet: its payout is still owed.
    assert!(matches!(bob.round(late + 1), Err(RuntimeError::Bitcoin(_))));
    swap.confirm(&encode::hex(&hash), late);
    assert!(bob.round(late + 2).unwrap().finished());
}

/// The chain has proved less final than agreed, and the disk is full. The party
/// holds back what commits funds all the same, and nothing is journaled before
/// a later process would hold it back too.
#[test]
fn a_hold_that_could_not_be_written_comes_before_the_next_event() {
    let swap = Swap::new(bitcoin_agreement());
    let at = swap.alice_funds();
    let mut alice = swap.start(Role::Alice).unwrap();
    let noted = || ChainWatch::load(&swap.folders[Role::Alice as usize]).unwrap();
    crate::simulated::fill_the_disk(true);
    let held = alice.reorganized("a momentum moved".to_owned());
    assert!(matches!(held, Err(RuntimeError::ChainWatchFile(_))));
    let held = held.unwrap_err();
    assert!(alice.goes_on_after(&held) && held.is_of_the_disk());
    assert!(alice.watch.reorganized.is_some() && noted().reorganized.is_none());
    let late = swap.agreement.alice_unlock_deadline();
    let ticked = alice.record(Event::Tick, at);
    assert!(matches!(ticked, Err(RuntimeError::ChainWatchFile(_))));
    crate::simulated::fill_the_disk(false);
    let _ = alice.record(Event::Tick, late).unwrap();
    assert!(noted().reorganized.is_some());
}

/// The notes on the chains are damaged, so the party has to hold back what
/// commits funds. The disk is full when it starts, and full again when it stops:
/// it holds that all the same, and so does the next start.
#[test]
fn damaged_notes_are_not_forgotten_on_a_full_disk() {
    let swap = Swap::new(bitcoin_agreement());
    swap.alice_funds();
    let folder = &swap.folders[Role::Alice as usize];
    let path = folder.join("chain-watch-v1.json");
    std::fs::write(&path, b"{").unwrap();
    let owner_only = std::os::unix::fs::PermissionsExt::from_mode(0o600);
    std::fs::set_permissions(&path, owner_only).unwrap();
    for is_full in [true, true, false] {
        crate::simulated::fill_the_disk(is_full);
        let alice = swap.start(Role::Alice).unwrap();
        assert!(alice.watch.reorganized.is_some());
        assert_eq!(alice.unsaved, is_full);
    }
    let noted = ChainWatch::load(folder).unwrap();
    assert!(noted.reorganized.is_some());
}

/// The transport brings a message once. One that comes while the disk is full is
/// read again when it has room.
#[test]
fn a_message_that_could_not_be_journaled_is_read_again() {
    let V1a {
        mut alice,
        mut bob,
        at,
        ..
    } = V1a::entry_is_live();
    bob.round(at).unwrap();
    let waits = |alice: &Runtime<Mailbox>| {
        let actions = alice.session().actions();
        actions.contains(&crate::session::Action::Watch(crate::session::Watch::Peer))
    };
    assert!(waits(&alice));
    crate::simulated::fill_the_disk(true);
    for second in 1..4 {
        let full = alice.round(at + second).unwrap_err();
        assert!(alice.goes_on_after(&full), "{full}");
    }
    assert!(waits(&alice));
    crate::simulated::fill_the_disk(false);
    let _ = alice.round(at + 4);
    assert!(!waits(&alice), "{:?}", alice.take_notes());
}
