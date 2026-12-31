//! Live acceptance of the v1b runtime on a go-zenon devnet and Bitcoin Core
//! regtest (MVP M3).
//!
//! Ignored by default. Start a devnet with upstream go-zenon
//! `test/devnet/up.sh`, and `bitcoind -regtest -txindex=1` with a mature
//! wallet named `alice` (101 blocks). Then run:
//!
//! ```text
//! PTLC_DEVNET_RPC=http://127.0.0.1:35997 \
//! PTLC_DEVNET_ALICE_SEED=<hex> PTLC_DEVNET_BOB_SEED=<hex> \
//! PTLC_BITCOIN_RPC=http://127.0.0.1:18443 PTLC_BITCOIN_COOKIE=<path to .cookie> \
//! cargo test --test devnet_bitcoin -- --ignored --nocapture --test-threads 1
//! ```
//!
//! Alice's NoM account needs fused plasma. Bob's needs QSR and fused plasma.
//! The test mines a regtest block every two seconds while it runs. Alice
//! funds the Bitcoin output from the `alice` wallet, and the claim and the
//! refund pay addresses of the `bob` and `alice` wallets.

use std::{
    env,
    fs::DirBuilder,
    io,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    process,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, sleep},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use ptlc_swap_engine::{
    btc::{BitcoinClient, LIFTS_OVER_FLOOR},
    http::Limits,
    nom::{
        PTLC_CONTRACT, QSR, ZNN,
        abi::{self, PointType},
        block::{Account, Template, USER_SEND},
        client::NomClient,
        pow,
    },
    peer::envelope::Envelope,
    runtime::{
        Progress, Runtime,
        bump::Bump,
        funding::{RefundError, refund_by_hand},
        keystore::{BitcoinOutput, Keystore, random},
        mailbox::{Mailbox, Transport},
        recheck,
    },
    session::{
        Action, Intent, LegEnd, LegId, Publish, Role, Watch, Witness,
        agreement::{
            BitcoinAgreement, BitcoinLeg, BitcoinNetwork, BitcoinTiming, NomLeg, Party, Terms,
        },
        journal::SessionJournal,
        message::Body,
        v1b,
    },
};
use serde_json::json;

const POLL: Duration = Duration::from_secs(2);
const AMOUNT_SAT: u64 = 200_000;
static SERIAL: Mutex<()> = Mutex::new(());

/// One test at a time. One that failed does not hold back the others.
fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn variable(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("set {name}"))
}

fn seed(name: &str) -> [u8; 32] {
    let text = variable(name);
    let bytes: Vec<u8> = (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect();
    bytes.try_into().expect("a 32-byte hex seed")
}

fn nom() -> NomClient {
    NomClient::new(&variable("PTLC_DEVNET_RPC"), Limits::default()).unwrap()
}

fn bitcoin(wallet: Option<&str>) -> BitcoinClient {
    BitcoinClient::new(
        &variable("PTLC_BITCOIN_RPC"),
        &PathBuf::from(variable("PTLC_BITCOIN_COOKIE")),
        wallet,
    )
    .unwrap()
}

/// A new private directory. The name is predictable, so one that exists is
/// never used: an earlier run whose process had the same id may have left
/// it behind.
fn directory(name: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    loop {
        let index = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!("ptlc-btc-{}-{index}-{name}", process::id()));
        match DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => return path,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("cannot create {}: {error}", path.display()),
        }
    }
}

/// A wallet's new P2TR address and its output key.
fn wallet_output(wallet: &str) -> BitcoinOutput {
    let node = bitcoin(None);
    if node.call("loadwallet", json!([wallet])).is_err() {
        let _ = node.call("createwallet", json!([wallet]));
    }
    let address = bitcoin(Some(wallet))
        .wallet_call("getnewaddress", json!(["", "bech32m"]))
        .unwrap();
    let info = bitcoin(Some(wallet))
        .wallet_call("getaddressinfo", json!([address]))
        .unwrap();
    let program = info["witness_program"].as_str().unwrap();
    let bytes: Vec<u8> = (0..64)
        .step_by(2)
        .map(|index| u8::from_str_radix(&program[index..index + 2], 16).unwrap())
        .collect();
    BitcoinOutput {
        network: BitcoinNetwork::Regtest,
        key: bytes.try_into().unwrap(),
    }
}

/// Mines a regtest block every two seconds until dropped.
struct Miner {
    stop: Arc<AtomicBool>,
}

impl Miner {
    fn start() -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let address = mining_address();
        thread::spawn(move || {
            let node = bitcoin(None);
            while !stopping.load(Ordering::Relaxed) {
                let _ = node.call("generatetoaddress", json!([1, address]));
                sleep(POLL);
            }
        });
        Self { stop }
    }
}

fn mining_address() -> serde_json::Value {
    bitcoin(Some("alice"))
        .wallet_call("getnewaddress", json!(["", "bech32m"]))
        .unwrap()
}

/// Mine one block now. Tests that must control when blocks arrive mine
/// from their own loop, between the parties' rounds, instead of a Miner.
fn mine_one(address: &serde_json::Value) {
    bitcoin(None)
        .call("generatetoaddress", json!([1, address]))
        .unwrap();
}

impl Drop for Miner {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// A transport that delivers Bob's `NomFunded` only at a given time.
struct Delayed {
    inner: Mailbox,
    root: PathBuf,
    until: i64,
    /// Whether the delivery is scheduled. The runtime sends each journaled
    /// message again every minute, and a second delivery thread would race
    /// the first over the mailbox's temporary file.
    scheduled: bool,
}

impl Transport for Delayed {
    fn send(&mut self, envelope: &Envelope) -> std::io::Result<()> {
        if matches!(envelope.body, Body::NomFunded { .. }) && unix_now() < self.until {
            if std::mem::replace(&mut self.scheduled, true) {
                return Ok(());
            }
            let (root, until, envelope) = (self.root.clone(), self.until, envelope.clone());
            thread::spawn(move || {
                while unix_now() < until {
                    sleep(Duration::from_secs(1));
                }
                Mailbox::open(&root, Role::Bob)
                    .and_then(|mut mailbox| mailbox.send(&envelope))
                    .unwrap();
            });
            return Ok(());
        }
        self.inner.send(envelope)
    }

    fn receive(&mut self) -> std::io::Result<Vec<Envelope>> {
        self.inner.receive()
    }
}

struct Swap {
    alice: Runtime<Mailbox>,
    alice_directory: PathBuf,
    bob_directory: PathBuf,
    mailbox: PathBuf,
    agreement: BitcoinAgreement,
}

fn propose() -> Swap {
    propose_expiring(300)
}

/// As [`propose`], with the NoM entry expiring `lead` seconds from now.
fn propose_expiring(lead: i64) -> Swap {
    propose_with(lead, 1_000)
}

/// As [`propose_expiring`], with a claim and refund that pay `fee_sat`.
fn propose_with(lead: i64, fee_sat: u64) -> Swap {
    propose_paying(lead, AMOUNT_SAT, fee_sat)
}

/// As [`propose_with`], with a Bitcoin output of `amount_sat`.
fn propose_paying(lead: i64, amount_sat: u64, fee_sat: u64) -> Swap {
    let alice_directory = directory("alice");
    let bob_directory = directory("bob");
    let mailbox = directory("mailbox");
    let alice_keys = Keystore::generate(
        &alice_directory,
        Role::Alice,
        &seed("PTLC_DEVNET_ALICE_SEED"),
        Some(wallet_output("alice")),
    )
    .unwrap();
    let bob = Keystore::generate(
        &bob_directory,
        Role::Bob,
        &seed("PTLC_DEVNET_BOB_SEED"),
        Some(wallet_output("bob")),
    )
    .unwrap()
    .card();
    let alice = alice_keys.card();
    let client = nom();
    let expiry = unix_now() + lead;
    let agreement = BitcoinAgreement {
        version: BitcoinAgreement::VERSION,
        session: random().unwrap(),
        chain_id: client.frontier_momentum().unwrap().chain_id,
        genesis: client.genesis_hash().unwrap(),
        confirmations: 1,
        alice: Party {
            identity: alice.identity,
            account: alice.account,
        },
        bob: Party {
            identity: bob.identity,
            account: bob.account,
        },
        adaptor: alice.adaptor.unwrap(),
        nom: NomLeg {
            token: QSR,
            amount: 25 * 100_000_000,
            expiry,
        },
        bitcoin: BitcoinLeg {
            network: BitcoinNetwork::Regtest,
            genesis: bitcoin(None).genesis_hash().unwrap(),
            alice_key: alice.bitcoin_key,
            bob_key: bob.bitcoin_key,
            amount_sat,
            locktime: (expiry + 120) as u32,
            bob_output_key: bob.bitcoin_output_key.unwrap(),
            alice_output_key: alice.bitcoin_output_key.unwrap(),
            fee_sat,
            confirmations: 2,
        },
        timing: BitcoinTiming {
            confirm: 40,
            skew: 10,
            alice_window: 90,
            btc_confirm: 30,
            btc_window: 60,
        },
    };
    let journal =
        SessionJournal::create(&alice_directory, Role::Alice, Terms::V1b(agreement.clone()))
            .unwrap();
    let alice = Runtime::new(
        journal,
        alice_keys,
        client,
        Some(bitcoin(Some("alice"))),
        Mailbox::open(&mailbox, Role::Alice).unwrap(),
        unix_now(),
    )
    .unwrap();
    Swap {
        alice,
        alice_directory,
        bob_directory,
        mailbox,
        agreement,
    }
}

fn accept<T: Transport>(swap: &Swap, transport: impl FnOnce(Mailbox) -> T) -> Runtime<T> {
    let offer = Mailbox::open(&swap.mailbox, Role::Bob)
        .unwrap()
        .receive()
        .unwrap()
        .into_iter()
        .find_map(|envelope| envelope.open_offer().ok().cloned())
        .expect("the offer is sent in Alice's first round");
    assert_eq!(offer, Terms::V1b(swap.agreement.clone()));
    let keys = Keystore::open(&swap.bob_directory).unwrap();
    let journal = SessionJournal::create(&swap.bob_directory, Role::Bob, offer).unwrap();
    let mailbox = Mailbox::open(&swap.mailbox, Role::Bob).unwrap();
    // The `bob` wallet holds the claim's output key; a bump spends it.
    Runtime::new(
        journal,
        keys,
        nom(),
        Some(bitcoin(Some("bob"))),
        transport(mailbox),
        unix_now(),
    )
    .unwrap()
}

fn round<T: Transport>(name: &str, runtime: &mut Runtime<T>) -> Progress {
    let progress = runtime
        .round(unix_now())
        .unwrap_or_else(|error| panic!("{name}: {error:?}"));
    for note in runtime.take_notes() {
        println!("{name}: {note}");
    }
    progress
}

fn ends(progress: &Progress) -> (LegEnd, LegEnd) {
    (progress.summary.long, progress.summary.short)
}

/// Run both parties until both finish. `bob_stops` ends Bob for good.
fn run<T: Transport>(
    mut swap: Swap,
    transport: impl FnOnce(Mailbox) -> T,
    bob_stops: impl Fn(&Runtime<T>) -> bool,
) -> (Progress, Option<Progress>) {
    let _miner = Miner::start();
    let limit = i64::from(swap.agreement.bitcoin.locktime) + 300;
    let mut transport = Some(transport);
    let mut bob: Option<Runtime<T>> = None;
    let mut bob_progress = None;
    let mut bob_stopped = false;
    loop {
        let alice = round("alice", &mut swap.alice);
        if bob.is_none()
            && !bob_stopped
            && let Some(make) = transport.take()
        {
            bob = Some(accept(&swap, make));
        }
        if let Some(runtime) = bob.as_mut() {
            if bob_stops(runtime) {
                bob = None;
                bob_stopped = true;
            } else {
                bob_progress = Some(round("bob", runtime));
            }
        }
        let bob_finished = bob_stopped || bob_progress.is_some_and(|progress| progress.finished());
        if alice.finished() && bob_finished {
            return (alice, bob_progress);
        }
        assert!(unix_now() < limit, "the swap did not finish in time");
        sleep(POLL);
    }
}

#[test]
#[ignore = "needs a local devnet and regtest node; see the module documentation"]
fn nom_and_bitcoin_settle() {
    let _serial = serial();
    let swap = propose();
    let directories = [swap.alice_directory.clone(), swap.bob_directory.clone()];
    let (alice, bob) = run(swap, |mailbox| mailbox, |_| false);
    assert_eq!(ends(&alice), (LegEnd::Redeemed, LegEnd::Redeemed));
    assert_eq!(ends(&bob.unwrap()), (LegEnd::Redeemed, LegEnd::Redeemed));
    // After the sessions end, everything their runtimes noted is still in
    // the chains. Alice noted the funding transaction, Bob's Create, her
    // Unlock and the spend; Bob his funding view, his Create and the spend.
    for ((name, notes), directory) in [("alice", 4), ("bob", 3)].into_iter().zip(directories) {
        let report = recheck(&directory, &nom(), Some(&bitcoin(None))).unwrap();
        println!("{name}: recheck {report:?}");
        assert!(report.holds(), "{name}: {report:?}");
        assert!(report.held >= notes, "{name}: {report:?}");
    }
}

/// Bitcoin Core refuses a transaction above its `maxfeerate`, 0.1 BTC/kvB
/// unless the call names another. The claim is 161 vB, so this agreed fee
/// of 2,000,000 sat is about 12,400 sat/vB: the claim goes out only because
/// the engine lifts that ceiling for its own spends.
#[test]
#[ignore = "needs a local devnet and regtest node; see the module documentation"]
fn bob_claims_with_a_fee_above_the_node_s_fee_rate_ceiling() {
    let _serial = serial();
    let (alice, bob) = run(
        propose_paying(300, 3_000_000, 2_000_000),
        |mailbox| mailbox,
        |_| false,
    );
    assert_eq!(ends(&alice), (LegEnd::Redeemed, LegEnd::Redeemed));
    assert_eq!(ends(&bob.unwrap()), (LegEnd::Redeemed, LegEnd::Redeemed));
}

#[test]
#[ignore = "needs a local devnet and regtest node; see the module documentation"]
fn alice_refunds_when_bob_never_funds() {
    let _serial = serial();
    let (alice, _) = run(
        propose(),
        |mailbox| mailbox,
        // Bob accepts and then disappears.
        |bob| {
            bob.session()
                .actions()
                .iter()
                .all(|action| matches!(action, ptlc_swap_engine::session::Action::Watch(_)))
        },
    );
    assert_eq!(ends(&alice), (LegEnd::Reclaimed, LegEnd::NotFunded));
}

#[test]
#[ignore = "needs a local devnet and regtest node; see the module documentation"]
fn both_refund_when_alice_misses_her_deadline() {
    let _serial = serial();
    let swap = propose();
    let late = swap.agreement.alice_unlock_deadline() + 5;
    let root = swap.mailbox.clone();
    let (alice, bob) = run(
        swap,
        |mailbox| Delayed {
            inner: mailbox,
            root,
            until: late,
            scheduled: false,
        },
        |_| false,
    );
    assert_eq!(ends(&alice), (LegEnd::Reclaimed, LegEnd::NotFunded));
    assert_eq!(ends(&bob.unwrap()), (LegEnd::LeftOpen, LegEnd::Reclaimed));
}

/// Publish `data` to the PTLC contract from `account`, which pays with proof
/// of work, and wait for the send's confirmation.
fn send_with_work(account: &Account, data: Vec<u8>) {
    let client = nom();
    let chain_id = client.frontier_momentum().unwrap().chain_id;
    let position = client.next_position(chain_id, &account.address()).unwrap();
    let quote = client
        .plasma_quote(&account.address(), USER_SEND, &PTLC_CONTRACT, &data)
        .unwrap();
    let work = quote
        .work_with_margin()
        .expect("a new account pays with work");
    let found = pow::solve(
        &pow::data_hash(&account.address(), &position.previous_hash),
        work.difficulty,
        0,
        thread::available_parallelism().map_or(1, |threads| threads.get()),
        Instant::now() + Duration::from_secs(1800),
    );
    assert!(found.difficulty >= work.difficulty, "not found in time");
    let template = Template::send(position, PTLC_CONTRACT, [0; 32], ZNN, data);
    let block = account
        .sign(template.with_work(work.fused, work.difficulty, found.nonce))
        .unwrap();
    client.publish(&block).unwrap();
    for _ in 0..60 {
        if client
            .account_block(&block.hash())
            .unwrap()
            .is_some_and(|block| block.confirmation.is_some())
        {
            return;
        }
        sleep(POLL);
    }
    panic!("the relayed send was not confirmed");
}

/// Alice need not unlock the NoM entry from her own account. Here she
/// withholds her Unlock, and a new account with no history publishes `t` as
/// a ProxyUnlock, paying with proof of work. The contract pays Alice all the
/// same. Bob must find the send among the contract's receives, extract `t`
/// and claim the bitcoin before Alice can refund it.
#[test]
#[ignore = "needs a local devnet and regtest node; see the module documentation"]
fn bob_claims_after_a_proxy_unlock_by_another_account() {
    let _serial = serial();
    let _miner = Miner::start();
    // The relayer's search can take a minute on a slow machine.
    let mut swap = propose_expiring(600);
    swap.alice.withhold(Intent::UnlockShort);
    let scalar = *Keystore::open(&swap.alice_directory)
        .unwrap()
        .adaptor_scalar()
        .unwrap();
    let relayer = Account::from_seed(&mut random().unwrap());
    let limit = i64::from(swap.agreement.bitcoin.locktime) + 300;
    let mut bob: Option<Runtime<Mailbox>> = None;
    let mut relayed = false;
    let bob_progress = loop {
        round("alice", &mut swap.alice);
        let request = swap
            .alice
            .session()
            .actions()
            .into_iter()
            .find_map(|action| match action {
                Action::Publish(Publish::Unlock {
                    leg: LegId::Short,
                    entry_id,
                    witness: Witness::Scalar,
                }) => Some(entry_id),
                _ => None,
            });
        if let (false, Some(entry_id)) = (relayed, request) {
            let data = abi::proxy_unlock(
                &entry_id,
                &swap.agreement.alice.account,
                PointType::Secp256k1Point,
                &scalar,
            )
            .unwrap();
            send_with_work(&relayer, data);
            println!("relayer: published Alice's NoM Unlock as a ProxyUnlock");
            relayed = true;
        }
        // The Offer leaves in Alice's first round.
        if bob.is_none() {
            bob = Some(accept(&swap, |mailbox| mailbox));
        }
        if let Some(runtime) = bob.as_mut() {
            let progress = round("bob", runtime);
            if progress.finished() {
                break progress;
            }
        }
        assert!(unix_now() < limit, "Bob did not finish in time");
        sleep(POLL);
    };
    assert!(relayed, "Alice never asked to unlock the NoM entry");
    assert_eq!(ends(&bob_progress), (LegEnd::Redeemed, LegEnd::Redeemed));
}

/// The claim Bob's session watches, once he has prepared it.
fn claim_txid(runtime: &Runtime<Mailbox>) -> Option<[u8; 32]> {
    runtime
        .session()
        .actions()
        .into_iter()
        .find_map(|action| match action {
            Action::Watch(Watch::BitcoinTx {
                intent: Intent::ClaimBitcoin,
                txid,
            }) => Some(txid),
            _ => None,
        })
}

/// The agreement's claim fee is below the node's relay floor, so the node
/// refuses Bob's claim on its own, and a child alone has no parent to
/// spend. Bob sends the claim and its child as one package, and settles.
/// Before Bitcoin Core 31.0, a package would not help. A party that asks
/// such a node commits to nothing.
#[test]
#[ignore = "needs a local devnet and regtest node; see the module documentation"]
fn bob_packages_a_claim_below_the_relay_floor() {
    let _serial = serial();
    let address = mining_address();
    // A 161-vbyte claim paying 10 sat is below the 0.1 sat/vB floor, and so
    // is Alice's refund.
    let mut swap = propose_with(300, 10);
    let policy = Bump {
        after: 6,
        feerate: 20,
        max_fee_sat: 50_000,
    };
    swap.alice.bump_spends(policy);
    if bitcoin(None).version().unwrap() < LIFTS_OVER_FLOOR {
        swap.alice.round(unix_now()).unwrap();
        let notes = swap.alice.take_notes();
        // The default floor there is 1 sat/vB, and the refund has 138 vB.
        let held = "holding Offer: this Bitcoin node takes this party's refund only from 138 sat on, \
                    and the agreed fee is 10 sat";
        assert!(notes.iter().any(|note| note == held), "{notes:?}");
        assert!(!notes.iter().any(|note| note == "sent Offer"), "{notes:?}");
        return;
    }
    let limit = i64::from(swap.agreement.bitcoin.locktime);
    let mut bob: Option<Runtime<Mailbox>> = None;
    let (mut refused, mut packaged) = (false, false);
    let bob_progress = loop {
        round("alice", &mut swap.alice);
        if bob.is_none() {
            let mut runtime = accept(&swap, |mailbox| mailbox);
            runtime.bump_spends(policy);
            bob = Some(runtime);
        }
        let runtime = bob.as_mut().unwrap();
        let progress = runtime
            .round(unix_now())
            .unwrap_or_else(|error| panic!("bob: {error:?}"));
        for note in runtime.take_notes() {
            println!("bob: {note}");
            refused |= note.starts_with("broadcast refused") && note.contains("min relay fee");
            packaged |= note.starts_with("bumped the claim") && note.ends_with("as a package");
        }
        mine_one(&address);
        if progress.finished() {
            break progress;
        }
        assert!(unix_now() < limit, "the claim was not mined before L");
        sleep(POLL);
    };
    assert!(refused, "the node took the claim on its own");
    assert!(packaged, "Bob never sent the claim as a package");
    assert_eq!(ends(&bob_progress), (LegEnd::Redeemed, LegEnd::Redeemed));
}

/// Bob's claim waits in the mempool, as if its fixed fee were too low: the
/// node mines it only with a negative priority of its whole fee. Bob's
/// runtime spends the claim's output with a child that pays for both, and
/// the pair is mined before Alice could refund.
#[test]
#[ignore = "needs a local devnet and regtest node; see the module documentation"]
fn bob_bumps_a_stuck_claim_with_a_child() {
    let _serial = serial();
    // Blocks come only from this loop, after the node deprioritized the
    // claim: Bob prepares it inside a round.
    let address = mining_address();
    let mut swap = propose();
    let fee = i64::try_from(swap.agreement.bitcoin.fee_sat).unwrap();
    let limit = i64::from(swap.agreement.bitcoin.locktime);
    let mut bob: Option<Runtime<Mailbox>> = None;
    let (mut stalled, mut bumped) = (false, false);
    let bob_progress = loop {
        round("alice", &mut swap.alice);
        if bob.is_none() {
            let mut runtime = accept(&swap, |mailbox| mailbox);
            runtime.bump_spends(Bump {
                after: 6,
                feerate: 20,
                max_fee_sat: 50_000,
            });
            bob = Some(runtime);
        }
        let runtime = bob.as_mut().unwrap();
        let progress = runtime
            .round(unix_now())
            .unwrap_or_else(|error| panic!("bob: {error:?}"));
        for note in runtime.take_notes() {
            println!("bob: {note}");
            bumped |= note.starts_with("bumped the claim");
        }
        if let (false, Some(txid)) = (stalled, claim_txid(runtime)) {
            let txid: Vec<u8> = txid.iter().rev().copied().collect();
            let txid: String = txid.iter().map(|byte| format!("{byte:02x}")).collect();
            bitcoin(None)
                .call("prioritisetransaction", json!([txid, 0, -fee]))
                .unwrap();
            println!(
                "test: the node mines claim {} only with its child",
                &txid[..12]
            );
            stalled = true;
        }
        mine_one(&address);
        if progress.finished() {
            break progress;
        }
        assert!(unix_now() < limit, "the claim was not mined before L");
        sleep(POLL);
    };
    assert!(stalled, "Bob never claimed");
    assert!(bumped, "Bob never bumped the claim");
    assert_eq!(ends(&bob_progress), (LegEnd::Redeemed, LegEnd::Redeemed));
}

/// A one-block reorganization takes Bob's claim out of the chain before it
/// is `bitcoin.confirmations` deep. Bob does not finish early. He follows the
/// node, publishes the claim again while no block spends the output, and
/// finishes once the claim is deep in the new chain.
///
/// The test mines one block per round itself, between the parties' rounds,
/// so that no block can arrive while it sets the reorganization up.
#[test]
#[ignore = "needs a local devnet and regtest node; see the module documentation"]
fn bob_follows_a_reorganization_that_removes_his_claim() {
    let _serial = serial();
    let node = bitcoin(None);
    let address = bitcoin(Some("alice"))
        .wallet_call("getnewaddress", json!(["", "bech32m"]))
        .unwrap();
    let mine = || node.call("generatetoaddress", json!([1, address])).unwrap();
    let mut swap = propose();
    let limit = i64::from(swap.agreement.bitcoin.locktime);
    let mut bob: Option<Runtime<Mailbox>> = None;
    let (mut reorganized, mut republished) = (false, false);
    let bob_progress = loop {
        round("alice", &mut swap.alice);
        if bob.is_none() {
            bob = Some(accept(&swap, |mailbox| mailbox));
        }
        let runtime = bob.as_mut().unwrap();
        let progress = round("bob", runtime);
        if let (false, Some(_)) = (reorganized, claim_txid(runtime)) {
            // One block holds the claim: not deep enough for Bob to finish.
            let block = mine()[0].as_str().unwrap().to_owned();
            let progress = round("bob", runtime);
            assert!(!progress.finished(), "Bob finished at one confirmation");
            node.call("invalidateblock", json!([block])).unwrap();
            println!("test: invalidated block {} holding the claim", &block[..12]);
            reorganized = true;
            round("bob", runtime);
            republished = runtime
                .session()
                .actions()
                .iter()
                .any(|action| matches!(action, Action::Publish(Publish::ClaimBitcoin { .. })));
        } else {
            mine();
        }
        if progress.finished() {
            break progress;
        }
        assert!(unix_now() < limit, "the claim was not mined again before L");
        sleep(POLL);
    };
    assert!(reorganized, "Bob never claimed");
    assert!(republished, "Bob did not publish the claim again");
    assert_eq!(ends(&bob_progress), (LegEnd::Redeemed, LegEnd::Redeemed));
}

/// Alice's refund waits in the mempool, as if its fixed fee were too low:
/// the node mines it only with a negative priority of its whole fee. Bob
/// accepted and disappeared, so Alice refunds once she may. Her runtime
/// spends the refund's output with a child that pays for both, and the pair
/// is mined.
#[test]
#[ignore = "needs a local devnet and regtest node; see the module documentation"]
fn alice_bumps_a_stuck_refund_with_a_child() {
    let _serial = serial();
    // Blocks come only from this loop, after the node deprioritized the
    // refund: Alice prepares it inside a round.
    let address = mining_address();
    let node = bitcoin(None);
    let mut swap = propose();
    swap.alice.bump_spends(Bump {
        after: 6,
        feerate: 20,
        max_fee_sat: 50_000,
    });
    let fee = i64::try_from(swap.agreement.bitcoin.fee_sat).unwrap();
    let limit = i64::from(swap.agreement.bitcoin.locktime) + 600;
    let mut bob: Option<Runtime<Mailbox>> = None;
    let (mut bob_gone, mut stalled, mut bumped) = (false, false, false);
    let alice_progress = loop {
        let progress = swap
            .alice
            .round(unix_now())
            .unwrap_or_else(|error| panic!("alice: {error:?}"));
        for note in swap.alice.take_notes() {
            println!("alice: {note}");
            bumped |= note.starts_with("bumped the refund");
        }
        if let (false, Some(funding)) = (stalled, swap.alice.session().bitcoin_funding()) {
            let (txid, vout) = v1b::funding_outpoint(&swap.agreement, funding).unwrap();
            let txid: String = txid
                .iter()
                .rev()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            let spends = node
                .call(
                    "gettxspendingprevout",
                    json!([[{"txid": txid, "vout": vout}]]),
                )
                .unwrap();
            if let Some(refund) = spends[0]["spendingtxid"].as_str() {
                node.call("prioritisetransaction", json!([refund, 0, -fee]))
                    .unwrap();
                println!(
                    "test: the node mines refund {} only with its child",
                    &refund[..12]
                );
                stalled = true;
            }
        }
        // Bob accepts, and disappears once he only watches.
        if bob.is_none() && !bob_gone {
            bob = Some(accept(&swap, |mailbox| mailbox));
        }
        if let Some(runtime) = bob.as_mut() {
            if runtime
                .session()
                .actions()
                .iter()
                .all(|action| matches!(action, Action::Watch(_)))
            {
                bob = None;
                bob_gone = true;
            } else {
                round("bob", runtime);
            }
        }
        mine_one(&address);
        if progress.finished() {
            break progress;
        }
        assert!(unix_now() < limit, "the refund was not mined in time");
        sleep(POLL);
    };
    assert!(stalled, "Alice never refunded");
    assert!(bumped, "Alice never bumped the refund");
    assert_eq!(
        ends(&alice_progress),
        (LegEnd::Reclaimed, LegEnd::NotFunded)
    );
}

/// Alice's wallet puts another transaction in the place of her funding while
/// that waits, as its `bumpfee` does: the same output for the swap, and less
/// change. Her runtime learns of it from the wallet and says so. Once the
/// refund is valid, she takes the bitcoin back by hand.
#[test]
#[ignore = "needs a local devnet and regtest node; see the module documentation"]
fn alice_takes_back_a_funding_that_her_wallet_replaced() {
    use bitcoin::{
        Transaction, Txid,
        consensus::encode::{deserialize_hex, serialize_hex},
        hashes::Hash as _,
    };
    let _serial = serial();
    let address = mining_address();
    let wallet = bitcoin(Some("alice"));
    // Her last moment to fund is before the entry's expiry by the margins.
    let mut swap = propose();
    let limit = i64::from(swap.agreement.bitcoin.locktime) + 600;
    let mut bob: Option<Runtime<Mailbox>> = None;
    // No block comes until the funding has been replaced.
    let funding = loop {
        round("alice", &mut swap.alice);
        if let Some(funding) = swap.alice.session().bitcoin_funding() {
            break funding.to_vec();
        }
        let bob = bob.get_or_insert_with(|| accept(&swap, |mailbox| mailbox));
        round("bob", bob);
        assert!(unix_now() < limit, "Alice never funded");
        sleep(POLL);
    };
    let mut other: Transaction = bitcoin::consensus::deserialize(&funding).unwrap();
    let old = other.compute_txid();
    other.output[1].value -= bitcoin::Amount::from_sat(5_000);
    other
        .input
        .iter_mut()
        .for_each(|input| input.witness.clear());
    let signed = wallet
        .wallet_call(
            "signrawtransactionwithwallet",
            json!([serialize_hex(&other)]),
        )
        .unwrap();
    wallet
        .call("sendrawtransaction", json!([signed["hex"]]))
        .unwrap();
    let new = other.compute_txid();
    println!("test: the wallet replaced funding {old} by {new}");

    let expected = format!("the wallet has put {new} in the place of the funding transaction");
    let said = |swap: &mut Swap| {
        let _ = swap.alice.round(unix_now());
        let notes = swap.alice.take_notes();
        notes.iter().for_each(|note| println!("alice: {note}"));
        notes.iter().any(|note| note.starts_with(&expected))
    };
    assert!(said(&mut swap), "Alice does not know her new funding");
    mine_one(&address);
    assert!(said(&mut swap), "Alice does not know her new funding");

    let Swap {
        alice,
        alice_directory,
        agreement,
        ..
    } = swap;
    drop((alice, bob));
    let by_hand = || {
        refund_by_hand(
            SessionJournal::open(&alice_directory).unwrap().session(),
            &Keystore::open(&alice_directory).unwrap(),
            &wallet,
            Some(new.to_byte_array()),
            None,
            None,
        )
    };
    let refund = loop {
        match by_hand() {
            Ok(refund) => break Txid::from_byte_array(refund),
            Err(error) => assert!(matches!(error, RefundError::TooEarly(..)), "{error}"),
        }
        assert!(unix_now() < limit, "the refund did not become valid");
        mine_one(&address);
        sleep(POLL);
    };
    mine_one(&address);
    let mined = wallet
        .call("getrawtransaction", json!([refund.to_string(), true]))
        .unwrap();
    assert_eq!(mined["confirmations"], 1);
    let refund: Transaction = deserialize_hex(mined["hex"].as_str().unwrap()).unwrap();
    assert_eq!(refund.input[0].previous_output.txid, new);
    let leg = &agreement.bitcoin;
    let paid = &refund.output[0];
    assert_eq!(paid.value.to_sat(), leg.amount_sat - leg.fee_sat);
    assert_eq!(paid.script_pubkey.as_bytes()[2..], leg.alice_output_key);
    let again = by_hand().unwrap_err();
    assert!(matches!(again, RefundError::NotUnspent(_)), "{again}");
}

/// Once Bob has funded his entry and told Alice, the test takes away the
/// block that holds Alice's funding, which is `bitcoin.confirmations`
/// deep: a reorganization deeper than the agreement assumes. Alice's
/// runtime reports it and holds her Unlock, so `t` stays secret. Bob
/// reclaims his entry and Alice refunds her output, which is mined again.
#[test]
#[ignore = "needs a local devnet and regtest node; see the module documentation"]
fn alice_holds_her_unlock_after_a_deep_reorganization() {
    let _serial = serial();
    let address = mining_address();
    let node = bitcoin(None);
    let mut swap = propose();
    let limit = i64::from(swap.agreement.bitcoin.locktime) + 600;
    let mut bob: Option<Runtime<Mailbox>> = None;
    let mut bob_progress: Option<Progress> = None;
    let (mut reorganized, mut held) = (false, false);
    let alice_progress = loop {
        let progress = swap
            .alice
            .round(unix_now())
            .unwrap_or_else(|error| panic!("alice: {error:?}"));
        for note in swap.alice.take_notes() {
            println!("alice: {note}");
            held |= note.starts_with("holding UnlockShort") && note.contains("reorganization");
        }
        if bob.is_none() {
            bob = Some(accept(&swap, |mailbox| mailbox));
        }
        let runtime = bob.as_mut().unwrap();
        if !bob_progress.is_some_and(|progress| progress.finished()) {
            bob_progress = Some(round("bob", runtime));
        }
        // Bob watches for Alice's Unlock once he has told her about his
        // entry. Alice reads that message in her next round.
        let told = runtime
            .session()
            .actions()
            .iter()
            .any(|action| matches!(action, Action::Watch(Watch::Unlocks { .. })));
        if !reorganized && told {
            let funding = swap.alice.session().bitcoin_funding().unwrap();
            let (txid, _) = v1b::funding_outpoint(&swap.agreement, funding).unwrap();
            let txid: String = txid
                .iter()
                .rev()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            let funding = node.call("getrawtransaction", json!([txid, true])).unwrap();
            let block = funding["blockhash"].as_str().unwrap().to_owned();
            assert!(funding["confirmations"].as_u64().unwrap() >= 2);
            node.call("invalidateblock", json!([block])).unwrap();
            println!(
                "test: invalidated block {} holding Alice's funding",
                &block[..12]
            );
            reorganized = true;
        }
        mine_one(&address);
        if progress.finished() && bob_progress.is_some_and(|progress| progress.finished()) {
            break progress;
        }
        assert!(unix_now() < limit, "the swap did not finish in time");
        sleep(POLL);
    };
    assert!(reorganized, "Bob never funded his entry");
    assert!(held, "Alice published her Unlock after the reorganization");
    // A later recheck, once Alice's runtime has stopped, names the funding
    // transaction's lost block.
    let directory = swap.alice_directory.clone();
    drop(swap);
    let report = recheck(&directory, &nom(), Some(&node)).unwrap();
    println!("alice: recheck {report:?}");
    assert!(report.reorganized.is_some());
    assert!(
        report
            .lost
            .iter()
            .any(|line| line.starts_with("Bitcoin block") && line.contains("held transaction")),
        "{report:?}"
    );
    assert_eq!(alice_progress.summary.long, LegEnd::Reclaimed);
    assert_eq!(bob_progress.unwrap().summary.short, LegEnd::Reclaimed);
}
