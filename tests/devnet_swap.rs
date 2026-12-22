//! Live acceptance of the v1a runtime on a local go-zenon devnet (MVP M2).
//!
//! Ignored by default. Start a devnet with upstream go-zenon
//! `test/devnet/up.sh`, then run one scenario at a time:
//!
//! ```text
//! PTLC_DEVNET_RPC=http://127.0.0.1:35997 \
//! PTLC_DEVNET_ALICE_SEED=<hex> PTLC_DEVNET_BOB_SEED=<hex> \
//! cargo test --test devnet_swap -- --ignored --nocapture --test-threads 1
//! ```
//!
//! The seeds are 32-byte Ed25519 seeds of devnet test accounts. Alice needs
//! ZNN, QSR and fused plasma. Bob needs QSR; Alice fuses plasma for him when
//! he has too little. Each scenario takes the full path a user takes: keys
//! from `Keystore::generate`, the Offer through the mailbox, and one
//! `Runtime` per party against the same node.
//!
//! Every scenario also checks the two contract rules the deadlines rely on,
//! for each PTLC contract receive the scenario caused; see
//! [`contract_rules_hold`].

use std::{
    env,
    fs::DirBuilder,
    io,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    process,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread::{self, sleep},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use ptlc_swap_engine::{
    http::Limits,
    nom::{
        PLASMA_CONTRACT, PTLC_CONTRACT, QSR, ZNN,
        abi::{self, PointType},
        amount_from_u128,
        block::{Account, Template, USER_RECEIVE, USER_SEND},
        client::NomClient,
        pow,
    },
    peer::envelope::Envelope,
    runtime::{
        Progress, Runtime,
        keystore::{Keystore, random},
        mailbox::{Mailbox, Transport},
    },
    session::{
        Action, Intent, LegEnd, LegId, Publish, Role, Witness,
        agreement::{Agreement, Leg, Party, Terms, Timing, VERSION},
        journal::SessionJournal,
        message::Body,
        v1a,
    },
};

use bitcoin::hex::FromHex;
use serde_json::Value;

const ONE: u128 = 100_000_000;
/// go-zenon's `BlockTypeContractReceive`.
const CONTRACT_RECEIVE: u64 = 5;
const POLL: Duration = Duration::from_secs(2);
static DEVNET: Mutex<()> = Mutex::new(());

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn seed(name: &str) -> [u8; 32] {
    let text = env::var(name).unwrap_or_else(|_| panic!("set {name}"));
    let bytes: Vec<u8> = (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect();
    bytes.try_into().expect("a 32-byte hex seed")
}

fn rpc() -> String {
    env::var("PTLC_DEVNET_RPC").expect("set PTLC_DEVNET_RPC")
}

fn client() -> NomClient {
    NomClient::new(&rpc(), Limits::default()).unwrap()
}

/// A new private directory. The name is predictable, so one that exists is
/// never used: an earlier run whose process had the same id may have left
/// it behind.
fn directory(name: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    loop {
        let index = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!("ptlc-devnet-{}-{index}-{name}", process::id()));
        match DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => return path,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("cannot create {}: {error}", path.display()),
        }
    }
}

/// Fuse QSR from Alice's account for Bob when Bob cannot pay for a send.
fn ensure_plasma(alice: &Account, bob: &Account) {
    let client = client();
    let chain_id = client.frontier_momentum().unwrap().chain_id;
    let bob_quote = client
        .plasma_quote(&bob.address(), USER_SEND, &alice.address(), &[])
        .unwrap();
    if bob_quote.required_difficulty == 0 && bob_quote.available >= 4 * bob_quote.required_fused {
        return;
    }
    let data = abi::fuse(&bob.address());
    let position = client.next_position(chain_id, &alice.address()).unwrap();
    let template = Template::send(
        position,
        PLASMA_CONTRACT,
        amount_from_u128(1_000 * ONE),
        QSR,
        data.clone(),
    );
    let quote = client
        .plasma_quote(&alice.address(), USER_SEND, &PLASMA_CONTRACT, &data)
        .unwrap();
    let block = alice
        .sign(template.with_fused_plasma(quote.fused_with_margin().unwrap_or(quote.required_fused)))
        .unwrap();
    client.publish(&block).unwrap();
    for _ in 0..60 {
        let quote = client
            .plasma_quote(&bob.address(), USER_SEND, &alice.address(), &[])
            .unwrap();
        if quote.required_difficulty == 0 && quote.available >= quote.required_fused {
            return;
        }
        sleep(POLL);
    }
    panic!("Bob's plasma did not arrive");
}

/// Wait until the node confirms the block `hash`.
fn await_confirmation(hash: &[u8; 32]) {
    let client = client();
    for _ in 0..60 {
        if client
            .account_block(hash)
            .unwrap()
            .is_some_and(|block| block.confirmation.is_some())
        {
            return;
        }
        sleep(POLL);
    }
    panic!("the block was not confirmed");
}

/// Send `amount` of `token` from Alice to a new account without plasma,
/// which receives it paying with proof of work.
fn fund_new_account(alice: &Account, bob: &Account, token: [u8; 10], amount: u128) {
    let client = client();
    let chain_id = client.frontier_momentum().unwrap().chain_id;
    let quote = client
        .plasma_quote(&alice.address(), USER_SEND, &bob.address(), &[])
        .unwrap();
    let position = client.next_position(chain_id, &alice.address()).unwrap();
    let send = Template::send(
        position,
        bob.address(),
        amount_from_u128(amount),
        token,
        Vec::new(),
    );
    let send = alice
        .sign(send.with_fused_plasma(quote.fused_with_margin().unwrap()))
        .unwrap();
    client.publish(&send).unwrap();
    await_confirmation(&send.hash());

    let position = client.next_position(chain_id, &bob.address()).unwrap();
    let quote = client
        .plasma_quote(&bob.address(), USER_RECEIVE, &[0; 20], &[])
        .unwrap();
    assert_eq!(quote.available, 0, "the new account has no fused plasma");
    let work = quote.work_with_margin().unwrap();
    let nonce = pow::solve(
        &pow::data_hash(&bob.address(), &position.previous_hash),
        work.difficulty,
        0,
        thread::available_parallelism().map_or(1, |threads| threads.get()),
        Instant::now() + Duration::from_secs(1800),
    )
    .expect("the work is found in time");
    let receive = bob
        .sign(Template::receive(position, send.hash()).with_work(
            work.fused,
            work.difficulty,
            nonce,
        ))
        .unwrap();
    client.publish(&receive).unwrap();
    await_confirmation(&receive.hash());
}

/// Publish `data` to the PTLC contract from `account`, which pays with proof
/// of work, and wait for the send's confirmation.
fn send_with_work(account: &Account, data: Vec<u8>) {
    let client = client();
    let chain_id = client.frontier_momentum().unwrap().chain_id;
    let position = client.next_position(chain_id, &account.address()).unwrap();
    let quote = client
        .plasma_quote(&account.address(), USER_SEND, &PTLC_CONTRACT, &data)
        .unwrap();
    let work = quote
        .work_with_margin()
        .expect("a new account pays with work");
    let nonce = pow::solve(
        &pow::data_hash(&account.address(), &position.previous_hash),
        work.difficulty,
        0,
        thread::available_parallelism().map_or(1, |threads| threads.get()),
        Instant::now() + Duration::from_secs(1800),
    )
    .expect("the work is found in time");
    let template = Template::send(position, PTLC_CONTRACT, [0; 32], ZNN, data);
    let block = account
        .sign(template.with_work(work.fused, work.difficulty, nonce))
        .unwrap();
    client.publish(&block).unwrap();
    await_confirmation(&block.hash());
}

/// A transport that delivers Bob's `ShortFunded` only at a given time.
struct Delayed {
    inner: Mailbox,
    root: PathBuf,
    until: i64,
}

impl Transport for Delayed {
    fn send(&mut self, envelope: &Envelope) -> std::io::Result<()> {
        if matches!(envelope.body, Body::ShortFunded { .. }) && unix_now() < self.until {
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
    agreement: Agreement,
}

fn timing() -> Timing {
    Timing {
        confirm: 40,
        skew: 10,
        alice_window: 90,
        bob_window: 40,
    }
}

/// Alice's keys, journal and runtime, with an agreement starting now.
fn propose() -> Swap {
    let alice_seed = seed("PTLC_DEVNET_ALICE_SEED");
    let bob_seed = seed("PTLC_DEVNET_BOB_SEED");
    ensure_plasma(
        &Account::from_seed(&mut alice_seed.clone()),
        &Account::from_seed(&mut bob_seed.clone()),
    );
    propose_to(bob_seed, Windows::default())
}

/// When the legs expire, relative to the start, and the agreement's timing.
struct Windows {
    short_after: i64,
    long_after_short: i64,
    timing: Timing,
}

impl Default for Windows {
    fn default() -> Self {
        Self {
            short_after: 240,
            long_after_short: 120,
            timing: timing(),
        }
    }
}

/// As [`propose`], with Bob's account from `bob_seed` as it stands.
fn propose_to(bob_seed: [u8; 32], windows: Windows) -> Swap {
    let alice_seed = seed("PTLC_DEVNET_ALICE_SEED");
    let alice_directory = directory("alice");
    let bob_directory = directory("bob");
    let mailbox = directory("mailbox");
    let alice_keys = Keystore::generate(&alice_directory, Role::Alice, &alice_seed, None).unwrap();
    let bob_card = Keystore::generate(&bob_directory, Role::Bob, &bob_seed, None)
        .unwrap()
        .card();
    let alice_card = alice_keys.card();
    let client = client();
    let head = client.frontier_momentum().unwrap();
    let short_expiry = unix_now() + windows.short_after;
    let agreement = Agreement {
        version: VERSION,
        session: random().unwrap(),
        chain_id: head.chain_id,
        genesis: client.genesis_hash().unwrap(),
        confirmations: 1,
        alice: Party {
            identity: alice_card.identity,
            account: alice_card.account,
        },
        bob: Party {
            identity: bob_card.identity,
            account: bob_card.account,
        },
        adaptor: alice_card.adaptor.unwrap(),
        long: Leg {
            token: ZNN,
            amount: 2 * ONE,
            lock_key: alice_card.lock_key,
            expiry: short_expiry + windows.long_after_short,
        },
        short: Leg {
            token: QSR,
            amount: 30 * ONE,
            lock_key: bob_card.lock_key,
            expiry: short_expiry,
        },
        timing: windows.timing,
    };
    let journal =
        SessionJournal::create(&alice_directory, Role::Alice, Terms::V1a(agreement.clone()))
            .unwrap();
    let alice = Runtime::new(
        journal,
        alice_keys,
        client,
        None,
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

/// Bob reads the Offer from the mailbox, checks it names his keys, and
/// starts his session.
fn accept<T: Transport>(swap: &Swap, transport: impl FnOnce(Mailbox) -> T) -> Option<Runtime<T>> {
    let mut mailbox = Mailbox::open(&swap.mailbox, Role::Bob).unwrap();
    let keys = Keystore::open(&swap.bob_directory).unwrap();
    let card = keys.card();
    let offer = mailbox
        .receive()
        .unwrap()
        .into_iter()
        .find_map(|envelope| envelope.open_offer().ok().cloned())?;
    assert_eq!(offer, Terms::V1a(swap.agreement.clone()));
    assert_eq!(offer.party(Role::Bob).identity, card.identity);
    assert_eq!(swap.agreement.short.lock_key, card.lock_key);
    let journal = SessionJournal::create(&swap.bob_directory, Role::Bob, offer).unwrap();
    let mailbox = Mailbox::open(&swap.mailbox, Role::Bob).unwrap();
    Some(
        Runtime::new(
            journal,
            keys,
            client(),
            None,
            transport(mailbox),
            unix_now(),
        )
        .unwrap(),
    )
}

/// Every runtime note of the running test, for assertions.
static NOTES: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn round<T: Transport>(name: &str, runtime: &mut Runtime<T>) -> Progress {
    let progress = runtime.round(unix_now()).unwrap();
    for note in runtime.take_notes() {
        println!("{name}: {note}");
        NOTES.lock().unwrap().push(format!("{name}: {note}"));
    }
    progress
}

fn ends(progress: &Progress) -> (LegEnd, LegEnd) {
    (progress.summary.long, progress.summary.short)
}

/// The PTLC contract's frontier height, or 0 before its first block.
fn contract_height() -> u64 {
    client()
        .frontier_account_block(&PTLC_CONTRACT)
        .unwrap()
        .map_or(0, |block| block.height)
}

/// Check every PTLC contract receive above `from` against the two contract
/// rules the deadlines rely on, and return how many receives it checked.
///
/// - **Confirming momentum.** A receive acknowledges the momentum that
///   confirmed its send. The contract therefore judges an Unlock or a
///   Reclaim by the time of that momentum, not by when the receive happens.
/// - **Receive order.** The contract receives sends in the order momentums
///   confirmed them, so a Reclaim confirmed after an Unlock cannot overtake
///   it.
///
/// go-zenon enforces both in its account-block verifier. This check catches
/// a devnet whose node no longer does.
fn contract_rules_hold(from: u64) -> usize {
    let client = client();
    let mut height = from + 1;
    let mut previous = 0;
    let mut checked = 0;
    loop {
        let blocks = client
            .account_blocks_by_height(&PTLC_CONTRACT, height, 50)
            .unwrap();
        if blocks.is_empty() {
            return checked;
        }
        for block in blocks {
            height = block.height + 1;
            let json: Value = serde_json::from_str(block.json.get()).unwrap();
            if json["blockType"] != CONTRACT_RECEIVE {
                continue;
            }
            let send = json["fromBlockHash"].as_str().unwrap();
            let send = client
                .account_block(&<[u8; 32]>::from_hex(send).unwrap())
                .unwrap()
                .expect("the node knows every received send");
            let confirmed = send
                .confirmation
                .expect("a received send is confirmed")
                .momentum_height;
            assert_eq!(
                json["momentumAcknowledged"]["height"], confirmed,
                "contract receive {} does not acknowledge its send's momentum",
                block.height
            );
            assert!(
                confirmed >= previous,
                "contract receive {} takes a send confirmed at {confirmed} after one confirmed at {previous}",
                block.height
            );
            previous = confirmed;
            checked += 1;
        }
    }
}

/// Run both parties until both finish, with Bob's transport built by
/// `transport`. `bob_stops` ends Bob's runtime for good once it holds.
fn run<T: Transport>(
    mut swap: Swap,
    transport: impl FnOnce(Mailbox) -> T,
    bob_stops: impl Fn(&Runtime<T>) -> bool,
) -> (Progress, Option<Progress>, Swap) {
    let limit = swap.agreement.long.expiry + 300;
    let contract_from = contract_height();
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
            let runtime = accept(&swap, make).expect("the offer is sent in Alice's first round");
            bob = Some(runtime);
        }
        if let Some(runtime) = bob.as_mut() {
            if bob_stops(runtime) {
                bob = None;
                bob_stopped = true;
            } else {
                let progress = round("bob", runtime);
                bob_progress = Some(progress);
            }
        }
        let bob_finished = bob_stopped || bob_progress.is_some_and(|progress| progress.finished());
        if alice.finished() && bob_finished {
            // Every scenario creates and ends at least one entry.
            let checked = contract_rules_hold(contract_from);
            assert!(checked >= 2, "only {checked} contract receives to check");
            println!("contract rules hold for {checked} receives");
            return (alice, bob_progress, swap);
        }
        assert!(unix_now() < limit, "the swap did not finish in time");
        sleep(POLL);
    }
}

#[test]
#[ignore = "needs a local go-zenon devnet; see the module documentation"]
fn both_parties_settle() {
    let _devnet = DEVNET.lock().unwrap();
    let (alice, bob, _) = run(propose(), |mailbox| mailbox, |_| false);
    assert_eq!(ends(&alice), (LegEnd::Redeemed, LegEnd::Redeemed));
    assert_eq!(ends(&bob.unwrap()), (LegEnd::Redeemed, LegEnd::Redeemed));
}

#[test]
#[ignore = "needs a local go-zenon devnet; see the module documentation"]
fn alice_reclaims_when_bob_never_funds() {
    let _devnet = DEVNET.lock().unwrap();
    // Bob accepts and then disappears.
    let (alice, _, swap) = run(
        propose(),
        |mailbox| mailbox,
        |bob| {
            bob.session()
                .actions()
                .iter()
                .all(|action| matches!(action, ptlc_swap_engine::session::Action::Watch(_)))
        },
    );
    assert_eq!(ends(&alice), (LegEnd::Reclaimed, LegEnd::NotFunded));

    // When Bob returns after his funding deadline he aborts instead of funding.
    let keys = Keystore::open(&swap.bob_directory).unwrap();
    let journal = SessionJournal::open(&swap.bob_directory).unwrap();
    let mut bob = Runtime::new(
        journal,
        keys,
        client(),
        None,
        Mailbox::open(&swap.mailbox, Role::Bob).unwrap(),
        unix_now(),
    )
    .unwrap();
    let progress = round("bob", &mut bob);
    assert!(progress.finished());
    assert_eq!(progress.summary.short, LegEnd::NotFunded);
}

#[test]
#[ignore = "needs a local go-zenon devnet; see the module documentation"]
fn alice_does_not_unlock_after_her_deadline_and_both_reclaim() {
    let _devnet = DEVNET.lock().unwrap();
    let swap = propose();
    let late = swap.agreement.alice_unlock_deadline() + 5;
    let root = swap.mailbox.clone();
    let (alice, bob, _) = run(
        swap,
        |mailbox| Delayed {
            inner: mailbox,
            root,
            until: late,
        },
        |_| false,
    );
    assert_eq!(ends(&alice), (LegEnd::Reclaimed, LegEnd::NotFunded));
    assert_eq!(ends(&bob.unwrap()), (LegEnd::LeftOpen, LegEnd::Reclaimed));
}

#[test]
#[ignore = "needs a local go-zenon devnet; see the module documentation"]
fn a_refused_block_is_replaced_and_the_swap_settles() {
    let _devnet = DEVNET.lock().unwrap();
    NOTES.lock().unwrap().clear();
    let mut swap = propose();
    // Alice's first block, her long Create, pays one unit of plasma, so the
    // node refuses it until the runtime replaces it.
    swap.alice.underpay_next_block();
    let (alice, bob, _) = run(swap, |mailbox| mailbox, |_| false);
    assert_eq!(ends(&alice), (LegEnd::Redeemed, LegEnd::Redeemed));
    assert_eq!(ends(&bob.unwrap()), (LegEnd::Redeemed, LegEnd::Redeemed));
    let notes = NOTES.lock().unwrap();
    assert!(
        notes
            .iter()
            .any(|note| note.starts_with("alice: replaced refused CreateLong")),
        "no replacement among {notes:?}"
    );
}

#[test]
#[ignore = "needs a local go-zenon devnet; see the module documentation"]
fn a_party_without_fused_plasma_pays_with_work() {
    let _devnet = DEVNET.lock().unwrap();
    NOTES.lock().unwrap().clear();
    // A new Bob holds only the QSR for his leg and never fuses plasma, so
    // each of his blocks pays with proof of work: the receive of his QSR, his
    // short Create, his long Unlock and the receive of his payout.
    let bob_seed = random().unwrap();
    fund_new_account(
        &Account::from_seed(&mut seed("PTLC_DEVNET_ALICE_SEED")),
        &Account::from_seed(&mut bob_seed.clone()),
        QSR,
        30 * ONE,
    );
    // A search on a slow CI machine took a minute and can take several, so
    // Bob gets about 500 s to fund and 400 s to answer Alice's Unlock.
    let windows = Windows {
        short_after: 1_140,
        long_after_short: 500,
        timing: Timing {
            confirm: 40,
            skew: 10,
            alice_window: 600,
            bob_window: 400,
        },
    };
    let (alice, bob, _) = run(propose_to(bob_seed, windows), |mailbox| mailbox, |_| false);
    assert_eq!(ends(&alice), (LegEnd::Redeemed, LegEnd::Redeemed));
    assert_eq!(ends(&bob.unwrap()), (LegEnd::Redeemed, LegEnd::Redeemed));
    let notes = NOTES.lock().unwrap();
    let worked = notes
        .iter()
        .filter(|note| note.starts_with("bob: paid with proof of work"))
        .count();
    assert!(
        worked >= 3,
        "Bob paid {worked} blocks with work among {notes:?}"
    );
}

/// Alice need not unlock the short leg from her own account. Here she
/// withholds her Unlock, and a new account with no history publishes her
/// completed signature as a ProxyUnlock, paying with proof of work. The
/// contract pays Alice all the same. Bob must find the send among the
/// contract's receives, extract `t` and unlock the long leg in time.
#[test]
#[ignore = "needs a local go-zenon devnet; see the module documentation"]
fn bob_learns_t_from_a_proxy_unlock_by_another_account() {
    let _devnet = DEVNET.lock().unwrap();
    NOTES.lock().unwrap().clear();
    let bob_seed = seed("PTLC_DEVNET_BOB_SEED");
    ensure_plasma(
        &Account::from_seed(&mut seed("PTLC_DEVNET_ALICE_SEED")),
        &Account::from_seed(&mut bob_seed.clone()),
    );
    // The relayer's search can take a minute on a slow machine.
    let windows = Windows {
        short_after: 900,
        long_after_short: 500,
        timing: Timing {
            confirm: 40,
            skew: 10,
            alice_window: 600,
            bob_window: 400,
        },
    };
    let mut swap = propose_to(bob_seed, windows);
    swap.alice.withhold(Intent::UnlockShort);
    let secret = Keystore::open(&swap.alice_directory)
        .unwrap()
        .adaptor_secret()
        .unwrap();
    let relayer = Account::from_seed(&mut random().unwrap());
    let contract_from = contract_height();
    let limit = swap.agreement.long.expiry + 300;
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
                    witness: Witness::CompleteWithSecret { pre_signature },
                }) => Some((entry_id, pre_signature)),
                _ => None,
            });
        if let (false, Some((entry_id, pre_signature))) = (relayed, request) {
            let signature = v1a::complete(
                &swap.agreement,
                LegId::Short,
                &entry_id,
                &pre_signature,
                &secret,
            )
            .unwrap();
            let data = abi::proxy_unlock(
                &entry_id,
                &swap.agreement.alice.account,
                PointType::Bip340,
                &signature,
            )
            .unwrap();
            send_with_work(&relayer, data);
            println!("relayer: published Alice's short Unlock as a ProxyUnlock");
            relayed = true;
        }
        if bob.is_none() {
            bob = accept(&swap, |mailbox| mailbox);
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
    assert!(relayed, "Alice never asked to unlock the short leg");
    assert_eq!(ends(&bob_progress), (LegEnd::Redeemed, LegEnd::Redeemed));
    assert!(contract_rules_hold(contract_from) >= 3);
}
