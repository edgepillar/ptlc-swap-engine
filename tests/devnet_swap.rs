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
//!
//! Six scenarios keep nodes apart and join them again; see [`Split`]. They use
//! `docker`, and expect the containers of the upstream devnet. Two fill the
//! momentums; see [`Flood`]. The price of plasma that they leave falls by a
//! twentieth with each momentum. One needs nodes of go-zenon-v1 with small
//! pools, and `PTLC_DEVNET_POOL`, the number of accounts that one has room for;
//! see [`Crowd`] and `docs/LIVE_TESTS.md`.

use std::{
    collections::VecDeque,
    env,
    fs::DirBuilder,
    io,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    process::{self, Command},
    sync::{
        Arc, LazyLock, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicUsize, Ordering},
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
        block::{Account, MAX_DATA, Position, Template, USER_RECEIVE, USER_SEND},
        client::NomClient,
        pow,
    },
    peer::envelope::Envelope,
    runtime::{
        Progress, Runtime, RuntimeError,
        adopt::{AdoptError, adopt, find},
        keystore::{Keystore, random},
        mailbox::{Mailbox, Transport},
        recheck,
        reclaim::{ReclaimError, Step, reclaim_by_hand},
        spread,
    },
    session::{
        Action, Intent, LegEnd, LegId, Publish, Role, Witness,
        agreement::{Agreement, Leg, Party, Terms, Timing},
        journal::SessionJournal,
        message::Body,
        v1a,
    },
};

use bitcoin::{
    hex::{DisplayHex, FromHex},
    secp256k1::{PublicKey, Secp256k1, SecretKey},
};
use serde_json::Value;

const ONE: u128 = 100_000_000;
/// go-zenon's `BlockTypeContractReceive`.
const CONTRACT_RECEIVE: u64 = 5;
const POLL: Duration = Duration::from_secs(2);
static DEVNET: Mutex<()> = Mutex::new(());

/// The lock, also after a test that failed with it: the others still run.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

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
    let bob_quote = client
        .plasma_quote(&bob.address(), USER_SEND, &alice.address(), &[])
        .unwrap();
    if bob_quote.required_difficulty == 0 && bob_quote.available >= 4 * bob_quote.required_fused {
        return;
    }
    fuse(alice, bob, 1_000);
}

/// Fuse `qsr` of the sponsor's QSR for `account`, and wait for the plasma.
fn fuse(sponsor: &Account, account: &Account, qsr: u128) {
    let client = client();
    let chain_id = client.frontier_momentum().unwrap().chain_id;
    let data = abi::fuse(&account.address());
    let position = client.next_position(chain_id, &sponsor.address()).unwrap();
    let template = Template::send(
        position,
        PLASMA_CONTRACT,
        amount_from_u128(qsr * ONE),
        QSR,
        data.clone(),
    );
    let quote = client
        .plasma_quote(&sponsor.address(), USER_SEND, &PLASMA_CONTRACT, &data)
        .unwrap();
    let block = sponsor
        .sign(template.with_fused_plasma(quote.fused_with_margin().unwrap_or(quote.required_fused)))
        .unwrap();
    client.publish(&block).unwrap();
    for _ in 0..60 {
        let quote = client
            .plasma_quote(&account.address(), USER_SEND, &sponsor.address(), &[])
            .unwrap();
        if quote.required_difficulty == 0 && quote.available >= quote.required_fused {
            return;
        }
        sleep(POLL);
    }
    panic!("the plasma did not arrive");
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
    let found = pow::solve(
        &pow::data_hash(&bob.address(), &position.previous_hash),
        work.difficulty,
        0,
        thread::available_parallelism().map_or(1, |threads| threads.get()),
        Instant::now() + Duration::from_secs(1800),
    );
    assert!(found.difficulty >= work.difficulty, "not found in time");
    let receive = bob
        .sign(Template::receive(position, send.hash()).with_work(
            work.fused,
            work.difficulty,
            found.nonce,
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
    propose_with(Windows::default())
}

fn propose_with(windows: Windows) -> Swap {
    let alice_seed = seed("PTLC_DEVNET_ALICE_SEED");
    let bob_seed = seed("PTLC_DEVNET_BOB_SEED");
    ensure_plasma(
        &Account::from_seed(&mut alice_seed.clone()),
        &Account::from_seed(&mut bob_seed.clone()),
    );
    propose_to(bob_seed, windows)
}

/// The agreed depth, when the legs expire, relative to the start, and the
/// agreement's timing.
struct Windows {
    confirmations: u64,
    short_after: i64,
    long_after_short: i64,
    timing: Timing,
}

impl Default for Windows {
    fn default() -> Self {
        Self {
            confirmations: 1,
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
        version: Agreement::VERSION,
        session: random().unwrap(),
        chain_id: head.chain_id,
        genesis: client.genesis_hash().unwrap(),
        confirmations: windows.confirmations,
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
        lock(&NOTES).push(format!("{name}: {note}"));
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

/// The nodes of the upstream devnet, by container. The first three are its
/// pillars, and `PTLC_DEVNET_RPC` is the fourth.
const NODES: [&str; 5] = [
    "znnd-devnet-pillar",
    "znnd-devnet-pillar2",
    "znnd-devnet-pillar3",
    "znnd-devnet-rpc",
    "znnd-devnet-observer",
];

fn docker(arguments: &[&str]) -> Result<String, String> {
    let output = Command::new("docker")
        .args(arguments)
        .output()
        .map_err(|error| format!("docker does not run: {error}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    } else {
        let reason = String::from_utf8_lossy(&output.stderr);
        Err(format!("docker {}: {}", arguments[0], reason.trim()))
    }
}

/// Whether the devnet runs go-zenon-v1 (`scripts/devnet-image-v1.sh`). Such a
/// node passes on the blocks that it gets from a peer. The original one keeps
/// them to itself.
fn passes_on() -> bool {
    let label = r#"{{index .Config.Labels "ptlc-swap-engine.node"}}"#;
    docker(&["inspect", "--format", label, NODES[3]]).unwrap() == "go-zenon-v1"
}

/// Ask one of [`NODES`] from inside its container, since not all of them
/// publish their RPC port.
fn ask(node: &str, method: &str) -> Value {
    let request = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":[]}}"#);
    let answer = docker(&[
        "exec",
        node,
        "wget",
        "-qO-",
        "-T",
        "5",
        "--header",
        "Content-Type: application/json",
        "--post-data",
        &request,
        "http://localhost:35997",
    ])
    .unwrap();
    serde_json::from_str::<Value>(&answer).unwrap()["result"].take()
}

/// The RPC of one of [`NODES`] for this host, although the devnet does not
/// publish it: a container beside the node passes a port on.
struct Forward {
    container: String,
    url: String,
}

impl Forward {
    fn to(node: &str) -> Self {
        let inspect = |format: &str| docker(&["inspect", "--format", format, node]).unwrap();
        let image = inspect("{{.Config.Image}}");
        let network = inspect("{{range $name, $_ := .NetworkSettings.Networks}}{{$name}}{{end}}");
        let pass_on = format!("nc -lk -p 35998 -e nc {node} 35997");
        let publish = "127.0.0.1::35998";
        let container = docker(&[
            "run",
            "-d",
            "--rm",
            "--network",
            &network,
            "-p",
            publish,
            "--entrypoint",
            "sh",
            &image,
            "-c",
            &pass_on,
        ])
        .unwrap();
        let mut forward = Self {
            container,
            url: String::new(),
        };
        let port = docker(&["port", &forward.container, "35998"]).unwrap();
        forward.url = format!("http://{}", port.lines().next().unwrap());
        // The port is there a moment after the container.
        let limit = Instant::now() + Duration::from_secs(30);
        let node = NomClient::new(&forward.url, spread::LIMITS).unwrap();
        while let Err(error) = node.frontier_momentum() {
            assert!(Instant::now() < limit, "{error}");
            sleep(POLL);
        }
        forward
    }
}

impl Drop for Forward {
    fn drop(&mut self) {
        undone(docker(&["rm", "-f", &self.container]));
    }
}

/// The address of each of [`NODES`] on the devnet's network.
fn addresses() -> Result<Vec<String>, String> {
    let format = "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}";
    let inspect = |node: &&str| docker(&["inspect", "--format", format, node]);
    NODES.iter().map(inspect).collect()
}

/// The height of a node's newest momentum.
fn height(node: &str) -> u64 {
    ask(node, "ledger.getFrontierMomentum")["height"]
        .as_u64()
        .unwrap()
}

/// Wait until each of [`NODES`] has come as far as the first of them is now.
/// One can start without finding another, or not find them again after a split.
/// A scenario that needs it would then fail much later, with its swap open.
fn all_together() {
    let goal = NODES.map(height).into_iter().max().unwrap();
    let limit = Instant::now() + Duration::from_secs(120);
    for node in NODES {
        loop {
            let height = height(node);
            if height >= goal {
                break;
            }
            assert!(
                Instant::now() < limit,
                "{node} stands still at height {height}, and another node was at {goal}: the \
                 devnet needs a new start"
            );
            sleep(POLL);
        }
    }
}

/// Undo a change to the devnet when its guard is dropped, also by a failing
/// test. A second panic there would hide the first and end the test binary.
fn undone(result: Result<String, String>) {
    match result {
        Ok(_) => {}
        Err(error) if thread::panicking() => eprintln!("the devnet needs a new start: {error}"),
        Err(error) => panic!("the devnet needs a new start: {error}"),
    }
}

/// Nodes of the devnet that are kept apart, by their places in [`NODES`]. Each
/// drops every packet to the other. Dropping this joins them again. If they
/// had split the devnet in two, the side with fewer momentums then rolls its
/// own back.
struct Split {
    pairs: Vec<(usize, usize)>,
}

impl Split {
    /// Keep the first `cut` nodes apart from the others.
    fn new(cut: usize) -> Self {
        let others = |node| (cut..NODES.len()).map(move |other| (node, other));
        Self::between((0..cut).flat_map(others).collect())
    }

    /// Keep these nodes apart, and wait until no connection between them is
    /// left. One that lives on would still deliver what waits in its buffers
    /// once they are joined. A node need not be connected to all the others.
    fn between(pairs: Vec<(usize, usize)>) -> Self {
        let split = Self { pairs };
        let addresses = addresses().unwrap();
        let connected = |index: usize| {
            let others = split.others(index, &addresses);
            let peers = ask(NODES[index], "stats.networkInfo")["peers"].take();
            let peers = peers.as_array().expect("a node lists its peers");
            let mut peers = peers.iter().filter_map(|peer| peer["ip"].as_str());
            peers.any(|peer| others.iter().any(|other| *other == peer))
        };
        // A connection to lose shows that the nodes name these addresses.
        let limit = Instant::now() + Duration::from_secs(120);
        while !(0..NODES.len()).any(connected) {
            assert!(Instant::now() < limit, "the nodes were not connected");
            sleep(POLL);
        }
        split.routes("add").unwrap();
        log("the devnet is split");
        let limit = Instant::now() + Duration::from_secs(120);
        for (index, node) in NODES.iter().enumerate() {
            while connected(index) {
                assert!(Instant::now() < limit, "{node} keeps its old peers");
                sleep(POLL);
            }
        }
        log("no connection between the sides is left");
        split
    }

    /// Which of `addresses` the node at `index` is kept apart from.
    fn others<'a>(&self, index: usize, addresses: &'a [String]) -> Vec<&'a String> {
        let pairs = self.pairs.iter();
        let others = pairs.filter_map(|(a, b)| match index {
            _ if index == *a => Some(*b),
            _ if index == *b => Some(*a),
            _ => None,
        });
        others.map(|other| &addresses[other]).collect()
    }

    /// `add` or `del` each node's routes that drop its packets to the other
    /// side, from a helper container in that node's network namespace.
    fn routes(&self, verb: &str) -> Result<String, String> {
        let image = docker(&["inspect", "--format", "{{.Config.Image}}", NODES[0]])?;
        let addresses = addresses()?;
        let changes: Vec<_> = NODES
            .iter()
            .enumerate()
            .map(|(index, node)| {
                let others = self.others(index, &addresses);
                let script: String = others
                    .iter()
                    .map(|address| format!("ip route {verb} blackhole {address}/32; "))
                    .collect();
                // What counts is what is there in the end.
                let blackholes = if verb == "add" { others.len() } else { 0 };
                let script =
                    format!("{script}test $(ip route | grep -c blackhole) -eq {blackholes}");
                (format!("container:{node}"), script)
            })
            .collect();
        thread::scope(|scope| {
            let changes: Vec<_> = changes
                .iter()
                .map(|(network, script)| {
                    let image = &image;
                    scope.spawn(move || {
                        docker(&[
                            "run",
                            "--rm",
                            "--network",
                            network,
                            "--cap-add",
                            "NET_ADMIN",
                            "--entrypoint",
                            "sh",
                            image,
                            "-c",
                            script,
                        ])
                    })
                })
                .collect();
            changes
                .into_iter()
                .map(|change| change.join().unwrap())
                .collect()
        })
    }
}

impl Drop for Split {
    fn drop(&mut self) {
        undone(self.routes("del"));
        log("the devnet is joined");
    }
}

/// A node held still until this is dropped.
struct Paused(&'static str);

impl Paused {
    fn new(node: &'static str) -> Self {
        docker(&["pause", node]).unwrap();
        log(&format!("{node} is paused"));
        Self(node)
    }
}

impl Drop for Paused {
    fn drop(&mut self) {
        undone(docker(&["unpause", self.0]));
    }
}

/// Someone who fills every momentum until this is dropped. Their blocks pay
/// three times the price: more than a party's first block for a send, which
/// pays twice the price, and less than the next one. Full momentums raise
/// the price by a tenth each.
struct Flood {
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Flood {
    /// The base plasma that a momentum has for user blocks.
    const MOMENTUM: u64 = 4_200_000;
    /// The bytes of data in a large block and in a small one. A large block
    /// that does not fit leaves room for several others, so small ones come
    /// at the end of each momentum. No call of the contract fits into what
    /// they leave: the smallest, a Create, takes 65,556 base plasma.
    const LARGE: usize = MAX_DATA;
    const SMALL: usize = 588;
    /// The base plasma of an Unlock.
    const UNLOCK: u64 = 84_380;

    const fn base(data: usize) -> u64 {
        21_000 + 68 * data as u64
    }

    /// Fill the momentums from `account`, which has sent nothing yet. When
    /// this returns, enough waits to fill the next one.
    fn new(account: Account) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let full = Arc::new(AtomicBool::new(false));
        let (stopped, filled) = (stop.clone(), full.clone());
        let thread = thread::spawn(move || {
            let (client, address) = (client(), account.address());
            let (mut newest, mut sent) = ([0; 32], 0);
            // The base plasma of the blocks that wait, the lowest first, and
            // whether the account could pay for all that should wait.
            let (mut waiting, mut able) = (VecDeque::new(), true);
            while !stopped.load(Ordering::Relaxed) {
                let lowest = sent - waiting.len() as u64 + 1;
                let blocks = client.account_blocks_by_height(&address, lowest, 64);
                let blocks = blocks.unwrap().into_iter();
                let taken = blocks.take_while(|block| block.confirmation.is_some());
                let taken = waiting.drain(..taken.count()).count();
                if taken > 0 && able {
                    let next = Self::fills(&waiting);
                    assert!(
                        next || !filled.load(Ordering::Relaxed),
                        "the node takes the blocks too slowly to fill the momentums"
                    );
                    filled.store(next, Ordering::Relaxed);
                }

                // The quote first: a momentum that comes in between gives back
                // plasma, and a block that acknowledges an older one has not
                // got it.
                let quote = client.plasma_quote(&address, USER_SEND, &address, &[]);
                let quote = quote.unwrap();
                let head = client.frontier_momentum().unwrap();
                let mut available = quote.available;
                // Two momentums' worth wait, so that none finds too few.
                able = loop {
                    if waiting.iter().sum::<u64>() >= 2 * Self::MOMENTUM {
                        break true;
                    }
                    let data = vec![0; Self::data_after(&waiting)];
                    let base = Self::base(data.len());
                    let fused = 3 * quote.required_fused * base / quote.base;
                    if fused > available {
                        break false;
                    }
                    let position = Position {
                        chain_id: head.chain_id,
                        previous_hash: newest,
                        height: sent + 1,
                        momentum_hash: head.hash,
                        momentum_height: head.height,
                    };
                    let block = Template::send(position, address, [0; 32], ZNN, data);
                    let block = account.sign(block.with_fused_plasma(fused)).unwrap();
                    client.publish(&block).unwrap();
                    (newest, sent) = (block.hash(), sent + 1);
                    waiting.push_back(base);
                    available -= fused;
                };
                sleep(Duration::from_millis(300));
            }
        });
        let flood = Self {
            stop,
            thread: Some(thread),
        };
        let started = Instant::now();
        while !full.load(Ordering::Relaxed) {
            assert!(started.elapsed() < Duration::from_secs(120), "no momentum");
            sleep(Duration::from_millis(300));
        }
        log("the momentums are full");
        flood
    }

    /// The bytes of data in the block that follows those in `waiting`. A
    /// momentum has large ones as long as they leave room for 8 small ones.
    /// A block that pays more takes the place of small ones then, and the
    /// next momentum begins with these.
    fn data_after(waiting: &VecDeque<u64>) -> usize {
        let left = waiting.iter().fold(Self::MOMENTUM, |left, base| {
            left.checked_sub(*base).unwrap_or(Self::MOMENTUM - base)
        });
        let (large, small) = (Self::base(Self::LARGE), Self::base(Self::SMALL));
        if left < small || left >= large + 8 * small {
            Self::LARGE
        } else {
            Self::SMALL
        }
    }

    /// Whether `waiting` leaves no room in the next momentum for a small
    /// block, also when both parties have an Unlock in it that pays more.
    fn fills(waiting: &VecDeque<u64>) -> bool {
        (0..=2).all(|unlocks| {
            let mut left = Self::MOMENTUM - unlocks * Self::UNLOCK;
            for base in waiting {
                let Some(rest) = left.checked_sub(*base) else {
                    break;
                };
                left = rest;
            }
            left < Self::base(Self::SMALL)
        })
    }
}

impl Drop for Flood {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let ended = self.thread.take().unwrap().join();
        log("nobody fills the momentums any more");
        assert!(ended.is_ok() || thread::panicking(), "the flood broke off");
    }
}

/// Someone who keeps the pools of the nodes full until this is dropped, each
/// block from an account that has none there. A node of go-zenon-v1 then
/// forgets the account that came first, whatever its blocks pay.
struct Crowd {
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
    /// How many of their own blocks were gone again before any momentum.
    gone: Arc<AtomicUsize>,
}

impl Crowd {
    /// Accounts for a pool that holds `pool` of them, with plasma from
    /// `sponsor`. Each comes again once two pools' worth of others came.
    fn accounts(sponsor: &Account, pool: usize) -> Vec<Account> {
        let accounts: Vec<Account> = (0..3 * pool)
            .map(|_| Account::from_seed(&mut random().unwrap()))
            .collect();
        let client = client();
        for account in &accounts {
            let data = abi::fuse(&account.address());
            let started = Instant::now();
            let quote = loop {
                let own = sponsor.address();
                let quote = client.plasma_quote(&own, USER_SEND, &PLASMA_CONTRACT, &data);
                let quote = quote.unwrap();
                if quote.available >= quote.required_fused {
                    break quote;
                }
                let waited = started.elapsed();
                assert!(waited < Duration::from_secs(120), "{quote:?}");
                sleep(POLL);
            };
            let chain_id = client.frontier_momentum().unwrap().chain_id;
            let position = client.next_position(chain_id, &sponsor.address()).unwrap();
            let amount = amount_from_u128(50 * ONE);
            let template = Template::send(position, PLASMA_CONTRACT, amount, QSR, data);
            let block = sponsor.sign(template.with_fused_plasma(quote.required_fused));
            client.publish(&block.unwrap()).unwrap();
        }
        for account in &accounts {
            let started = Instant::now();
            while client.fused_plasma(&account.address()).unwrap() == 0 {
                let waited = started.elapsed();
                assert!(waited < Duration::from_secs(120), "no plasma came");
                sleep(POLL);
            }
        }
        accounts
    }

    /// Fill a pool that holds `pool` accounts anew in each `pass`.
    fn new(accounts: Vec<Account>, pool: usize, pass: Duration) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let gone = Arc::new(AtomicUsize::new(0));
        let (stopped, forgotten) = (Arc::clone(&stop), Arc::clone(&gone));
        let thread = thread::spawn(move || {
            let (client, started) = (client(), Instant::now());
            let mut waiting = VecDeque::new();
            for (index, account) in accounts.iter().cycle().enumerate() {
                let due = pass * u32::try_from(index).unwrap() / u32::try_from(pool).unwrap();
                sleep(due.saturating_sub(started.elapsed()));
                if stopped.load(Ordering::Relaxed) {
                    break;
                }
                let own = account.address();
                // A momentum may come between two of these calls. The next
                // account follows soon.
                let sent = client.frontier_momentum().ok().and_then(|head| {
                    let quote = client.plasma_quote(&own, USER_SEND, &own, &[]).ok()?;
                    let position = client.next_position(head.chain_id, &own).ok()?;
                    let height = position.height;
                    let block = Template::send(position, own, [0; 32], ZNN, Vec::new());
                    let block = account.sign(block.with_fused_plasma(quote.required_fused));
                    client.publish(&block.ok()?).ok()?;
                    Some(height)
                });
                waiting.extend(sent.map(|height| (own, height)));
                if waiting.len() > pool + pool / 4 {
                    let (own, height) = waiting.pop_front().unwrap();
                    let there = client.account_blocks_by_height(&own, height, 1);
                    if there.is_ok_and(|blocks| blocks.is_empty()) {
                        forgotten.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        });
        Self {
            stop,
            thread: Some(thread),
            gone,
        }
    }
}

impl Drop for Crowd {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let ended = self.thread.take().unwrap().join();
        log("nobody fills the pools any more");
        assert!(ended.is_ok() || thread::panicking(), "the crowd broke off");
    }
}

/// How a party's note on what its Unlock pays starts.
const UNLOCK_PAYS: &str = "with the QSR fused for this account, its Unlock pays ";

/// What follows `start` in the first note of the running test that starts
/// with it.
fn noted(start: &str) -> Option<String> {
    let notes = lock(&NOTES);
    notes
        .iter()
        .find_map(|note| note.strip_prefix(start))
        .map(str::to_owned)
}

/// Print `line` after the seconds since the first line: what a split takes
/// depends on when the nodes find each other again.
fn log(line: &str) {
    static FIRST: LazyLock<Instant> = LazyLock::new(Instant::now);
    println!("{:>5} s  {line}", FIRST.elapsed().as_secs());
}

/// As [`round`], but a node may fail for a while, as one does that rolls
/// momentums back.
fn attempt(name: &str, runtime: &mut Runtime<Mailbox>) -> Option<Progress> {
    let result = runtime.round(unix_now());
    for note in runtime.take_notes() {
        let note = format!("{name}: {note}");
        log(&note);
        lock(&NOTES).push(note);
    }
    match result {
        Ok(progress) => Some(progress),
        Err(error) if error.is_transient() => {
            log(&format!("{name}: node error {error:?}"));
            None
        }
        Err(error) => panic!("{name}: {error:?}"),
    }
}

/// Run both parties until Bob has sent Alice the message about his entry. She
/// has not read it yet: her Unlock comes next.
fn fund_both(swap: &mut Swap) -> Runtime<Mailbox> {
    let mut bob = None;
    while noted("bob: sent ShortFunded").is_none() {
        assert!(
            unix_now() < swap.agreement.alice_unlock_deadline(),
            "the legs were not funded in time"
        );
        attempt("alice", &mut swap.alice);
        if bob.is_none() {
            bob = accept(swap, |mailbox| mailbox);
        }
        attempt("bob", bob.as_mut().expect("the offer is sent"));
        sleep(POLL);
    }
    bob.unwrap()
}

/// Run both parties until both finish.
fn finish(swap: &mut Swap, bob: &mut Runtime<Mailbox>) -> (Progress, Progress) {
    let limit = swap.agreement.long.expiry + 300;
    loop {
        let alice = attempt("alice", &mut swap.alice);
        let bob = attempt("bob", bob);
        if let (Some(alice), Some(bob)) = (alice, bob)
            && alice.finished()
            && bob.finished()
        {
            return (alice, bob);
        }
        assert!(unix_now() < limit, "the swap did not finish in time");
        sleep(POLL);
    }
}

#[test]
#[ignore = "needs a local go-zenon devnet; see the module documentation"]
fn both_parties_settle() {
    let _devnet = lock(&DEVNET);
    lock(&NOTES).clear();
    let (alice, bob, swap) = run(propose(), |mailbox| mailbox, |_| false);
    assert_eq!(ends(&alice), (LegEnd::Redeemed, LegEnd::Redeemed));
    assert_eq!(ends(&bob.unwrap()), (LegEnd::Redeemed, LegEnd::Redeemed));

    // Each Unlock paid what its party had been told before the start.
    drop(swap.alice);
    for (name, directory, unlock) in [
        ("alice", swap.alice_directory, Intent::UnlockShort),
        ("bob", swap.bob_directory, Intent::UnlockLong),
    ] {
        let journal = SessionJournal::open(&directory).unwrap();
        let mut sends = journal.prepared_sends().iter();
        let hash = sends.find(|send| send.intent == unlock).unwrap().hash;
        let block = client().account_block(&hash).unwrap().unwrap();
        let block: Value = serde_json::from_str(block.json.get()).unwrap();
        let [fused, base] =
            ["fusedPlasma", "basePlasma"].map(|field| block[field].as_u64().unwrap());
        assert_eq!(
            noted(&format!("{name}: {UNLOCK_PAYS}")),
            Some(format!("{} times the least price", fused / base))
        );
    }
}

/// Alice is in two swaps with one account of Bob's, and makes one entry. She can
/// pre-sign for it in both. But its lock is that of the first swap, so Bob's
/// second session locks nothing. The first swap settles.
#[test]
#[ignore = "needs a local go-zenon devnet; see the module documentation"]
fn one_entry_of_alice_does_not_pay_for_two_swaps() {
    let _devnet = lock(&DEVNET);
    lock(&NOTES).clear();
    let from = contract_height();
    let mut swap = propose();

    // The other agreement has the same long leg, and another `T`.
    let other = directory("bob-other");
    let seed = seed("PTLC_DEVNET_BOB_SEED");
    let keys = Keystore::generate(&other, Role::Bob, &seed, None).unwrap();
    let secret = SecretKey::from_slice(&[9; 32]).unwrap();
    let mut agreement = swap.agreement.clone();
    agreement.session = random().unwrap();
    agreement.adaptor = PublicKey::from_secret_key(&Secp256k1::signing_only(), &secret).serialize();
    agreement.bob.identity = keys.card().identity;
    agreement.short.lock_key = keys.card().lock_key;
    let terms = Terms::V1a(agreement.clone());
    let mail = directory("mailbox-other");
    let mut second = Runtime::new(
        SessionJournal::create(&other, Role::Bob, terms.clone()).unwrap(),
        keys,
        client(),
        None,
        Mailbox::open(&mail, Role::Bob).unwrap(),
        unix_now(),
    )
    .unwrap();

    let mut bob = None;
    let entry = loop {
        assert!(unix_now() < swap.agreement.bob_fund_deadline());
        attempt("alice", &mut swap.alice);
        if bob.is_none() {
            bob = accept(&swap, |mailbox| mailbox);
        }
        attempt("bob", bob.as_mut().expect("the offer is sent"));
        attempt("the other bob", &mut second);
        if noted("alice: sent LongFunded").is_some() {
            break swap.alice.session().own_entry().unwrap();
        }
        sleep(POLL);
    };
    let alice = Keystore::open(&swap.alice_directory).unwrap();
    let pre = v1a::pre_sign(
        &agreement,
        LegId::Long,
        &entry,
        alice.lock_secret(),
        &[7; 32],
    )
    .unwrap();
    assert!(v1a::verify_pre_signature(
        &agreement,
        LegId::Long,
        &entry,
        &pre
    ));
    let message = Body::LongFunded {
        entry_id: entry,
        pre_signature: pre,
    };
    let message = Envelope::seal(alice.identity(), &terms, Role::Alice, 1, message).unwrap();
    let mut letters = Mailbox::open(&mail, Role::Alice).unwrap();
    letters.send(&message).unwrap();

    let mut bob = bob.unwrap();
    let limit = agreement.long.expiry + 300;
    loop {
        assert!(unix_now() < limit, "the swaps did not end in time");
        let ended = [
            attempt("alice", &mut swap.alice),
            attempt("bob", &mut bob),
            attempt("the other bob", &mut second),
        ];
        assert_eq!(second.session().own_entry(), None);
        if let [Some(alice), Some(bob), Some(other)] = ended
            && [alice, bob, other].iter().all(Progress::finished)
        {
            assert_eq!(ends(&alice), (LegEnd::Redeemed, LegEnd::Redeemed));
            assert_eq!(ends(&bob), (LegEnd::Redeemed, LegEnd::Redeemed));
            assert_eq!(other.summary.short, LegEnd::NotFunded);
            break;
        }
        sleep(POLL);
    }
    assert!(noted("the other bob: sent Abort").is_some());
    // Two entries, and an Unlock of each.
    assert_eq!(contract_rules_hold(from), 4);
}

#[test]
#[ignore = "needs a local go-zenon devnet; see the module documentation"]
fn alice_reclaims_when_bob_never_funds() {
    let _devnet = lock(&DEVNET);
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

/// Alice loses her disk after her Create, and has a copy of her session from
/// before it. `run` does not go on from that, and names her entry. With her
/// keys and that name, she takes it back by hand.
#[test]
#[ignore = "needs a local go-zenon devnet; see the module documentation"]
fn a_lock_that_an_older_copy_does_not_know_is_taken_back_by_hand() {
    let _devnet = lock(&DEVNET);
    let from = contract_height();
    let mut swap = propose();
    let expiry = swap.agreement.long.expiry;
    let journal = swap.alice_directory.join("session-v1.journal");
    round("alice", &mut swap.alice);
    let older = std::fs::read(&journal).unwrap();
    // Bob accepts, and does nothing after that.
    let limit = Instant::now() + Duration::from_secs(150);
    let mut bob = None;
    let entry = loop {
        assert!(Instant::now() < limit, "Alice did not fund");
        if bob.is_none() {
            bob = accept(&swap, |mailbox| mailbox);
            if let Some(bob) = &mut bob {
                round("bob", bob);
            }
        }
        round("alice", &mut swap.alice);
        let entry = swap.alice.session().own_entry();
        if let Some(entry) = entry.filter(|id| client().ptlc_entry(id).unwrap().is_some()) {
            break entry;
        }
        sleep(POLL);
    };
    let Swap {
        alice,
        alice_directory,
        mailbox,
        ..
    } = swap;
    drop(alice);
    std::fs::write(&journal, older).unwrap();
    let mut alice = Runtime::new(
        SessionJournal::open(&alice_directory).unwrap(),
        Keystore::open(&alice_directory).unwrap(),
        client(),
        None,
        Mailbox::open(&mailbox, Role::Alice).unwrap(),
        unix_now(),
    )
    .unwrap();
    let refused = alice.round(unix_now()).unwrap_err();
    println!("alice: {refused}");
    let block = format!("block {}", entry.to_lower_hex_string());
    assert!(matches!(&refused, RuntimeError::OlderCopy(named) if *named == block));
    drop(alice);
    std::fs::remove_file(&journal).unwrap();

    let keys = Keystore::open(&alice_directory).unwrap();
    let step = || reclaim_by_hand(None, &keys, &client(), &entry);
    // The entry is there before a momentum has what the contract made of the
    // Create. Until then, a step waits.
    let settles = unix_now() + 60;
    loop {
        match step() {
            Ok(Step::Waits) => println!("alice: the contract's block waits for a momentum"),
            Err(ReclaimError::TooEarly(..)) => break,
            other => panic!("{other:?}"),
        }
        assert!(unix_now() < settles);
        sleep(POLL);
    }
    let limit = expiry + 300;
    let mut sent = (0, 0);
    loop {
        assert!(unix_now() < limit, "{sent:?}");
        match step() {
            Ok(Step::Done) => break,
            Ok(step) => {
                println!("alice: {step:?}");
                sent.0 += u32::from(matches!(step, Step::Reclaims(_)));
                sent.1 += u32::from(matches!(step, Step::Receives(_)));
            }
            Err(ReclaimError::TooEarly(..)) => assert_eq!(sent, (0, 0)),
            Err(error) => panic!("{error}"),
        }
        sleep(POLL);
    }
    assert_eq!(sent, (1, 1));
    assert!(client().ptlc_entry(&entry).unwrap().is_none());
    assert_eq!(step().unwrap(), Step::Done);
    assert!(contract_rules_hold(from) >= 2);
}

/// Bob loses his disk after his Create, and before he has told Alice of it. His
/// copy is from before his first message. `run` ends with it and names his entry.
/// He adopts that one, tells her, and answers her Unlock.
#[test]
#[ignore = "needs a local go-zenon devnet; see the module documentation"]
fn bob_answers_after_he_has_adopted_his_lock() {
    let _devnet = lock(&DEVNET);
    lock(&NOTES).clear();
    let mut swap = propose();
    let journal = swap.bob_directory.join("session-v1.journal");
    attempt("alice", &mut swap.alice);
    let mut bob = accept(&swap, |mailbox| mailbox).expect("the offer is sent");
    let older = std::fs::read(&journal).unwrap();
    let entry = loop {
        assert!(unix_now() < swap.agreement.bob_fund_deadline());
        attempt("alice", &mut swap.alice);
        attempt("bob", &mut bob);
        if let Some(entry) = bob.session().own_entry() {
            break entry;
        }
        sleep(POLL);
    };
    assert_eq!(noted("bob: sent ShortFunded"), None);
    drop(bob);
    std::fs::write(&journal, older).unwrap();
    let start = || {
        let journal = SessionJournal::open(&swap.bob_directory).unwrap();
        let keys = Keystore::open(&swap.bob_directory).unwrap();
        let mailbox = Mailbox::open(&swap.mailbox, Role::Bob).unwrap();
        Runtime::new(journal, keys, client(), None, mailbox, unix_now()).unwrap()
    };
    let refused = start().round(unix_now()).unwrap_err();
    println!("bob: {refused}");
    let block = format!("block {}", entry.to_lower_hex_string());
    assert!(matches!(&refused, RuntimeError::OlderCopy(named) if *named == block));

    let keys = Keystore::open(&swap.bob_directory).unwrap();
    // The node shows it among his blocks, so nobody has to know its id.
    let terms = Terms::V1a(swap.agreement.clone());
    assert_eq!(
        find(&terms, &keys, &client(), unix_now()).unwrap(),
        Some(entry)
    );
    loop {
        let mut journal = SessionJournal::open(&swap.bob_directory).unwrap();
        match adopt(&mut journal, &keys, &client(), &entry, unix_now()) {
            Err(error @ (AdoptError::Unknown | AdoptError::TooFresh(..))) => {
                println!("bob: {error}");
            }
            adopted => break adopted.unwrap(),
        }
        assert!(unix_now() < swap.agreement.alice_unlock_deadline());
        sleep(POLL);
    }
    let mut bob = start();
    let (alice, bob) = finish(&mut swap, &mut bob);
    assert!(noted("bob: sent ShortFunded").is_some());
    assert_eq!(ends(&alice), (LegEnd::Redeemed, LegEnd::Redeemed));
    assert_eq!(ends(&bob), (LegEnd::Redeemed, LegEnd::Redeemed));
}

#[test]
#[ignore = "needs a local go-zenon devnet; see the module documentation"]
fn alice_does_not_unlock_after_her_deadline_and_both_reclaim() {
    let _devnet = lock(&DEVNET);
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
    let _devnet = lock(&DEVNET);
    lock(&NOTES).clear();
    let mut swap = propose();
    // Alice's first block, her long Create, pays one unit of plasma, so the
    // node refuses it until the runtime replaces it.
    swap.alice.underpay_next_block();
    let (alice, bob, _) = run(swap, |mailbox| mailbox, |_| false);
    assert_eq!(ends(&alice), (LegEnd::Redeemed, LegEnd::Redeemed));
    assert_eq!(ends(&bob.unwrap()), (LegEnd::Redeemed, LegEnd::Redeemed));
    let notes = lock(&NOTES);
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
    let _devnet = lock(&DEVNET);
    lock(&NOTES).clear();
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
        confirmations: 1,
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
    assert_eq!(
        noted(&format!("bob: {UNLOCK_PAYS}")).as_deref(),
        Some("2 times the least price, with proof of work")
    );
    let notes = lock(&NOTES);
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
    let _devnet = lock(&DEVNET);
    lock(&NOTES).clear();
    // The relayer's search can take a minute on a slow machine.
    let windows = Windows {
        confirmations: 1,
        short_after: 900,
        long_after_short: 500,
        timing: Timing {
            confirm: 40,
            skew: 10,
            alice_window: 600,
            bob_window: 400,
        },
    };
    let mut swap = propose_with(windows);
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

/// A reorganization drops Alice's Unlock after Bob has read `t` in it, and
/// her deadline has passed by then. go-zenon does not put the Unlock back,
/// so if she stayed silent, Bob would take the long leg and reclaim his own.
///
/// Alice's node is on the side of the split with one of the three pillars.
/// That pillar stops once it has confirmed the Unlock, so the other side
/// gets ahead, and the Unlock stays shallower than the agreed depth.
#[test]
#[ignore = "splits a local go-zenon devnet; see the module documentation"]
fn an_unlock_that_a_reorganization_drops_past_her_deadline_goes_out_again() {
    let _devnet = lock(&DEVNET);
    lock(&NOTES).clear();
    all_together();
    let contract_from = contract_height();
    let mut swap = propose_with(Windows {
        confirmations: 3,
        short_after: 600,
        long_after_short: 250,
        timing: Timing {
            confirm: 180,
            skew: 10,
            alice_window: 200,
            bob_window: 60,
        },
    });
    let mut bob = fund_both(&mut swap);
    let deadline = swap.agreement.alice_unlock_deadline();
    // The nodes then have 150 seconds to find each other and roll back.
    let latest = deadline + 40;
    let client = client();

    let split = Split::new(2);
    assert!(unix_now() < deadline - 20, "the split took too long");
    let mut unlock = None;
    let confirmed = loop {
        attempt("alice", &mut swap.alice);
        attempt("bob", &mut bob);
        if unlock.is_none()
            && let Some(prepared) = noted("alice: prepared UnlockShort ")
        {
            let newest = client.frontier_account_block(&swap.agreement.alice.account);
            let hash = newest.unwrap().unwrap().hash;
            assert!(hash.to_lower_hex_string().starts_with(&prepared));
            unlock = Some(hash);
        }
        let block = unlock.and_then(|hash| client.account_block(&hash).unwrap());
        if let Some(confirmation) = block.and_then(|block| block.confirmation) {
            break confirmation;
        }
        assert!(unix_now() < latest, "no momentum took the Unlock in time");
        sleep(POLL);
    };
    let still = Paused::new(NODES[2]);
    // The pillar may have added momentums before it stopped.
    let unlock = client.account_block(&unlock.unwrap()).unwrap().unwrap();
    let depth = unlock.confirmation.unwrap().confirmations;
    assert!(depth < swap.agreement.confirmations, "{depth} deep already");
    while noted("bob: prepared UnlockLong").is_none()
        || unix_now() <= deadline
        || height(NODES[0]) < client.frontier_momentum().unwrap().height + 2
    {
        attempt("alice", &mut swap.alice);
        attempt("bob", &mut bob);
        assert!(unix_now() < latest, "the other side did not get ahead");
        sleep(POLL);
    }
    drop(split);
    // The pillar would add momentums to its own branch until the nodes have
    // found each other, and the Unlock could reach the agreed depth there.
    let taken = Some(confirmed.momentum_hash);
    while client.momentum_hash_at(confirmed.momentum_height).unwrap() == taken {
        attempt("alice", &mut swap.alice);
        attempt("bob", &mut bob);
        assert!(
            unix_now() < swap.agreement.short.expiry,
            "the momentum with the Unlock was not rolled back"
        );
        sleep(POLL);
    }
    drop(still);

    let (alice, bob) = finish(&mut swap, &mut bob);
    assert_eq!(ends(&alice), (LegEnd::Redeemed, LegEnd::Redeemed));
    assert_eq!(ends(&bob), (LegEnd::Redeemed, LegEnd::Redeemed));
    assert!(contract_rules_hold(contract_from) >= 2);
}

/// A node cut off from the chain still takes blocks. An Unlock given to it
/// may reach the chain only after the expiry, with `t` in it, so Alice keeps
/// hers until the node has caught up.
#[test]
#[ignore = "splits a local go-zenon devnet; see the module documentation"]
fn alice_keeps_her_unlock_while_her_node_is_cut_off() {
    let _devnet = lock(&DEVNET);
    lock(&NOTES).clear();
    all_together();
    let contract_from = contract_height();
    let mut swap = propose_with(Windows {
        short_after: 420,
        ..Windows::default()
    });
    let mut bob = fund_both(&mut swap);
    let client = client();

    let split = Split::new(3);
    let lag = Terms::V1a(swap.agreement.clone()).momentum_lag();
    while unix_now() - client.frontier_momentum().unwrap().timestamp as i64 <= lag {
        sleep(POLL);
    }
    // The node needs most of the time left to find its peers again.
    let latest = swap.agreement.alice_unlock_deadline() - 90;
    assert!(unix_now() < latest, "the split took too long");
    for _ in 0..5 {
        attempt("alice", &mut swap.alice);
        attempt("bob", &mut bob);
        sleep(POLL);
    }
    assert_eq!(noted("alice: prepared UnlockShort"), None);
    assert!(noted("alice: holding UnlockShort: it reveals `t`").is_some());
    drop(split);

    let (alice, bob) = finish(&mut swap, &mut bob);
    assert_eq!(ends(&alice), (LegEnd::Redeemed, LegEnd::Redeemed));
    assert_eq!(ends(&bob), (LegEnd::Redeemed, LegEnd::Redeemed));
    assert!(contract_rules_hold(contract_from) >= 2);
}

/// Alice's node has no pillar for a peer any more. It still follows the chain,
/// through another node that is none, and takes her blocks, but the original
/// node passes on no block that it got from a peer. Her Unlock would show `t`
/// and get nowhere. Her runtime has started since, perhaps with another node:
/// it tries the way with a block that moves nothing, and unlocks once that got
/// into a momentum.
///
/// With go-zenon-v1, the node between them passes the trial on, and then her
/// Unlock too, so she need not wait for a pillar.
#[test]
#[ignore = "splits a local go-zenon devnet; see the module documentation"]
fn alice_keeps_t_while_no_pillar_is_a_peer_of_her_node() {
    let _devnet = lock(&DEVNET);
    lock(&NOTES).clear();
    all_together();
    let contract_from = contract_height();
    let mut swap = propose_with(Windows {
        short_after: 720,
        ..Windows::default()
    });
    let mut bob = fund_both(&mut swap);
    let client = client();

    // The last of the nodes keeps its peers.
    let split = Split::between(vec![(0, 3), (1, 3), (2, 3)]);
    // The old runtime holds the session until it is gone.
    drop(swap.alice);
    swap.alice = Runtime::new(
        SessionJournal::open(&swap.alice_directory).unwrap(),
        Keystore::open(&swap.alice_directory).unwrap(),
        crate::client(),
        None,
        Mailbox::open(&swap.mailbox, Role::Alice).unwrap(),
        unix_now(),
    )
    .unwrap();
    let latest = swap.agreement.alice_unlock_deadline() - 120;
    while noted("alice: holding UnlockShort: first a trial").is_none() {
        assert!(unix_now() < latest, "she did not try the way in time");
        attempt("alice", &mut swap.alice);
        sleep(POLL);
    }
    if passes_on() {
        while noted("alice: UnlockShort confirmed").is_none() {
            assert!(unix_now() < latest, "nobody passed her blocks on");
            attempt("alice", &mut swap.alice);
            attempt("bob", &mut bob);
            sleep(POLL);
        }
        let peers = ask(NODES[3], "stats.networkInfo")["numPeers"].take();
        assert_eq!(peers, 1, "her node found a pillar again");
    } else {
        let own = swap.agreement.alice.account;
        let trial = client.frontier_account_block(&own).unwrap().unwrap();
        assert!(trial.confirmation.is_none());
        // Four momentums, and none has it. She counts them from the round in
        // which she saw the trial at her node, and several can come at once
        // after the split. So she may say it a little later.
        let height = client.frontier_momentum().unwrap().height;
        while client.frontier_momentum().unwrap().height < height + 4
            || noted("alice: no momentum has taken trial").is_none()
        {
            assert!(unix_now() < latest, "she does not see that it waits");
            attempt("alice", &mut swap.alice);
            attempt("bob", &mut bob);
            sleep(POLL);
        }
        let top = client.frontier_account_block(&own).unwrap().unwrap();
        assert!(top.confirmation.is_none() && top.height == trial.height);
        assert_eq!(noted("alice: prepared UnlockShort"), None);
    }
    drop(split);

    let (alice, bob) = finish(&mut swap, &mut bob);
    assert_eq!(ends(&alice), (LegEnd::Redeemed, LegEnd::Redeemed));
    assert_eq!(ends(&bob), (LegEnd::Redeemed, LegEnd::Redeemed));
    assert!(contract_rules_hold(contract_from) >= 2);
}

/// The parties' node has no pillar for a peer from the first Unlock on until
/// the end. Both give their blocks to a second node too, which has all three.
/// The swap settles all the same.
#[test]
#[ignore = "splits a local go-zenon devnet; see the module documentation"]
fn a_second_node_gets_the_blocks_to_the_pillars() {
    let _devnet = lock(&DEVNET);
    lock(&NOTES).clear();
    all_together();
    let contract_from = contract_height();
    let mut swap = propose_with(Windows {
        short_after: 720,
        ..Windows::default()
    });
    let mut bob = fund_both(&mut swap);

    let split = Split::between(vec![(0, 3), (1, 3), (2, 3)]);
    let second = Forward::to(NODES[4]);
    for runtime in [&mut swap.alice, &mut bob] {
        let node = NomClient::new(&second.url, spread::LIMITS).unwrap();
        runtime.also_send_to(vec![node]).unwrap();
        assert_eq!(runtime.take_notes(), Vec::<String>::new());
    }
    let (alice, bob) = finish(&mut swap, &mut bob);
    assert_eq!(ends(&alice), (LegEnd::Redeemed, LegEnd::Redeemed));
    assert_eq!(ends(&bob), (LegEnd::Redeemed, LegEnd::Redeemed));
    assert_eq!(noted("alice: no momentum takes"), None);
    let peers = ask(NODES[3], "stats.networkInfo")["numPeers"].take();
    assert_eq!(peers, 1, "their node found a pillar again");
    drop(split);
    assert!(contract_rules_hold(contract_from) >= 2);
}

/// Bob's node is cut off from all others right after he has told Alice of his
/// entry. She unlocks it with a node of her own, and he does not see that. He
/// takes `t` from a second node, which he does not trust, and gives his own
/// Unlock to it. It is confirmed while his node still knows nothing of all this.
#[test]
#[ignore = "splits a local go-zenon devnet; see the module documentation"]
fn a_second_node_shows_bob_the_unlock() {
    let _devnet = lock(&DEVNET);
    lock(&NOTES).clear();
    all_together();
    let contract_from = contract_height();
    let mut swap = propose_with(Windows {
        short_after: 720,
        long_after_short: 600,
        ..Windows::default()
    });
    let mut bob = fund_both(&mut swap);
    let elsewhere = Forward::to(NODES[0]);
    let second = Forward::to(NODES[4]);
    let node = |forward: &Forward| NomClient::new(&forward.url, spread::LIMITS).unwrap();
    // The old runtime holds the session until it is gone.
    drop(swap.alice);
    swap.alice = Runtime::new(
        SessionJournal::open(&swap.alice_directory).unwrap(),
        Keystore::open(&swap.alice_directory).unwrap(),
        node(&elsewhere),
        None,
        Mailbox::open(&swap.mailbox, Role::Alice).unwrap(),
        unix_now(),
    )
    .unwrap();
    bob.also_send_to(vec![node(&second)]).unwrap();
    assert_eq!(bob.take_notes(), Vec::<String>::new());

    let split = Split::between(vec![(0, 3), (1, 3), (2, 3), (3, 4)]);
    let latest = swap.agreement.long.expiry - 60;
    let mut alice = None;
    while !alice.is_some_and(|progress: Progress| progress.finished()) {
        assert!(unix_now() < latest, "Alice did not finish in time");
        alice = attempt("alice", &mut swap.alice);
        attempt("bob", &mut bob);
        sleep(POLL);
    }
    let shown = "bob: further NoM node 1 has shown the peer's Unlock";
    while noted(shown).is_none() || noted("bob: prepared UnlockLong").is_none() {
        assert!(
            unix_now() < latest,
            "Bob did not learn of the Unlock in time"
        );
        attempt("bob", &mut bob);
        sleep(POLL);
    }
    // The others have it in a momentum, and his node does not know.
    let own = swap.agreement.bob.account;
    let confirmed = |client: &NomClient| {
        let top = client.frontier_account_block(&own).unwrap().unwrap();
        top.confirmation.map(|_| top.height)
    };
    let before = confirmed(&client());
    assert_eq!(before, None, "his node confirmed the Unlock by itself");
    let others = node(&second);
    while confirmed(&others).is_none() {
        assert!(
            unix_now() < latest,
            "Bob's Unlock was not confirmed in time"
        );
        attempt("bob", &mut bob);
        sleep(POLL);
    }
    assert_eq!(confirmed(&client()), None);
    drop(split);

    let (alice, bob) = finish(&mut swap, &mut bob);
    assert_eq!(ends(&alice), (LegEnd::Redeemed, LegEnd::Redeemed));
    assert_eq!(ends(&bob), (LegEnd::Redeemed, LegEnd::Redeemed));
    assert!(!alice.loss && !bob.loss);
    assert!(contract_rules_hold(contract_from) >= 2);
}

/// A reorganization deeper than the agreed depth takes both Creates away
/// before Alice has unlocked. Her session still asks for the Unlock, which
/// would show Bob `t` for an entry that no longer exists. She keeps it back,
/// although her runtime was not running when it happened.
///
/// The parties' node is on the side of the split with two of the three
/// pillars: on a branch that one of them makes alone, neither party would give
/// anything. Both pillars stop once they have confirmed both Creates as deep as
/// agreed, so the other side gets ahead.
#[test]
#[ignore = "splits a local go-zenon devnet; see the module documentation"]
fn alice_keeps_t_after_a_deep_reorganization() {
    let _devnet = lock(&DEVNET);
    lock(&NOTES).clear();
    all_together();
    let mut swap = propose_with(Windows {
        short_after: 1_500,
        long_after_short: 250,
        timing: Timing {
            confirm: 180,
            skew: 10,
            alice_window: 300,
            bob_window: 60,
        },
        ..Windows::default()
    });
    let deadline = swap.agreement.alice_unlock_deadline();
    let client = client();

    // The pillar that is alone keeps the last of the nodes for a peer.
    let here = [1, 2, 3];
    let pairs = [0, 4].map(|there| here.map(|node| (there.min(node), there.max(node))));
    let split = Split::between(pairs.into_iter().flatten().collect());
    swap.alice.withhold(Intent::UnlockShort);
    let mut bob = fund_both(&mut swap);
    let unlocks = |action: &Action| match action {
        Action::Publish(publish) => publish.intent() == Intent::UnlockShort,
        _ => false,
    };
    while !swap.alice.session().actions().iter().any(unlocks) {
        assert!(
            unix_now() < deadline,
            "Alice did not see Bob's entry in time"
        );
        attempt("alice", &mut swap.alice);
        attempt("bob", &mut bob);
        sleep(POLL);
    }
    let creates = [&swap.agreement.alice, &swap.agreement.bob].map(|party| {
        let create = client.frontier_account_block(&party.account);
        let create = create.unwrap().unwrap();
        assert!(client.ptlc_entry(&create.hash).unwrap().is_some());
        (create.hash, create.confirmation.unwrap())
    });
    drop((swap.alice, bob));
    let still = [1, 2].map(|pillar| Paused::new(NODES[pillar]));
    while height(NODES[0]) < client.frontier_momentum().unwrap().height + 2 {
        assert!(unix_now() < deadline, "the other side did not get ahead");
        sleep(POLL);
    }
    drop(split);
    for (_, confirmed) in &creates {
        let taken = Some(confirmed.momentum_hash);
        while client.momentum_hash_at(confirmed.momentum_height).unwrap() == taken {
            assert!(unix_now() < deadline, "a Create was not rolled back");
            sleep(POLL);
        }
    }
    drop(still);
    log("both Creates are rolled back");

    let mut alice = Runtime::new(
        SessionJournal::open(&swap.alice_directory).unwrap(),
        Keystore::open(&swap.alice_directory).unwrap(),
        crate::client(),
        None,
        Mailbox::open(&swap.mailbox, Role::Alice).unwrap(),
        unix_now(),
    )
    .unwrap();
    // One pillar alone has made the newest momentums, and she waits for that first.
    while noted("alice: holding UnlockShort: momentum ").is_none() {
        assert!(unix_now() < deadline, "Alice did not see what is gone");
        attempt("alice", &mut alice);
        sleep(POLL);
    }
    assert!(alice.session().actions().iter().any(unlocks));
    assert!(
        unix_now() < deadline,
        "her deadline alone would keep it back"
    );
    let held = noted("alice: holding UnlockShort: momentum ").unwrap();
    assert!(held.contains("a reorganization deeper"), "{held}");
    assert_eq!(noted("alice: prepared UnlockShort"), None);
    for (create, _) in &creates {
        assert!(client.ptlc_entry(create).unwrap().is_none());
    }

    drop(alice);
    let report = recheck(&swap.alice_directory, &client, None).unwrap();
    println!("alice: recheck {report:?}");
    assert!(report.reorganized.is_some());
    assert_eq!(report.lost.len(), 2, "{report:?}");
}

/// Settle a swap whose Unlocks go out while someone fills the momentums.
/// `start` starts the flood from the account it gets, and has both legs
/// funded.
fn settle_in_full_momentums(start: fn(&mut Swap, Account) -> (Flood, Runtime<Mailbox>)) {
    lock(&NOTES).clear();
    let contract_from = contract_height();
    let flooder = Account::from_seed(&mut random().unwrap());
    let [alice, sponsor] = ["PTLC_DEVNET_ALICE_SEED", "PTLC_DEVNET_BOB_SEED"]
        .map(|name| Account::from_seed(&mut seed(name)));
    // Another flood may have left the price high, and Bob's plasma pays for
    // about 23 times the least price. Each empty momentum lowers it by a
    // twentieth.
    let started = Instant::now();
    loop {
        let (client, own) = (client(), flooder.address());
        let quote = client.plasma_quote(&own, USER_SEND, &own, &[]).unwrap();
        if 10 * quote.required_fused <= 12 * quote.base {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(900),
            "still {quote:?}"
        );
        sleep(POLL);
    }
    ensure_plasma(&alice, &sponsor);
    fuse(&sponsor, &flooder, 40_000);
    let mut swap = propose_with(Windows {
        short_after: 600,
        ..Windows::default()
    });
    let (flood, mut bob) = start(&mut swap, flooder);
    while noted("alice: UnlockShort confirmed").is_none()
        || noted("bob: UnlockLong confirmed").is_none()
    {
        let late = unix_now() >= swap.agreement.short.expiry;
        assert!(!late, "no momentum took both Unlocks in time");
        attempt("alice", &mut swap.alice);
        attempt("bob", &mut bob);
        sleep(POLL);
    }
    drop(flood);

    let (alice, bob) = finish(&mut swap, &mut bob);
    assert_eq!(ends(&alice), (LegEnd::Redeemed, LegEnd::Redeemed));
    assert_eq!(ends(&bob), (LegEnd::Redeemed, LegEnd::Redeemed));
    assert!(contract_rules_hold(contract_from) >= 2);
}

/// Bob can fill the momentums once Alice's Unlock shows `t`. Were it to wait
/// until his entry expires, he would take the long leg with `t` and reclaim
/// his own. Her Unlock pays too much for that from the start, and so does
/// his. Neither needs a bid. Bob's may get one all the same, if it came just
/// too late for a full momentum. Hers pays more than any bid could add to.
#[test]
#[ignore = "fills the momentums of a local go-zenon devnet; see the module documentation"]
fn full_momentums_do_not_hold_back_an_unlock() {
    let _devnet = lock(&DEVNET);
    settle_in_full_momentums(|swap, flooder| {
        let bob = fund_both(swap);
        (Flood::new(flooder), bob)
    });
    assert_eq!(noted("alice: replaced waiting UnlockShort"), None);
}

/// The momentums are full from the first send on. They pass over each
/// party's Create, which then pays more.
#[test]
#[ignore = "fills the momentums of a local go-zenon devnet; see the module documentation"]
fn full_momentums_make_a_send_pay_more() {
    let _devnet = lock(&DEVNET);
    settle_in_full_momentums(|swap, flooder| {
        let flood = Flood::new(flooder);
        let bob = fund_both(swap);
        (flood, bob)
    });
    assert!(noted("alice: replaced waiting CreateLong").is_some());
    assert!(noted("bob: replaced waiting CreateShort").is_some());
}

/// The pools of all nodes are full from the first send until both parties
/// have their Unlocks in the chain.
#[test]
#[ignore = "needs a devnet whose nodes have small pools; see the module documentation"]
fn a_swap_gets_through_pools_that_are_always_full() {
    let _devnet = lock(&DEVNET);
    lock(&NOTES).clear();
    let number = |name: &str| env::var(name).ok().map(|text| text.parse().unwrap());
    let pool = number("PTLC_DEVNET_POOL").expect("set PTLC_DEVNET_POOL") as usize;
    let pass = Duration::from_millis(number("PTLC_DEVNET_POOL_MS").unwrap_or(5_000));
    let sponsor = Account::from_seed(&mut seed("PTLC_DEVNET_BOB_SEED"));
    let accounts = Crowd::accounts(&sponsor, pool);
    let contract_from = contract_height();
    let mut swap = propose_with(Windows {
        short_after: 600,
        ..Windows::default()
    });
    let crowd = Crowd::new(accounts, pool, pass);
    let mut bob = fund_both(&mut swap);
    while noted("alice: UnlockShort confirmed").is_none()
        || noted("bob: UnlockLong confirmed").is_none()
    {
        let late = unix_now() >= swap.agreement.short.expiry;
        assert!(!late, "no momentum took both Unlocks in time");
        attempt("alice", &mut swap.alice);
        attempt("bob", &mut bob);
        sleep(POLL);
    }
    let gone = crowd.gone.load(Ordering::Relaxed);
    drop(crowd);
    log(&format!(
        "{gone} blocks of others were gone before a momentum"
    ));
    assert!(gone >= pool, "the pools were not full");

    let (alice, bob) = finish(&mut swap, &mut bob);
    assert_eq!(ends(&alice), (LegEnd::Redeemed, LegEnd::Redeemed));
    assert_eq!(ends(&bob), (LegEnd::Redeemed, LegEnd::Redeemed));
    assert!(contract_rules_hold(contract_from) >= 2);
}
