//! What a party does that has lost its session directory, with the `ptlc-swap`
//! command as the guide has it (`docs/DEVNET_SWAP.md`, "A lost directory"), on a
//! local go-zenon devnet and, for v1b, Bitcoin Core regtest.
//!
//! Ignored by default. The party's directory is deleted while its lock is out.
//! What it has left is a copy from right after `keygen`, which has the keys and
//! no agreement, and the files of the swap. Nobody tells a command which entry
//! or transaction it is about.
//!
//! ```text
//! PTLC_DEVNET_RPC=http://127.0.0.1:35997 \
//! PTLC_DEVNET_ALICE_SEED=<hex> PTLC_DEVNET_BOB_SEED=<hex> \
//! cargo test --test devnet_lost -- --ignored --nocapture --test-threads 1
//! ```
//!
//! Both accounts need fused QSR, Alice ZNN and Bob QSR. The tests whose names
//! have `bitcoin` also need `PTLC_BITCOIN_RPC` and `PTLC_BITCOIN_COOKIE`: a
//! regtest node with `-txindex=1` and a mature wallet named `alice`. They mine a
//! block every two seconds meanwhile.

use std::{
    env,
    fs::{self, DirBuilder, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{self, Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle, sleep},
    time::{Duration, Instant},
};

use ptlc_swap_engine::btc::BitcoinClient;
use serde_json::json;

const BINARY: &str = env!("CARGO_BIN_EXE_ptlc-swap");

fn variable(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("set {name}"))
}

fn write_private(path: &Path, text: &str) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(text.as_bytes()).unwrap();
}

/// A regtest node that finds a block every two seconds until this is dropped.
struct Miner {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

fn bitcoin(wallet: Option<&str>) -> BitcoinClient {
    let cookie = variable("PTLC_BITCOIN_COOKIE");
    BitcoinClient::new(&variable("PTLC_BITCOIN_RPC"), Path::new(&cookie), wallet).unwrap()
}

/// A new P2TR address of the wallet, which is made if it is not there.
fn address(wallet: &str) -> String {
    let node = bitcoin(None);
    if node.call("loadwallet", json!([wallet])).is_err() {
        let _ = node.call("createwallet", json!([wallet]));
    }
    let address = bitcoin(Some(wallet)).wallet_call("getnewaddress", json!(["", "bech32m"]));
    address.unwrap().as_str().unwrap().to_owned()
}

impl Miner {
    fn new() -> Self {
        // Nobody of the swap gets the rewards, as it would be elsewhere.
        let (stop, to) = (Arc::new(AtomicBool::new(false)), address("miner"));
        let stopped = Arc::clone(&stop);
        let thread = thread::spawn(move || {
            let node = bitcoin(None);
            while !stopped.load(Ordering::Relaxed) {
                node.call("generatetoaddress", json!([1, to])).unwrap();
                sleep(Duration::from_secs(2));
            }
        });
        Self {
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for Miner {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.thread.take().map(JoinHandle::join);
    }
}

/// One swap in a folder of its own, with the files that the guide makes.
struct Swap {
    folder: PathBuf,
    miner: Option<Miner>,
    /// When the terms were made.
    started: Instant,
    running: [Option<Child>; 2],
}

const PARTIES: [&str; 2] = ["alice", "bob"];

impl Swap {
    /// Up to the offer and its acceptance, and with both processes going. Each
    /// party has a copy of its directory from right after `keygen`.
    fn new(on_bitcoin: bool, pace: &[&str]) -> Self {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let number = COUNT.fetch_add(1, Ordering::Relaxed);
        let folder = env::temp_dir().join(format!("ptlc-lost-{}-{number}", process::id()));
        DirBuilder::new().mode(0o700).create(&folder).unwrap();
        let mut swap = Self {
            folder,
            miner: on_bitcoin.then(Miner::new),
            started: Instant::now(),
            running: [None, None],
        };
        for party in PARTIES {
            let seed = variable(&format!("PTLC_DEVNET_{}_SEED", party.to_uppercase()));
            write_private(&swap.path(&format!("{party}.seed")), seed.trim());
            let mut words = vec!["keygen", "--dir", party, "--role", party];
            let seed = format!("{party}.seed");
            words.extend(["--account-seed-file", &seed]);
            let address = on_bitcoin.then(|| address(party));
            if let Some(address) = &address {
                words.extend(["--bitcoin-address", address]);
            }
            swap.keeps(&words, &format!("{party}.card"));
            let copy = swap.path(&format!("{party}-copy"));
            DirBuilder::new().mode(0o700).create(&copy).unwrap();
            fs::copy(
                swap.path(party).join("keys-v1.json"),
                copy.join("keys-v1.json"),
            )
            .unwrap();
        }
        let gives = if on_bitcoin { "0.002 BTC" } else { "2 ZNN" };
        swap.started = Instant::now();
        let terms = ["terms", "--give", gives, "--get", "30 QSR"];
        let nodes = swap.nodes();
        let nodes: Vec<&str> = nodes.iter().map(String::as_str).collect();
        swap.keeps(&[&terms, &nodes[..], pace].concat(), "terms.json");
        let limits = ["limits", "--give", "30 QSR", "--get", gives];
        let network = ["--bitcoin-network", "regtest"];
        swap.keeps(&[&limits, &network[..], pace].concat(), "bob.limits");
        let offer = ["offer", "--dir", "alice", "--peer", "bob.card"];
        let offer = [&offer[..], &["--terms", "terms.json"]].concat();
        swap.keeps(&offer, "alice.agreement");
        swap.runs("alice", "alice");
        let accept = ["accept", "--dir", "bob"];
        swap.keeps(&[&accept[..], &OFFER].concat(), "bob.agreement");
        swap.runs("bob", "bob");
        swap
    }

    fn path(&self, name: &str) -> PathBuf {
        self.folder.join(name)
    }

    /// The options that name the nodes.
    fn nodes(&self) -> Vec<String> {
        let mut nodes = vec!["--rpc".to_owned(), variable("PTLC_DEVNET_RPC")];
        nodes.extend(self.bitcoin_node());
        nodes
    }

    fn bitcoin_node(&self) -> Vec<String> {
        if self.miner.is_none() {
            return Vec::new();
        }
        vec![
            "--bitcoin-rpc".to_owned(),
            variable("PTLC_BITCOIN_RPC"),
            "--bitcoin-cookie".to_owned(),
            variable("PTLC_BITCOIN_COOKIE"),
        ]
    }

    fn command(&self, words: &[&str]) -> Command {
        let mut command = Command::new(BINARY);
        command.args(words).current_dir(&self.folder);
        command
    }

    /// What the command says, on both outputs, and whether it succeeds.
    fn says(&self, words: &[&str]) -> (bool, String) {
        println!("$ ptlc-swap {}", words.join(" "));
        let output = self.command(words).output().unwrap();
        let text = [output.stdout, output.stderr].concat();
        let text = String::from_utf8(text).unwrap();
        println!("{text}");
        (output.status.success(), text)
    }

    /// Keep what the command prints in a file, as `> file` does.
    fn keeps(&self, words: &[&str], file: &str) {
        let output = self.command(words).output().unwrap();
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{}: {error}", words.join(" "));
        fs::write(self.path(file), output.stdout).unwrap();
    }

    /// Start `run` for the party from this directory, with its output in a log.
    fn runs(&mut self, party: &str, directory: &str) {
        let log = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.path(&format!("{directory}.log")))
            .unwrap();
        let mut command = self.command(&["run", "--dir", directory, "--mailbox", "mail"]);
        command.args(self.nodes());
        if self.miner.is_some() && party == "alice" {
            command.args(["--bitcoin-wallet", "alice"]);
        }
        command.stdout(log.try_clone().unwrap()).stderr(log);
        let child = command.stdin(Stdio::null()).spawn().unwrap();
        self.running[index(party)] = Some(child);
    }

    fn log(&self, directory: &str) -> String {
        fs::read_to_string(self.path(&format!("{directory}.log"))).unwrap_or_default()
    }

    /// Wait until the log of this directory has the text.
    fn waits_for(&self, directory: &str, text: &str) {
        let limit = Instant::now() + Duration::from_secs(180);
        while !self.log(directory).contains(text) {
            let logs = PARTIES.map(|party| self.log(party)).join("\n");
            assert!(Instant::now() < limit, "no {text:?} in:\n{logs}");
            sleep(Duration::from_millis(100));
        }
    }

    /// The party's process ends without a word.
    fn kills(&mut self, party: &str) {
        let mut child = self.running[index(party)].take().unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
    }

    /// Its directory is gone too.
    fn loses(&mut self, party: &str) {
        self.kills(party);
        println!("{}", self.log(party));
        fs::remove_dir_all(self.path(party)).unwrap();
    }

    /// Wait until so many seconds have passed since the terms were made.
    fn waits_until(&self, second: u64) {
        let at = Duration::from_secs(second);
        sleep(at.saturating_sub(self.started.elapsed()));
    }

    /// Both processes end well, and each party has what the other locked.
    fn settles(&mut self, logs: [&str; 2]) {
        let limit = Instant::now() + Duration::from_secs(400);
        for (party, directory) in PARTIES.iter().zip(logs) {
            let mut child = self.running[index(party)].take().unwrap();
            let status = loop {
                match child.try_wait().unwrap() {
                    Some(status) => break status,
                    None if Instant::now() > limit => {
                        child.kill().unwrap();
                        panic!("{party} goes on:\n{}", self.log(directory));
                    }
                    None => sleep(Duration::from_millis(500)),
                }
            };
            let log = self.log(directory);
            println!("{log}");
            assert!(status.success(), "{party}: {status}");
            assert!(
                log.trim_end()
                    .ends_with("long redeemed, short redeemed, done"),
                "{party}:\n{log}"
            );
        }
    }
}

impl Drop for Swap {
    fn drop(&mut self) {
        for child in self.running.iter_mut().flatten() {
            let _ = child.kill();
            let _ = child.wait();
        }
        // What a failed test leaves says why.
        if !thread::panicking() {
            let _ = fs::remove_dir_all(&self.folder);
        }
    }
}

fn index(party: &str) -> usize {
    usize::from(party == "bob")
}

/// What `accept` needs to find Alice's Offer and to judge it.
const OFFER: [&str; 6] = [
    "--peer",
    "alice.card",
    "--expect",
    "bob.limits",
    "--mailbox",
    "mail",
];

/// Bob's directory is gone right after he has told Alice of his lock, and he comes
/// back once his own time to fund is over. By then, she has taken what he locked.
fn bob_comes_back(on_bitcoin: bool) {
    let mut swap = Swap::new(on_bitcoin, &["--start-within", "60"]);
    let told = if on_bitcoin {
        "sent NomFunded"
    } else {
        "sent ShortFunded"
    };
    swap.waits_for("bob", told);
    swap.loses("bob");
    swap.waits_for("alice", "prepared UnlockShort");
    // He would have had to lock before `--start-within` and `--confirm`, or
    // the 30 seconds of a Bitcoin transaction.
    swap.waits_until(110);
    let again = ["accept", "--dir", "bob-copy"];
    let (accepted, why) = swap.says(&[&again[..], &OFFER].concat());
    assert!(!accepted && why.contains("use `ptlc-swap adopt`"), "{why}");
    let rpc = variable("PTLC_DEVNET_RPC");
    let adopt = ["adopt", "--dir", "bob-copy", "--rpc", &rpc];
    let (adopted, why) = swap.says(&adopt);
    assert!(!adopted && why.contains("keys alone"), "{why}");
    let (adopted, said) = swap.says(&[&adopt[..], &OFFER].concat());
    assert!(adopted, "{said}");
    // It is the agreement that he had, and he can see that.
    let kept = fs::read_to_string(swap.path("bob.agreement")).unwrap();
    let number = kept.split("\"agreement\": \"").nth(1).unwrap();
    assert!(said.contains(&number[..64]), "{said}\n{kept}");
    swap.runs("bob", "bob-copy");
    swap.settles(["alice", "bob-copy"]);
}

#[test]
#[ignore = "needs a local go-zenon devnet; see the module documentation"]
fn bob_answers_with_his_keys_alone() {
    bob_comes_back(false);
}

#[test]
#[ignore = "needs a local go-zenon devnet and a regtest node"]
fn bob_answers_for_bitcoin_with_his_keys_alone() {
    bob_comes_back(true);
}

/// The shortest times that `terms` makes, since she has to wait them out.
const SHORT: [&str; 4] = ["--start-within", "60", "--confirm", "20"];

/// Bob goes for good once he has accepted, and Alice's directory is gone after
/// her lock is in the chain.
fn alice_is_alone(on_bitcoin: bool, locked: &str) -> Swap {
    let mut swap = Swap::new(on_bitcoin, &SHORT);
    swap.waits_for("bob", "sent Accept");
    swap.kills("bob");
    swap.waits_for("alice", locked);
    // A momentum or a block has it.
    sleep(Duration::from_secs(20));
    swap.loses("alice");
    swap
}

#[test]
#[ignore = "needs a local go-zenon devnet; see the module documentation"]
fn alice_takes_her_tokens_back_with_her_keys_alone() {
    let swap = alice_is_alone(false, "prepared CreateLong");
    let rpc = variable("PTLC_DEVNET_RPC");
    let reclaim = ["reclaim", "--dir", "alice-copy", "--rpc", &rpc];
    // It waits for the expiry, and for the tokens after that.
    let (back, said) = swap.says(&reclaim);
    assert!(back, "{said}");
    for step in [
        ": 2 ZNN, locked at",
        "This waits until then",
        "tokens of the entry back",
    ] {
        assert!(said.contains(step), "{step}: {said}");
    }
    let (more, said) = swap.says(&reclaim);
    assert!(!more && said.contains("the contract has nothing"), "{said}");
}

/// Alice's directory is gone right after her Unlock. The contract may not even have
/// come to that, so `receive` waits for what it pays her.
#[test]
#[ignore = "needs a local go-zenon devnet; see the module documentation"]
fn alice_receives_what_her_unlock_has_paid_with_her_keys_alone() {
    let mut swap = Swap::new(false, &["--start-within", "60"]);
    swap.waits_for("alice", "prepared UnlockShort");
    swap.loses("alice");
    let rpc = variable("PTLC_DEVNET_RPC");
    let by_hand = |command: &str| {
        let (went_well, said) = swap.says(&[command, "--dir", "alice-copy", "--rpc", &rpc]);
        assert!(went_well, "{said}");
        said
    };
    let said = by_hand("receive");
    for step in [
        "This is your account z1",
        "receiving what the contract paid, 30 QSR, in block",
        "has all that the contract has paid it",
    ] {
        assert!(said.contains(step), "{step}: {said}");
    }
    assert!(!by_hand("balance").contains("from the contract"));
    // There is nothing left to receive.
    let said = by_hand("receive");
    assert!(said.contains("Nothing came in just now"), "{said}");
    swap.waits_for("bob", "long redeemed, short redeemed, done");
}

/// Alice has her keys, and Bob's directory still has the agreement. Her wallet is gone with
/// her disk, so she has a new one, which knows of no payment, and does not have the address
/// that she gave `keygen`.
#[test]
#[ignore = "needs a local go-zenon devnet and a regtest node"]
fn alice_takes_her_bitcoin_back_with_her_keys_and_what_bob_has() {
    let swap = alice_is_alone(true, "prepared FundBitcoin");
    let node = swap.bitcoin_node();
    let node: Vec<&str> = node.iter().map(String::as_str).collect();
    let refund =
        |more: &[&str]| swap.says(&[&["refund", "--dir", "alice-copy"], &node[..], more].concat());
    let refused = |more: &[&str]| {
        let (sent, why) = refund(more);
        assert!(!sent, "{why}");
        why
    };
    let why = refused(&[]);
    assert!(why.contains("--terms and --peer"), "{why}");
    let early = "the refund is valid once";
    let files = ["--terms", "terms.json", "--peer", "bob.card"];
    let own = ["--bitcoin-wallet", "alice"];
    let why = refused(&[files, [own[0], own[1], "--fee-sat", "2000"]].concat());
    assert!(why.contains(early), "{why}");
    swap.keeps(&["agreement", "--dir", "bob"], "from-bob");
    let agreement = ["--terms", "from-bob"];
    let why = refused(&[agreement, own].concat());
    assert!(why.contains(early), "{why}");

    let name = format!("new-{}", process::id());
    let to = address(&name);
    let new = [agreement, ["--bitcoin-wallet", &name]].concat();
    // What it has her ask the node, which finds the payment without a wallet.
    let why = refused(&new);
    let looks = why.split("scantxoutset start '[\"").nth(1).expect(&why);
    let output = looks.split('"').next().unwrap();
    let found = bitcoin(None).call("scantxoutset", json!(["start", [output]]));
    let found = found.unwrap();
    let funding = found["unspents"][0]["txid"].as_str().unwrap();
    let named = [&new[..], &["--funding", funding]].concat();
    let why = refused(&named);
    assert!(
        why.contains("the wallet that you named does not have"),
        "{why}"
    );
    let no_such = [
        &new[..2],
        &["--bitcoin-wallet", "none", "--funding", funding],
    ]
    .concat();
    let why = refused(&no_such);
    assert!(why.contains("does not say whether it has"), "{why}");
    let named = [&named[..], &["--to", &to]].concat();
    let limit = Instant::now() + Duration::from_secs(600);
    let said = loop {
        let (sent, said) = refund(&named);
        if sent {
            break said;
        }
        assert!(said.contains(early), "{said}");
        assert!(Instant::now() < limit, "{said}");
        sleep(Duration::from_secs(10));
    };
    assert!(
        said.contains(&format!("goes to {to}, as you say.")),
        "{said}"
    );
    let (started, why) = swap.says(&["run", "--dir", "alice-copy"]);
    assert!(!started && why.contains("`run` does not know"), "{why}");
    let refund = said.split("sent the refund ").nth(1).unwrap();
    let refund = &refund[..64];
    // The new wallet has it, less the fee, once a block does.
    sleep(Duration::from_secs(8));
    let wallet = bitcoin(Some(&name));
    let got = wallet
        .wallet_call("gettransaction", json!([refund]))
        .unwrap();
    assert!(got["confirmations"].as_i64().unwrap() > 0, "{got}");
    assert_eq!(got["amount"].as_f64(), Some(0.001_99), "{got}");
}
