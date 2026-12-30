//! Crash recovery of the `ptlc-swap` command on a local go-zenon devnet and,
//! for v1b, Bitcoin Core regtest (MVP M4).
//!
//! Ignored by default. Each job runs a complete swap between two `ptlc-swap
//! run` processes. One of them aborts right after a chosen journal write,
//! before it acts on it, and is started again. Every job must still end in
//! settlement, or in refunds where the scenario calls for them.
//!
//! Three jobs start Bob again without one of his nodes:
//! - without the NoM node after he prepared his Bitcoin claim: the claim must
//!   be final before he gets that node back;
//! - without the node he needs to answer Alice's Unlock, after he journaled
//!   the message about his entry and before it left. It must stay with him.
//!   In v1a he gets his NoM node back in time, and both legs settle. In v1b
//!   his Bitcoin node stays away, and he reclaims his entry on NoM.
//!
//! ```text
//! PTLC_DEVNET_RPC=http://127.0.0.1:35997 \
//! PTLC_DEVNET_SPONSOR_SEED=<hex> \
//! PTLC_DEVNET_PAIRS=<alice hex>:<bob hex>,<alice hex>:<bob hex> \
//! cargo test --test devnet_crash -- --ignored --nocapture
//! ```
//!
//! Each pair runs its jobs in turn, and pairs run in parallel. The sponsor
//! fuses plasma for any account that lacks it. Every Alice needs ZNN and
//! every Bob needs QSR.
//!
//! With `PTLC_BITCOIN_RPC` and `PTLC_BITCOIN_COOKIE` set, the v1b jobs run
//! too, against a regtest node with `-txindex=1` and a mature wallet named
//! `alice`; the test mines a block every two seconds meanwhile.
//! `PTLC_CRASH_PROFILES=v1a` or `=v1b` limits the run to one profile, and
//! `PTLC_CRASH_JOBS` selects jobs by exact name.

use std::{
    collections::VecDeque,
    env,
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Write},
    os::unix::{
        fs::{DirBuilderExt, OpenOptionsExt},
        process::ExitStatusExt,
    },
    path::{Path, PathBuf},
    process::{self, Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, sleep},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use ptlc_swap_engine::{
    btc::BitcoinClient,
    http::Limits,
    nom::{
        PLASMA_CONTRACT, QSR, abi, amount_from_u128,
        block::{Account, Template, USER_SEND},
        client::NomClient,
    },
};

const BINARY: &str = env!("CARGO_BIN_EXE_ptlc-swap");
const ONE: u128 = 100_000_000;
/// The journal writes each role is aborted after, one job each: those of
/// a prompt settlement and two more. A settlement that outlives one of
/// its party's deadlines writes one more `Tick` for each, so a slow one
/// can reach the last point. A full run then aborts that role later, one
/// job at a time, until a job settles before its point.
fn settlement_records(profile: Profile) -> usize {
    match profile {
        // Alice writes 13 and Bob 12, with up to four deadlines to outlive.
        Profile::V1a => 15,
        // Each role writes 15, with up to three deadlines.
        Profile::V1b => 17,
    }
}

/// The most jobs a full run adds for one role. A settlement outlives at
/// most four deadlines, and two writes are a margin already, so more points
/// reached mean more writes.
const LATE_JOBS: usize = 3;

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn hex32(text: &str) -> [u8; 32] {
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

fn private_directory(path: &Path) {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .unwrap();
}

/// Copy the messages in mailbox directory `from` that `to` lacks, each
/// through a temporary file, so that a reader never sees part of one. A
/// message whose name `hold` accepts stays back.
fn relay(from: &Path, to: &Path, hold: impl Fn(&str) -> bool) {
    for entry in fs::read_dir(from).into_iter().flatten().flatten() {
        let name = entry.file_name().into_string().unwrap();
        if name.starts_with('.') || !name.ends_with(".json") || hold(&name) {
            continue;
        }
        let target = to.join(&name);
        if target.exists() {
            continue;
        }
        let Ok(bytes) = fs::read(entry.path()) else {
            continue;
        };
        let temporary = to.join(format!(".{name}.relay"));
        let _ = fs::remove_file(&temporary);
        write_private(&temporary, &bytes);
        fs::rename(&temporary, &target).unwrap();
    }
}

fn write_private(path: &Path, bytes: &[u8]) {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(bytes)
        .unwrap();
}

/// Fuse QSR from the sponsor for `beneficiary` when it cannot pay a send.
fn ensure_plasma(sponsor: &Account, beneficiary: &Account) {
    let client = client();
    let enough = |client: &NomClient| {
        let quote = client
            .plasma_quote(&beneficiary.address(), USER_SEND, &sponsor.address(), &[])
            .unwrap();
        quote.required_difficulty == 0 && quote.available >= 4 * quote.required_fused
    };
    if enough(&client) {
        return;
    }
    let chain_id = client.frontier_momentum().unwrap().chain_id;
    let data = abi::fuse(&beneficiary.address());
    let position = client.next_position(chain_id, &sponsor.address()).unwrap();
    let quote = client
        .plasma_quote(&sponsor.address(), USER_SEND, &PLASMA_CONTRACT, &data)
        .unwrap();
    let template = Template::send(
        position,
        PLASMA_CONTRACT,
        amount_from_u128(1_000 * ONE),
        QSR,
        data,
    );
    client
        .publish(
            &sponsor
                .sign(
                    template.with_fused_plasma(
                        quote.fused_with_margin().unwrap_or(quote.required_fused),
                    ),
                )
                .unwrap(),
        )
        .unwrap();
    for _ in 0..90 {
        if enough(&client) {
            return;
        }
        sleep(Duration::from_secs(1));
    }
    panic!("the fused plasma did not arrive");
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Role {
    Alice,
    Bob,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Self::Alice => "alice",
            Self::Bob => "bob",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Profile {
    V1a,
    V1b,
}

impl Profile {
    fn name(self) -> &'static str {
        match self {
            Self::V1a => "v1a",
            Self::V1b => "v1b",
        }
    }
}

fn bitcoin_rpc() -> Option<(String, String)> {
    Some((
        env::var("PTLC_BITCOIN_RPC").ok()?,
        env::var("PTLC_BITCOIN_COOKIE").ok()?,
    ))
}

fn bitcoin(wallet: Option<&str>) -> BitcoinClient {
    let (url, cookie) = bitcoin_rpc().expect("set PTLC_BITCOIN_RPC and PTLC_BITCOIN_COOKIE");
    BitcoinClient::new(&url, Path::new(&cookie), wallet).unwrap()
}

/// A new P2TR address of a regtest wallet, created if needed.
fn wallet_address(wallet: &str) -> String {
    let node = bitcoin(None);
    if node
        .call("loadwallet", serde_json::json!([wallet]))
        .is_err()
    {
        let _ = node.call("createwallet", serde_json::json!([wallet]));
    }
    bitcoin(Some(wallet))
        .wallet_call("getnewaddress", serde_json::json!(["", "bech32m"]))
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned()
}

/// The node that a restarted party lacks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Outage {
    /// For this many seconds; then the party is started again with the node.
    Nom(u32),
    /// Until the party finishes.
    Bitcoin,
}

#[derive(Clone, Debug)]
struct Job {
    profile: Profile,
    /// The role that aborts, and the `run` options that make it abort.
    abort: (Role, Vec<String>),
    /// Also abort the other role, for the refund job.
    second_abort: Option<(Role, Vec<String>)>,
    /// Deliver Bob's `ShortFunded` only after Alice's unlock deadline.
    late_short_funded: bool,
    /// Start the aborted role again with nothing behind this node's address.
    outage: Option<Outage>,
    /// The status lines both roles must end with.
    expected: [&'static str; 2],
}

impl Job {
    fn name(&self) -> String {
        format!(
            "{} {} {}{}",
            self.profile.name(),
            self.abort.0.name(),
            self.abort.1.join(" "),
            match self.outage {
                Some(Outage::Nom(_)) => " in a NoM outage",
                Some(Outage::Bitcoin) => " in a Bitcoin outage",
                None => "",
            }
        )
    }

    /// Whether the message about Bob's entry is journaled and not delivered.
    fn holds_message(&self) -> bool {
        self.abort.1[0] == "--abort-after-message"
    }

    /// What `party` must have done, and not done, without its node.
    fn check_outage(&self, party: &Party, mailbox: &Path) {
        let (state, logs) = (cli(&["status"], &party.directory), party.logs());
        let right = if self.holds_message() {
            // It is Bob's second message, after his Accept.
            let told = fs::read_dir(mailbox.join("to-alice")).unwrap().any(|file| {
                let name = file.unwrap().file_name();
                name.to_str().unwrap().ends_with("-00000001.json")
            });
            !told && logs.contains("holding the message about our entry")
        } else {
            state.contains("long redeemed") && !state.contains("done")
        };
        assert!(
            right,
            "{}: {} left the outage as {state}\n{logs}",
            self.name(),
            party.role.name(),
        );
    }
}

struct Party {
    role: Role,
    directory: PathBuf,
    child: Option<Child>,
    logs: Vec<PathBuf>,
    abort: Option<Vec<String>>,
    /// Bitcoin node options for v1b.
    bitcoin: Vec<String>,
    aborted: usize,
    finished: bool,
    /// The node the process runs without.
    outage: Option<Outage>,
}

/// Nothing listens on port 1.
const NO_NODE: &str = "http://127.0.0.1:1";

impl Party {
    fn start(&mut self, mailbox: &Path) {
        let log = self
            .directory
            .with_extension(format!("run-{}.log", self.logs.len()));
        let output = fs::File::create(&log).unwrap();
        let mut command = Command::new(BINARY);
        let (rpc, limit) = match self.outage {
            Some(Outage::Nom(seconds)) => (NO_NODE.to_owned(), seconds),
            _ => (rpc(), 900),
        };
        let mut bitcoin = self.bitcoin.clone();
        if self.outage == Some(Outage::Bitcoin) {
            // The value of `--bitcoin-rpc`.
            bitcoin[1] = NO_NODE.to_owned();
        }
        command
            .args(["run", "--rpc", &rpc, "--poll", "1"])
            .args(["--for", &limit.to_string()])
            .arg("--dir")
            .arg(&self.directory)
            .arg("--mailbox")
            .arg(mailbox)
            .args(&bitcoin)
            .stdout(Stdio::from(output.try_clone().unwrap()))
            .stderr(Stdio::from(output));
        if let Some(options) = self.abort.take() {
            command.args(options);
        }
        self.child = Some(command.spawn().unwrap());
        self.logs.push(log);
    }

    fn logs(&self) -> String {
        self.logs
            .iter()
            .map(|log| fs::read_to_string(log).unwrap_or_default())
            .collect::<Vec<_>>()
            .join("--- restart\n")
    }
}

fn cli(arguments: &[&str], directory: &Path) -> String {
    let output = Command::new(BINARY)
        .args(arguments)
        .arg("--dir")
        .arg(directory)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

/// A new private root for one job. The name is predictable in the shared
/// temporary directory, so one that exists is never used: someone else may
/// have made it, or an earlier run whose process had the same id.
fn fresh_root() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    loop {
        let index = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = env::temp_dir().join(format!("ptlc-crash-{}-{index}", process::id()));
        match DirBuilder::new().mode(0o700).create(&root) {
            Ok(()) => return root,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("cannot create {}: {error}", root.display()),
        }
    }
}

/// Run one job with one account pair in `root`, made by `fresh_root`.
/// Returns how many aborts happened.
fn run_job(job: &Job, pair: (&str, &str), root: &Path) -> usize {
    let mailbox = root.join("mail");
    // To hold a message back, each party gets its own mailbox and the
    // harness relays between them: a party sees only what was relayed.
    // Moving a delivered file away races the party's own read, and the
    // runtime delivers every message again each minute.
    let (alice_mail, bob_mail) = if job.late_short_funded {
        (root.join("mail-alice"), root.join("mail-bob"))
    } else {
        (mailbox.clone(), mailbox.clone())
    };
    let mailbox_of = |role: Role| match role {
        Role::Alice => alice_mail.clone(),
        Role::Bob => bob_mail.clone(),
    };
    let mut parties = [Role::Alice, Role::Bob].map(|role| Party {
        role,
        directory: root.join(role.name()),
        child: None,
        logs: Vec::new(),
        abort: None,
        bitcoin: Vec::new(),
        aborted: 0,
        finished: false,
        outage: None,
    });
    for (party, seed) in parties.iter_mut().zip([pair.0, pair.1]) {
        let seed_file = root.join(format!("{}.seed", party.role.name()));
        write_private(&seed_file, seed.as_bytes());
        let mut arguments = vec![
            "keygen".to_owned(),
            "--role".to_owned(),
            party.role.name().to_owned(),
            "--account-seed-file".to_owned(),
            seed_file.to_str().unwrap().to_owned(),
        ];
        if job.profile == Profile::V1b {
            let wallet = party.role.name();
            arguments.extend(["--bitcoin-address".to_owned(), wallet_address(wallet)]);
            let (url, cookie) = bitcoin_rpc().unwrap();
            party.bitcoin = vec![
                "--bitcoin-rpc".into(),
                url,
                "--bitcoin-cookie".into(),
                cookie,
            ];
            if party.role == Role::Alice {
                party
                    .bitcoin
                    .extend(["--bitcoin-wallet".to_owned(), "alice".to_owned()]);
            }
        }
        let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
        let card = cli(&arguments, &party.directory);
        fs::write(root.join(format!("{}.card", party.role.name())), card).unwrap();
    }
    for (role, options) in std::iter::once(&job.abort).chain(job.second_abort.iter()) {
        parties[*role as usize].abort = Some(options.clone());
    }

    let client = client();
    let short_expiry = unix_now() + 240;
    let chain_id = client.frontier_momentum().unwrap().chain_id;
    let genesis = hex(&client.genesis_hash().unwrap());
    let terms = match job.profile {
        Profile::V1a => serde_json::json!({
            "profile": "v1a",
            "chain_id": chain_id,
            "genesis": genesis,
            "confirmations": 1,
            "long": {"token": "14e66318c6318c6318c6", "amount": "200000000", "expiry": short_expiry + 120},
            "short": {"token": "04066318c6318c6318c6", "amount": "3000000000", "expiry": short_expiry},
            "timing": {"confirm": 40, "skew": 10, "alice_window": 90, "bob_window": 40},
        }),
        Profile::V1b => serde_json::json!({
            "profile": "v1b",
            "chain_id": chain_id,
            "genesis": genesis,
            "confirmations": 1,
            "nom": {"token": "04066318c6318c6318c6", "amount": "2500000000", "expiry": short_expiry},
            "bitcoin": {
                "genesis": hex(&bitcoin(None).genesis_hash().unwrap()),
                "amount_sat": 150000,
                "locktime": short_expiry + 120,
                "fee_sat": 1000,
                "confirmations": 2,
            },
            "timing": {"confirm": 40, "skew": 10, "alice_window": 90, "btc_confirm": 30, "btc_window": 60},
        }),
    };
    // Bob's limits match these terms: 120 s from the short expiry to the
    // long expiry or the refund locktime, and his reclaim within 360 s.
    let limits = match job.profile {
        Profile::V1a => serde_json::json!({
            "profile": "v1a",
            "receive": {"token": "14e66318c6318c6318c6", "amount": "200000000"},
            "pay": {"token": "04066318c6318c6318c6", "amount": "3000000000"},
            "lock_at_most": 360,
            "answer_at_least": 120,
            "confirmations_at_least": 1,
        }),
        Profile::V1b => serde_json::json!({
            "profile": "v1b",
            "receive_sat": 149000,
            "fee_sat_at_least": 500,
            "fee_sat_at_most": 2000,
            "pay": {"token": "04066318c6318c6318c6", "amount": "2500000000"},
            "lock_at_most": 360,
            "answer_at_least": 120,
            "confirmations_at_least": 1,
            "bitcoin_confirmations_at_least": 2,
        }),
    };
    // Alice may not unlock from `E_short - confirm - skew` on.
    let unlock_deadline = short_expiry - 50;
    let terms_file = root.join("terms.json");
    fs::write(&terms_file, terms.to_string()).unwrap();
    let limits_file = root.join("bob.limits");
    fs::write(&limits_file, limits.to_string()).unwrap();
    cli(
        &[
            "offer",
            "--peer",
            root.join("bob.card").to_str().unwrap(),
            "--terms",
            terms_file.to_str().unwrap(),
        ],
        &parties[0].directory,
    );
    parties[0].start(&mailbox_of(Role::Alice));
    // Bob accepts in the background, so that an Alice who aborts before her
    // Offer leaves the process is started again meanwhile.
    let mut accept = Some(
        Command::new(BINARY)
            .args(["accept", "--wait", "120", "--peer"])
            .arg(root.join("alice.card"))
            .arg("--expect")
            .arg(&limits_file)
            .arg("--mailbox")
            .arg(mailbox_of(Role::Bob))
            .arg("--dir")
            .arg(&parties[1].directory)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );

    if job.late_short_funded {
        for inbox in ["to-alice", "to-bob"] {
            private_directory(&alice_mail.join(inbox));
            private_directory(&bob_mail.join(inbox));
        }
    }
    let limit = Instant::now() + Duration::from_secs(900);
    while !parties.iter().all(|party| party.finished) {
        // Keep Bob's second message, ShortFunded, from Alice until her
        // unlock deadline has passed.
        if job.late_short_funded {
            let early = unix_now() < unlock_deadline + 5;
            relay(
                &bob_mail.join("to-alice"),
                &alice_mail.join("to-alice"),
                |name| early && name.ends_with("-00000001.json"),
            );
            relay(&alice_mail.join("to-bob"), &bob_mail.join("to-bob"), |_| {
                false
            });
        }
        if let Some(child) = accept.as_mut()
            && let Some(status) = child.try_wait().unwrap()
        {
            let child = accept.take().unwrap();
            let output = child.wait_with_output().unwrap();
            assert!(
                status.success(),
                "{}: accept failed: {}",
                job.name(),
                String::from_utf8_lossy(&output.stderr)
            );
            parties[1].start(&mailbox_of(Role::Bob));
        }
        for party in &mut parties {
            let Some(child) = party.child.as_mut() else {
                continue;
            };
            let Some(status) = child.try_wait().unwrap() else {
                continue;
            };
            party.child = None;
            if status.success() {
                if party.outage == Some(Outage::Bitcoin) {
                    job.check_outage(party, &mailbox);
                }
                party.finished = true;
            } else if status.signal() == Some(libc::SIGABRT) && party.aborted == 0 {
                // The abort point was reached: start the process again.
                party.aborted += 1;
                party.outage = job.outage;
                party.start(&mailbox_of(party.role));
            } else if matches!(party.outage, Some(Outage::Nom(_)))
                && status.code() == Some(1)
                && party.logs().contains("the time of --for is over")
            {
                job.check_outage(party, &mailbox);
                party.outage = None;
                party.start(&mailbox_of(party.role));
            } else {
                panic!(
                    "{}: {} failed with {status}:\n{}",
                    job.name(),
                    party.role.name(),
                    party.logs()
                );
            }
        }
        assert!(
            Instant::now() < limit,
            "{}: did not finish:\n{}\n{}",
            job.name(),
            parties[0].logs(),
            parties[1].logs()
        );
        sleep(Duration::from_millis(300));
    }
    for (party, expected) in parties.iter().zip(job.expected) {
        let status = cli(&["status"], &party.directory);
        assert!(
            status.contains(expected),
            "{}: {} ended as {status}\n{}",
            job.name(),
            party.role.name(),
            party.logs()
        );
    }
    let aborts = parties.iter().map(|party| party.aborted).sum();
    assert!(
        job.outage.is_none() || aborts == 1,
        "{}: no outage without the abort",
        job.name()
    );
    aborts
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The profiles to run: v1a always, v1b when a Bitcoin node is configured,
/// limited by `PTLC_CRASH_PROFILES`. A profile named there must run: v1b
/// without a node, or a name that matches no profile, is refused rather
/// than skipped.
fn profiles() -> Vec<Profile> {
    let named = env::var("PTLC_CRASH_PROFILES").ok();
    let wanted = named.clone().unwrap_or_else(|| "v1a,v1b".into());
    let chosen: Vec<Profile> = [Profile::V1a, Profile::V1b]
        .into_iter()
        .filter(|profile| wanted.split(',').any(|name| name == profile.name()))
        .collect();
    if named.is_some() {
        assert!(
            wanted
                .split(',')
                .all(|name| chosen.iter().any(|profile| profile.name() == name)),
            "PTLC_CRASH_PROFILES names an unknown profile: {wanted}"
        );
        assert!(
            !chosen.contains(&Profile::V1b) || bitcoin_rpc().is_some(),
            "PTLC_CRASH_PROFILES names v1b, but no Bitcoin node is configured"
        );
    }
    chosen
        .into_iter()
        .filter(|profile| *profile == Profile::V1a || bitcoin_rpc().is_some())
        .collect()
}

fn jobs() -> Vec<Job> {
    profiles().into_iter().flat_map(profile_jobs).collect()
}

/// Abort `role` after its `count`-th journal write; both legs still settle.
fn records_job(profile: Profile, role: Role, count: usize) -> Job {
    Job {
        profile,
        abort: (
            role,
            vec!["--abort-after-records".into(), count.to_string()],
        ),
        second_abort: None,
        late_short_funded: false,
        outage: None,
        expected: ["long redeemed, short redeemed, done"; 2],
    }
}

fn profile_jobs(profile: Profile) -> Vec<Job> {
    let (alice_refund, bob_refund) = match profile {
        Profile::V1a => ("reclaim_long", "reclaim_short"),
        Profile::V1b => ("refund_bitcoin", "reclaim_short"),
    };
    let refunded = [
        "long reclaimed, short not funded, done",
        "long not taken, short reclaimed, done",
    ];
    let mut jobs: Vec<Job> = Vec::new();
    for role in [Role::Alice, Role::Bob] {
        for count in 1..=settlement_records(profile) {
            jobs.push(records_job(profile, role, count));
        }
    }
    jobs.push(Job {
        profile,
        abort: (
            Role::Bob,
            vec!["--abort-after-prepared".into(), bob_refund.into()],
        ),
        second_abort: Some((
            Role::Alice,
            vec!["--abort-after-prepared".into(), alice_refund.into()],
        )),
        late_short_funded: true,
        outage: None,
        expected: refunded,
    });
    let settled = ["long redeemed, short redeemed, done"; 2];
    let outages: &[(&str, &str, Outage, [&str; 2])] = match profile {
        // The message must reach Alice before her deadline all the same.
        Profile::V1a => &[(
            "--abort-after-message",
            "short_funded",
            Outage::Nom(15),
            settled,
        )],
        Profile::V1b => &[
            // The claim needs two blocks, at one every two seconds.
            (
                "--abort-after-prepared",
                "claim_bitcoin",
                Outage::Nom(45),
                settled,
            ),
            (
                "--abort-after-message",
                "nom_funded",
                Outage::Bitcoin,
                refunded,
            ),
        ],
    };
    for (option, value, outage, expected) in outages {
        jobs.push(Job {
            profile,
            abort: (Role::Bob, vec![(*option).into(), (*value).into()]),
            second_abort: None,
            late_short_funded: false,
            outage: Some(*outage),
            expected: *expected,
        });
    }
    jobs
}

/// Mines a regtest block every two seconds until dropped.
struct Miner(Arc<AtomicBool>);

impl Miner {
    fn start() -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let address = wallet_address("alice");
        thread::spawn(move || {
            let node = bitcoin(None);
            while !flag.load(Ordering::Relaxed) {
                let _ = node.call("generatetoaddress", serde_json::json!([1, address]));
                sleep(Duration::from_secs(2));
            }
        });
        Self(stop)
    }
}

impl Drop for Miner {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

#[test]
#[ignore = "needs a local go-zenon devnet; see the module documentation"]
fn every_journal_write_survives_an_abort() {
    let sponsor = Account::from_seed(&mut hex32(&env::var("PTLC_DEVNET_SPONSOR_SEED").unwrap()));
    let pairs: Vec<(String, String)> = env::var("PTLC_DEVNET_PAIRS")
        .expect("set PTLC_DEVNET_PAIRS")
        .split(',')
        .map(|pair| {
            let (alice, bob) = pair.split_once(':').unwrap();
            (alice.to_owned(), bob.to_owned())
        })
        .collect();
    for (alice, bob) in &pairs {
        for seed in [alice, bob] {
            ensure_plasma(&sponsor, &Account::from_seed(&mut hex32(seed)));
        }
    }
    // `PTLC_CRASH_JOBS` selects jobs by exact name, separated by commas.
    let selected: Vec<Job> = match env::var("PTLC_CRASH_JOBS") {
        Ok(names) => {
            let names: Vec<&str> = names.split(',').collect();
            jobs()
                .into_iter()
                .filter(|job| names.contains(&job.name().as_str()))
                .collect()
        }
        Err(_) => jobs(),
    };
    let total = selected.len();
    let _miner = selected
        .iter()
        .any(|job| job.profile == Profile::V1b)
        .then(Miner::start);
    let queue = Mutex::new(selected.into_iter().collect::<VecDeque<_>>());
    let outcomes = Mutex::new(Vec::new());
    let run = |job: &Job, (alice, bob): (&str, &str)| {
        let aborts = run_job(job, (alice, bob), &fresh_root());
        println!("{}: settled after {aborts} abort(s)", job.name());
        (job.name(), aborts)
    };
    thread::scope(|scope| {
        let workers: Vec<_> = pairs
            .iter()
            .map(|(alice, bob)| {
                let (queue, outcomes, run) = (&queue, &outcomes, &run);
                scope.spawn(move || {
                    loop {
                        let Some(job) = queue.lock().unwrap().pop_front() else {
                            return;
                        };
                        let outcome = run(&job, (alice, bob));
                        outcomes.lock().unwrap().push(outcome);
                    }
                })
            })
            .collect();
        for worker in workers {
            worker.join().expect("a job failed");
        }
    });
    let mut outcomes = outcomes.into_inner().unwrap();
    assert_eq!(outcomes.len(), total);
    let reached = outcomes.iter().filter(|(_, aborts)| *aborts > 0).count();
    println!("{reached} of {total} jobs aborted at their point");
    // In a full run, every write of a settlement is reached: each role's
    // last job settles before its abort point.
    if env::var("PTLC_CRASH_JOBS").is_err() {
        let profiles = profiles();
        assert!(
            reached >= 20 * profiles.len(),
            "only {reached} jobs reached their abort point"
        );
        let aborts = |outcomes: &[(String, usize)], job: Job| {
            let name = job.name();
            outcomes
                .iter()
                .find(|(done, _)| *done == name)
                .map(|(_, aborts)| *aborts)
        };
        for profile in profiles {
            for role in [Role::Alice, Role::Bob] {
                let mut last = settlement_records(profile);
                // A slow settlement outlived a deadline: abort it later.
                while aborts(&outcomes, records_job(profile, role, last)) != Some(0) {
                    assert!(
                        last < settlement_records(profile) + LATE_JOBS,
                        "{} {} reached write {last}, more than outliving every \
                         deadline explains: raise settlement_records",
                        profile.name(),
                        role.name()
                    );
                    last += 1;
                    let (alice, bob) = &pairs[0];
                    let outcome = run(&records_job(profile, role, last), (alice, bob));
                    outcomes.push(outcome);
                }
                let deepest = (1..=last)
                    .filter(|&count| {
                        aborts(&outcomes, records_job(profile, role, count))
                            .is_some_and(|aborts| aborts > 0)
                    })
                    .max()
                    .unwrap_or(0);
                println!(
                    "{} {}: aborted after write {deepest} at most, of {last} jobs",
                    profile.name(),
                    role.name()
                );
            }
        }
    }
}
