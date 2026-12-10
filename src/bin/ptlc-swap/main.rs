//! `ptlc-swap`: run one side of a v1a NoM to NoM swap on a local devnet.
//!
//! ```text
//! ptlc-swap keygen --dir D --role alice|bob --account-seed-file F
//! ptlc-swap card   --dir D
//! ptlc-swap offer  --dir D --peer BOB_CARD --terms TERMS
//! ptlc-swap accept --dir D --peer ALICE_CARD TRANSPORT
//! ptlc-swap run    --dir D --rpc URL TRANSPORT [--poll S] [--for S]
//!                  [--abort-after-records N | --abort-after-prepared SEND]
//! ptlc-swap status --dir D
//! ```
//!
//! TRANSPORT is `--mailbox M` for a directory mailbox on one host, or
//! `--listen HOST:PORT --peer-address HOST:PORT` for TCP.
//!
//! Each session lives in its own private directory with its keystore and
//! journal. Synthetic keys and local development networks only.

use std::{
    collections::BTreeMap,
    env, fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::ExitCode,
    thread::sleep,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use ptlc_swap_engine::{
    http::Limits,
    nom::client::NomClient,
    runtime::{
        AbortAfter, Runtime, RuntimeError,
        keystore::{Card, Keystore, random},
        mailbox::{Mailbox, Transport},
        tcp::TcpTransport,
    },
    session::{
        Intent, LegEnd, Role, Summary,
        agreement::{Agreement, Leg, Party, Profile, Timing, VERSION},
        journal::SessionJournal,
    },
};
use serde::Deserialize;

const USAGE: &str = "usage: ptlc-swap keygen|card|offer|accept|run|status --dir DIR [options]";

type Failure = String;

fn fail(context: &str, error: impl std::fmt::Debug) -> Failure {
    format!("{context}: {error:?}")
}

struct Options(BTreeMap<String, String>);

impl Options {
    fn parse(arguments: &[String]) -> Result<Self, Failure> {
        let mut options = BTreeMap::new();
        let mut rest = arguments.iter();
        while let Some(name) = rest.next() {
            let name = name
                .strip_prefix("--")
                .ok_or_else(|| format!("unexpected argument {name}"))?;
            let value = rest
                .next()
                .ok_or_else(|| format!("--{name} needs a value"))?;
            if options.insert(name.to_owned(), value.clone()).is_some() {
                return Err(format!("--{name} given twice"));
            }
        }
        Ok(Self(options))
    }

    fn get(&self, name: &str) -> Result<&str, Failure> {
        self.0
            .get(name)
            .map(String::as_str)
            .ok_or_else(|| format!("--{name} is required"))
    }

    fn path(&self, name: &str) -> Result<PathBuf, Failure> {
        self.get(name).map(PathBuf::from)
    }

    fn seconds(&self, name: &str, default: u64) -> Result<u64, Failure> {
        match self.0.get(name) {
            Some(value) => value.parse().map_err(|_| format!("--{name} needs seconds")),
            None => Ok(default),
        }
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

fn hex32(text: &str) -> Result<[u8; 32], Failure> {
    let text = text.trim();
    if text.len() != 64 {
        return Err("expected 64 hexadecimal digits".into());
    }
    let mut bytes = [0; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * index..2 * index + 2], 16)
            .map_err(|_| "expected hexadecimal digits".to_owned())?;
    }
    Ok(bytes)
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, Failure> {
    let bytes = fs::read(path).map_err(|error| fail(&path.display().to_string(), error))?;
    serde_json::from_slice(&bytes).map_err(|error| fail(&path.display().to_string(), error))
}

fn keygen(options: &Options) -> Result<(), Failure> {
    let directory = options.path("dir")?;
    let role = match options.get("role")? {
        "alice" => Role::Alice,
        "bob" => Role::Bob,
        other => return Err(format!("unknown role {other}")),
    };
    let seed = fs::read_to_string(options.path("account-seed-file")?)
        .map_err(|error| fail("account seed", error))?;
    let seed = hex32(&seed)?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .map_err(|error| fail("session directory", error))?;
    let keys =
        Keystore::generate(&directory, role, &seed).map_err(|error| fail("keystore", error))?;
    println!(
        "{}",
        serde_json::to_string_pretty(&keys.card()).unwrap_or_default()
    );
    Ok(())
}

fn card(options: &Options) -> Result<(), Failure> {
    let keys = Keystore::open(&options.path("dir")?).map_err(|error| fail("keystore", error))?;
    println!(
        "{}",
        serde_json::to_string_pretty(&keys.card()).unwrap_or_default()
    );
    Ok(())
}

/// The terms Alice proposes. Keys, accounts and `T` come from the cards.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Terms {
    chain_id: u64,
    genesis: String,
    confirmations: u64,
    long: LegTerms,
    short: LegTerms,
    timing: Timing,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegTerms {
    /// The token standard as 20 hexadecimal digits.
    token: String,
    /// The amount in base units, as a decimal string.
    amount: String,
    expiry: i64,
}

fn leg(terms: &LegTerms, lock_key: [u8; 32]) -> Result<Leg, Failure> {
    let token = (0..10)
        .map(|index| {
            terms
                .token
                .get(2 * index..2 * index + 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
        })
        .collect::<Option<Vec<u8>>>()
        .filter(|_| terms.token.len() == 20)
        .ok_or("a token is 20 hexadecimal digits")?;
    Ok(Leg {
        token: token.try_into().map_err(|_| "token length")?,
        amount: terms
            .amount
            .parse()
            .map_err(|_| "an amount is a decimal string")?,
        lock_key,
        expiry: terms.expiry,
    })
}

fn offer(options: &Options) -> Result<(), Failure> {
    let directory = options.path("dir")?;
    let keys = Keystore::open(&directory).map_err(|error| fail("keystore", error))?;
    let alice = keys.card();
    let bob: Card = read_json(&options.path("peer")?)?;
    let terms: Terms = read_json(&options.path("terms")?)?;
    if alice.role != Role::Alice || bob.role != Role::Bob {
        return Err("an offer goes from Alice's keystore to Bob's card".into());
    }
    let agreement = Agreement {
        version: VERSION,
        profile: Profile::V1a,
        session: random().map_err(|error| fail("random", error))?,
        chain_id: terms.chain_id,
        genesis: hex32(&terms.genesis)?,
        confirmations: terms.confirmations,
        alice: Party {
            identity: alice.identity,
            account: alice.account,
        },
        bob: Party {
            identity: bob.identity,
            account: bob.account,
        },
        adaptor: alice.adaptor.ok_or("Alice's card has no adaptor point")?,
        long: leg(&terms.long, alice.lock_key)?,
        short: leg(&terms.short, bob.lock_key)?,
        timing: terms.timing,
    };
    agreement
        .validate()
        .map_err(|error| fail("agreement", error))?;
    SessionJournal::create(&directory, Role::Alice, agreement.clone())
        .map_err(|error| fail("journal", error))?;
    println!(
        "{}",
        serde_json::to_string_pretty(&agreement).unwrap_or_default()
    );
    Ok(())
}

fn accept(options: &Options) -> Result<(), Failure> {
    let directory = options.path("dir")?;
    let keys = Keystore::open(&directory).map_err(|error| fail("keystore", error))?;
    let bob = keys.card();
    let alice: Card = read_json(&options.path("peer")?)?;
    let mut mailbox = transport(options, Role::Bob)?;
    let deadline = Instant::now() + Duration::from_secs(options.seconds("wait", 120)?);
    loop {
        for envelope in mailbox.receive().map_err(|error| fail("mailbox", error))? {
            let Ok(agreement) = envelope.open_offer() else {
                continue;
            };
            let ours = agreement.bob.identity == bob.identity
                && agreement.bob.account == bob.account
                && agreement.short.lock_key == bob.lock_key
                && agreement.alice.identity == alice.identity
                && agreement.alice.account == alice.account
                && Some(agreement.adaptor) == alice.adaptor
                && agreement.long.lock_key == alice.lock_key;
            if !ours {
                continue;
            }
            SessionJournal::create(&directory, Role::Bob, agreement.clone())
                .map_err(|error| fail("journal", error))?;
            println!(
                "{}",
                serde_json::to_string_pretty(agreement).unwrap_or_default()
            );
            return Ok(());
        }
        if Instant::now() > deadline {
            return Err("no offer for these cards arrived".into());
        }
        sleep(Duration::from_secs(1));
    }
}

fn end(end: LegEnd) -> &'static str {
    match end {
        LegEnd::NotFunded => "not funded",
        LegEnd::Open => "open",
        LegEnd::LeftOpen => "left open",
        LegEnd::Redeemed => "redeemed",
        LegEnd::Reclaimed => "reclaimed",
    }
}

fn describe(summary: &Summary) -> String {
    format!(
        "long {}, short {}{}",
        end(summary.long),
        end(summary.short),
        if summary.done { ", done" } else { "" }
    )
}

/// The directory mailbox from `--mailbox`, or TCP from `--listen` and
/// `--peer-address`.
fn transport(options: &Options, role: Role) -> Result<Box<dyn Transport>, Failure> {
    if let Some(root) = options.0.get("mailbox") {
        let mailbox =
            Mailbox::open(Path::new(root), role).map_err(|error| fail("mailbox", error))?;
        return Ok(Box::new(mailbox));
    }
    let tcp = TcpTransport::bind(options.get("listen")?, options.get("peer-address")?)
        .map_err(|error| fail("listen", error))?;
    Ok(Box::new(tcp))
}

fn run(options: &Options) -> Result<(), Failure> {
    let directory = options.path("dir")?;
    let journal = SessionJournal::open(&directory).map_err(|error| fail("journal", error))?;
    let keys = Keystore::open(&directory).map_err(|error| fail("keystore", error))?;
    let role = journal.session().role();
    let client = NomClient::new(options.get("rpc")?, Limits::default())
        .map_err(|error| fail("rpc endpoint", error))?;
    let mailbox = transport(options, role)?;
    let poll = Duration::from_secs(options.seconds("poll", 2)?);
    let limit = Instant::now() + Duration::from_secs(options.seconds("for", 3_600)?);
    let mut runtime =
        Runtime::new(journal, keys, client, mailbox).map_err(|error| fail("runtime", error))?;
    // Crash test aids for kill harnesses; see `Runtime::abort_after`.
    if let Some(count) = options.0.get("abort-after-records") {
        let count = count
            .parse()
            .map_err(|_| "--abort-after-records needs a count")?;
        runtime.abort_after(AbortAfter::Records(count));
    }
    if let Some(intent) = options.0.get("abort-after-prepared") {
        let intent: Intent = serde_json::from_value(serde_json::Value::String(intent.clone()))
            .map_err(|_| "--abort-after-prepared needs a send such as create_short")?;
        runtime.abort_after(AbortAfter::Prepared(intent));
    }
    let name = format!("{role:?}").to_lowercase();
    let mut last = String::new();
    loop {
        match runtime.round(unix_now()) {
            Ok(progress) => {
                for note in runtime.take_notes() {
                    println!("{name}: {note}");
                }
                let state = describe(&progress.summary);
                if state != last {
                    println!("{name}: {state}");
                    last = state;
                }
                if progress.finished() {
                    return Ok(());
                }
            }
            // The node may be restarting, or fused plasma may be recharging;
            // the journal keeps every decision.
            Err(RuntimeError::Chain(error)) => println!("{name}: node error {error:?}"),
            Err(RuntimeError::Plasma) => println!("{name}: waiting for fused plasma"),
            Err(error) => return Err(fail("runtime", error)),
        }
        if Instant::now() > limit {
            return Err("the session did not finish in time".into());
        }
        sleep(poll);
    }
}

fn status(options: &Options) -> Result<(), Failure> {
    let journal =
        SessionJournal::open(&options.path("dir")?).map_err(|error| fail("journal", error))?;
    let session = journal.session();
    println!(
        "{:?}: {} (agreement {})",
        session.role(),
        describe(&session.summary()),
        hex(&session.agreement().digest())
    );
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn main() -> ExitCode {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let Some((command, rest)) = arguments.split_first() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let result = Options::parse(rest).and_then(|options| match command.as_str() {
        "keygen" => keygen(&options),
        "card" => card(&options),
        "offer" => offer(&options),
        "accept" => accept(&options),
        "run" => run(&options),
        "status" => status(&options),
        _ => Err(USAGE.into()),
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ptlc-swap: {error}");
            ExitCode::FAILURE
        }
    }
}
