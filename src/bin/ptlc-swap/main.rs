//! `ptlc-swap`: run one side of a v1a (NoM to NoM) or v1b (NoM to Bitcoin)
//! swap on local development networks. `help.txt`, which `ptlc-swap help`
//! prints, lists the commands and their options.
//!
//! LIMITS is Bob's JSON file of what he will pay and receive, how long his
//! funds may stay locked and how much time he needs to answer Alice's Unlock;
//! `accept` refuses an Offer outside it (see `session::expectation`).
//!
//! In v1b, `--bump-feerate` lets a party bump its own claim or refund while
//! it is unconfirmed. Once `--bump-after` seconds (600 by default) have
//! passed since it was prepared, the party's wallet spends the transaction's
//! output with a child that lifts the pair to that feerate. Each later step
//! offers twice what has failed: what a block has passed over. A transaction
//! the node refuses on its own goes out with its child as a package. A child
//! pays at most `--bump-max-sat`, by default half the output. The wallet
//! named by `--bitcoin-wallet` must hold the key of the party's output.
//!
//! `status` says where both legs stand, what the party does next, which
//! chain sends it signed and until when each step is possible. It only
//! reads the journal, so it also works while `run` goes on.
//!
//! With `--min-unlock-price`, a party sends no first message and locks no
//! funds until the QSR fused for its account lets its NoM Unlock pay N times
//! the least price of plasma. The more the Unlock pays, the more it costs a
//! peer to hold it back by filling the momentums.
//!
//! With `--also-rpc`, every block of the party that waits for a momentum goes
//! to these NoM nodes too, up to four. A node hands a block only to its own
//! peers, so one node with a pillar among them is enough. The party asks them
//! which chain they are on, and Bob asks them for the peer's Unlock if his own
//! node does not show it.
//!
//! With `--passphrase-file P`, `keygen` seals the keystore with the first
//! line of P, and every other command that opens it takes that line too.
//! P must be a regular file only its owner can read.
//!
//! The account seed file F holds the seed as 64 hexadecimal digits, and
//! must also be a regular file only its owner can read. Sealing protects
//! the keystore, not F: once `keygen` has run, delete F or keep it
//! offline.
//!
//! A node URL is `http://` for a node on a trusted local network. A build
//! with the `tls` feature also takes `https://` for a remote node, together
//! with `--rpc-pin` or `--bitcoin-rpc-pin`: the SHA-256 digest, in hex, of
//! the DER encoding of the one certificate the node may present.
//! `--also-rpc-pin` has one for each `https://` URL in `--also-rpc`, in order.
//!
//! TRANSPORT is `--mailbox M` for a directory mailbox on one host, or for TCP
//! `--listen HOST:PORT [--accept-from IP,...]`, `--peer-address HOST:PORT` or
//! both. One party that listens is enough, if the other has its address. With
//! `--accept-from`, only connections from those addresses are read.
//!
//! Each session lives in its own private directory with its keystore and
//! journal. Synthetic keys and local development networks only.
//!
//! Every command first keeps its memory, which may hold keys, out of core
//! dumps. On Linux it also makes the process non-dumpable, so other
//! processes of the same user cannot trace it or read its memory.

// The library forbids unsafe code. This binary allows it in one function,
// for two system calls the standard library does not offer.
#![deny(unsafe_code)]

mod backup;
mod balance;
mod deal;
mod elsewhere;
mod words;

use std::{
    collections::BTreeMap,
    env, fs,
    io::{ErrorKind, Write},
    net::TcpListener,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::ExitCode,
    thread::sleep,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use bitcoin::{Txid, hashes::Hash as _};
use ptlc_swap_engine::{
    btc::BitcoinClient,
    http::Limits,
    nom::{
        self, PLASMA_CONTRACT, QSR, TokenStandard, abi, address_text, amount_from_u128,
        block::{Account, Position, Template, USER_SEND},
        client::NomClient,
    },
    peer::{
        call::Line,
        envelope::{Envelope, EnvelopeError},
    },
    runtime::{
        self as runtime, AbortAfter, Runtime, RuntimeError,
        adopt::{self, AdoptError, adopt},
        bump::Bump,
        devnet,
        funding::{RefundError, output_address, refund_by_hand},
        holdings::{holdings, left_behind},
        keystore::{
            BitcoinOutput, Card, Keystore, KeystoreError, MIN_PASSPHRASE, random, read_passphrase,
            read_seed,
        },
        mailbox::{Mailbox, Transport},
        reclaim::{
            Open, ReclaimError, Step, open_entries, receive_by_hand, reclaim_by_hand, sent_in,
        },
        spread,
        tcp::TcpTransport,
    },
    session::{
        Intent, Role, Session,
        agreement::{
            Agreement, BitcoinAgreement, BitcoinLeg, BitcoinNetwork, BitcoinTiming, Leg, NomLeg,
            Party, Terms, Timing,
        },
        expectation::{Expectation, Mismatch},
        journal::{JournalError, SessionJournal},
        message::Body,
        status::{away, loss, report, utc},
    },
    text::one_line,
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use deal::{BitcoinChain, Pace, Sum, sum};

const USAGE: &str = "usage: ptlc-swap COMMAND [OPTIONS]. `ptlc-swap help` lists both.";
/// What `ptlc-swap help` prints.
const HELP: &str = include_str!("help.txt");

type Failure = String;

/// The options that choose a peer transport.
const TRANSPORT: &[&str] = &["mailbox", "listen", "peer-address", "accept-from"];
/// The options that name the NoM node.
const NOM_NODE: &[&str] = &["rpc", "rpc-pin"];
/// The options that say what a party gives and gets, and how fast.
const DEAL: &[&str] = &[
    "give",
    "get",
    "start-within",
    "confirm",
    "btc-confirm",
    "confirmations",
    "bitcoin-confirmations",
    "bitcoin-network",
    "fee-sat",
];
/// The options that name the Bitcoin node and wallet.
const BITCOIN_NODE: &[&str] = &[
    "bitcoin-rpc",
    "bitcoin-rpc-pin",
    "bitcoin-cookie",
    "bitcoin-wallet",
];

/// The options that `command` takes, if there is such a command.
fn options_of(command: &str) -> Option<&'static [&'static [&'static str]]> {
    Some(match command {
        "keygen" => &[&[
            "dir",
            "role",
            "account-seed-file",
            "bitcoin-address",
            "passphrase-file",
        ]],
        "card" => &[&["dir", "passphrase-file"]],
        "terms" | "limits" => &[DEAL, NOM_NODE, BITCOIN_NODE],
        "offer" => &[&["dir", "peer", "terms", "passphrase-file"]],
        "accept" => &[
            &["dir", "peer", "expect", "wait", "passphrase-file"],
            TRANSPORT,
        ],
        "run" => &[
            &[
                "dir",
                "poll",
                "for",
                "passphrase-file",
                "bump-feerate",
                "bump-after",
                "bump-max-sat",
                "min-unlock-price",
                "also-rpc",
                "also-rpc-pin",
                "abort-after-records",
                "abort-after-prepared",
                "abort-after-message",
            ],
            NOM_NODE,
            BITCOIN_NODE,
            TRANSPORT,
        ],
        "status" => &[&["dir"]],
        "agreement" => &[&["dir"]],
        "backup" => &[&["dir", "to"]],
        "balance" => &[&["dir", "address", "passphrase-file"], NOM_NODE],
        "recheck" => &[&["dir"], NOM_NODE, BITCOIN_NODE],
        "refund" => &[
            &[
                "dir",
                "funding",
                "to",
                "fee-sat",
                "terms",
                "peer",
                "passphrase-file",
            ],
            BITCOIN_NODE,
        ],
        "reclaim" => &[&["dir", "entry", "passphrase-file"], NOM_NODE],
        "receive" => &[&["dir", "passphrase-file"], NOM_NODE],
        "adopt" => &[
            &["dir", "entry", "peer", "expect", "wait", "passphrase-file"],
            NOM_NODE,
            TRANSPORT,
        ],
        "repair" => &[&["dir"]],
        "devnet-seed" => &[&["mnemonic-file", "index", "out"]],
        "devnet-fuse" => &[&["rpc", "sponsor-seed-file", "for-seed-file", "qsr"]],
        _ => return None,
    })
}

fn fail(context: &str, error: impl std::fmt::Display) -> Failure {
    format!("{context}: {error}")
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

    /// Refuse any option `allowed` does not name, so that a mistyped one,
    /// such as `--passphrase` for `--passphrase-file`, is not ignored.
    fn allow(&self, allowed: &[&[&str]]) -> Result<(), Failure> {
        match self
            .0
            .keys()
            .find(|name| !allowed.iter().any(|group| group.contains(&name.as_str())))
        {
            Some(name) => Err(format!("--{name} is not an option of this command")),
            None => Ok(()),
        }
    }

    /// Refuse `--name` unless `--needs` is given too.
    fn requires(&self, name: &str, needs: &str) -> Result<(), Failure> {
        if self.0.contains_key(name) && !self.0.contains_key(needs) {
            return Err(format!("--{name} goes only with --{needs}"));
        }
        Ok(())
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

    /// The number of confirmations in `--{name}`, or `default`.
    fn depth(&self, name: &str, default: u32, most: u32) -> Result<u32, Failure> {
        match self.0.get(name) {
            Some(value) => value
                .parse()
                .ok()
                .filter(|depth| (1..=most).contains(depth))
                .ok_or_else(|| format!("--{name} needs a number from 1 to {most}")),
            None => Ok(default),
        }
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
    if text.len() != 64 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("expected 64 hexadecimal digits".into());
    }
    let mut bytes = [0; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * index..2 * index + 2], 16)
            .map_err(|_| "expected hexadecimal digits".to_owned())?;
    }
    Ok(bytes)
}

/// Read a JSON file. The peer writes its card, and an error can quote it.
fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, Failure> {
    let context = path.display().to_string();
    let bytes = fs::read(path).map_err(|error| fail(&context, error))?;
    serde_json::from_slice(&bytes).map_err(|error| fail(&context, one_line(&error.to_string())))
}

/// The first line of `--passphrase-file`, if given. The file must be a
/// small regular file only its owner can read.
fn passphrase(options: &Options) -> Result<Option<Zeroizing<Vec<u8>>>, Failure> {
    let Some(path) = options.0.get("passphrase-file") else {
        return Ok(None);
    };
    read_passphrase(Path::new(path))
        .map(Some)
        .map_err(|error| match error {
            KeystoreError::Invalid => {
                "the passphrase file must be a small regular file only its owner can read"
                    .to_owned()
            }
            error => fail("passphrase file", error),
        })
}

/// The session's keystore, sealed or not.
fn open_keys(options: &Options, directory: &Path) -> Result<Keystore, Failure> {
    match passphrase(options)? {
        Some(passphrase) => Keystore::open_sealed(directory, &passphrase),
        None => Keystore::open(directory),
    }
    .map_err(|error| match error {
        KeystoreError::Sealed => "the keystore is sealed: give --passphrase-file".to_owned(),
        KeystoreError::NotSealed => {
            "the keystore is not sealed: leave out --passphrase-file".to_owned()
        }
        KeystoreError::Passphrase => "the passphrase does not open the keystore".to_owned(),
        error => fail(&format!("keystore in {}", directory.display()), error),
    })
}

/// The account seed in the file that `--{name}` gives.
fn seed_in(options: &Options, name: &str) -> Result<Zeroizing<[u8; 32]>, Failure> {
    let path = options.path(name)?;
    read_seed(&path).map_err(|error| match error {
        KeystoreError::Invalid => format!(
            "--{name}: {} has to be a plain file with the 64 hexadecimal digits of the seed, \
             which only its owner can read (`chmod 600`)",
            path.display()
        ),
        error => fail(&format!("--{name}"), error),
    })
}

/// Print the card for the peer, and beside it what only its owner needs.
fn show_card(card: &Card) {
    println!("{}", serde_json::to_string_pretty(card).unwrap_or_default());
    show(
        &mut std::io::stderr(),
        &format!(
            "This is the card for the peer, if you begin a swap with these keys. Your NoM account \
             is {}. It needs fused QSR, if it has none yet.",
            address_text(&card.account)
        ),
    );
}

fn keygen(options: &Options) -> Result<(), Failure> {
    let directory = options.path("dir")?;
    let role = match options.get("role")? {
        "alice" => Role::Alice,
        "bob" => Role::Bob,
        other => return Err(format!("unknown role {other}")),
    };
    let seed = seed_in(options, "account-seed-file")?;
    // Every input is checked before the directory exists, so a refused
    // keygen leaves nothing behind that would refuse the next one.
    let output = options
        .0
        .get("bitcoin-address")
        .map(|address| bitcoin_output("bitcoin-address", address))
        .transpose()?;
    let passphrase = passphrase(options)?;
    if passphrase
        .as_ref()
        .is_some_and(|passphrase| passphrase.len() < MIN_PASSPHRASE)
    {
        return Err(format!(
            "the passphrase needs at least {MIN_PASSPHRASE} bytes"
        ));
    }
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .map_err(|error| match error.kind() {
            ErrorKind::AlreadyExists => format!(
                "{} is there already. Each swap needs a new directory, with keys of its own",
                directory.display()
            ),
            _ => fail("session directory", error),
        })?;
    let keys = match passphrase {
        Some(passphrase) => Keystore::generate_sealed(&directory, role, &seed, output, &passphrase),
        None => Keystore::generate(&directory, role, &seed, output),
    }
    .map_err(|error| {
        // The directory is new: remove it while it is still empty.
        let _ = fs::remove_dir(&directory);
        fail("keystore", error)
    })?;
    show_card(&keys.card());
    Ok(())
}

fn card(options: &Options) -> Result<(), Failure> {
    let keys = open_keys(options, &options.path("dir")?)?;
    show_card(&keys.card());
    Ok(())
}

/// The P2TR output key of an address, and the accepted network it is for.
/// Signet shares its address encoding, `tb1p...`, with Bitcoin's other test
/// chains, so an address of one of those is taken for a signet address.
fn bitcoin_output(name: &str, address: &str) -> Result<BitcoinOutput, Failure> {
    let refused = || {
        format!(
            "--{name} needs a P2TR address on an accepted network: regtest (bcrt1p...) or signet \
             (tb1p...)"
        )
    };
    let address = address
        .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
        .map_err(|_| refused())?;
    let network = BitcoinNetwork::ALL
        .into_iter()
        .find(|network| address.is_valid_for_network(network.network()))
        .ok_or_else(refused)?;
    let script = address.assume_checked().script_pubkey();
    if !script.is_p2tr() {
        return Err(refused());
    }
    Ok(BitcoinOutput {
        network,
        key: script.as_bytes()[2..34]
            .try_into()
            .map_err(|_| "P2TR key length")?,
    })
}

/// The output key in `card` for a swap on `network`.
fn output_on(card: &Card, network: BitcoinNetwork) -> Result<[u8; 32], Failure> {
    let whose = match card.role {
        Role::Alice => "Alice",
        Role::Bob => "Bob",
    };
    let output = card
        .bitcoin_output()
        .ok_or(format!("{whose}'s card names no Bitcoin address"))?;
    if output.network != network {
        return Err(format!(
            "{whose}'s card names a {} address, but the terms are for {}",
            output.network.chain(),
            network.chain()
        ));
    }
    Ok(output.key)
}

/// The terms Alice proposes. Keys, accounts and `T` come from the cards.
#[derive(Deserialize)]
#[serde(tag = "profile", deny_unknown_fields)]
enum TermsFile {
    #[serde(rename = "v1a")]
    V1a {
        chain_id: u64,
        genesis: String,
        confirmations: u64,
        long: LegTerms,
        short: LegTerms,
        timing: Timing,
    },
    #[serde(rename = "v1b")]
    V1b {
        chain_id: u64,
        genesis: String,
        confirmations: u64,
        nom: LegTerms,
        bitcoin: BitcoinTerms,
        timing: BitcoinTiming,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BitcoinTerms {
    /// The Bitcoin network; regtest when absent.
    #[serde(default)]
    network: BitcoinNetwork,
    /// The genesis block hash as `getblockhash 0` prints it.
    genesis: String,
    amount_sat: u64,
    /// The refund locktime `L` in Unix seconds.
    locktime: u32,
    fee_sat: u64,
    confirmations: u32,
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

/// The agreement between the two cards on the terms in `file`.
fn agree(file: TermsFile, alice: &Card, bob: &Card, session: [u8; 32]) -> Result<Terms, Failure> {
    let alice_party = Party {
        identity: alice.identity,
        account: alice.account,
    };
    let bob_party = Party {
        identity: bob.identity,
        account: bob.account,
    };
    let adaptor = alice.adaptor.ok_or("Alice's card has no adaptor point")?;
    Ok(match file {
        TermsFile::V1a {
            chain_id,
            genesis,
            confirmations,
            long,
            short,
            timing,
        } => Terms::V1a(Agreement {
            version: Agreement::VERSION,
            session,
            chain_id,
            genesis: hex32(&genesis)?,
            confirmations,
            alice: alice_party,
            bob: bob_party,
            adaptor,
            long: leg(&long, alice.lock_key)?,
            short: leg(&short, bob.lock_key)?,
            timing,
        }),
        TermsFile::V1b {
            chain_id,
            genesis,
            confirmations,
            nom,
            bitcoin,
            timing,
        } => {
            let nom = leg(&nom, [0; 32])?;
            Terms::V1b(BitcoinAgreement {
                version: BitcoinAgreement::VERSION,
                session,
                chain_id,
                genesis: hex32(&genesis)?,
                confirmations,
                alice: alice_party,
                bob: bob_party,
                adaptor,
                nom: NomLeg {
                    token: nom.token,
                    amount: nom.amount,
                    expiry: nom.expiry,
                },
                bitcoin: BitcoinLeg {
                    network: bitcoin.network,
                    genesis: hex32(&bitcoin.genesis)?,
                    alice_key: alice.bitcoin_key,
                    bob_key: bob.bitcoin_key,
                    amount_sat: bitcoin.amount_sat,
                    locktime: bitcoin.locktime,
                    bob_output_key: output_on(bob, bitcoin.network)?,
                    alice_output_key: output_on(alice, bitcoin.network)?,
                    fee_sat: bitcoin.fee_sat,
                    confirmations: bitcoin.confirmations,
                },
                timing,
            })
        }
    })
}

/// What a claim or a refund of bitcoin pays unless --fee-sat says so.
const FEE_SAT: u64 = 1_000;

/// Alice's terms for Bob, from her keys, his card and the file of terms.
fn her_terms(options: &Options, keys: &Keystore) -> Result<Terms, Failure> {
    let alice = keys.card();
    let bob: Card = read_json(&options.path("peer")?)?;
    let file: TermsFile = read_json(&options.path("terms")?)?;
    if alice.role != Role::Alice || bob.role != Role::Bob {
        return Err("--dir has to be Alice's, and --peer Bob's card".into());
    }
    let session = random().map_err(|error| fail("random", error))?;
    agree(file, &alice, &bob, session)
}

/// Beside Alice's keys once they were in an offer. Her keys have `t`, which
/// Bob knows after a swap, so a second one with them would be his for nothing.
/// A journal says so too, until someone deletes it to make `offer` work again.
const OFFERED: &str = "offered";

/// Note that these keys have been offered, or refuse a second offer of them.
fn offer_once(directory: &Path) -> Result<(), Failure> {
    let mark = directory.join(OFFERED);
    let mut new = fs::OpenOptions::new();
    match new.write(true).create_new(true).mode(0o600).open(&mark) {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => Err(format!(
            "the keys in {} have been in an offer. {}",
            directory.display(),
            one_swap(directory)
        )),
        Err(error) => Err(fail("session directory", error)),
    }
}

const ONE_SWAP: &str = "Never use its keys for another one: the peer of the first could take what \
                        you lock. Make a new directory with `keygen`. To go on with that swap, \
                        start `run`, or see \"A lost directory\" in docs/DEVNET_SWAP.md if the \
                        journal is gone";

/// The same for this directory. Whoever has typed the command again has emptied the file that
/// took its output the first time, and the other party may need that file one day.
fn one_swap(directory: &Path) -> String {
    match SessionJournal::view(directory) {
        Ok(_) => format!(
            "{ONE_SWAP}. If this command has just emptied the file of the agreement, `ptlc-swap \
             agreement --dir {}` prints it again",
            directory.display()
        ),
        Err(_) => ONE_SWAP.to_owned(),
    }
}

fn has_a_swap(directory: &Path) -> Failure {
    let name = directory.display();
    format!("{name} has a swap already. {}", one_swap(directory))
}

/// An agreement as a party keeps it, with the number by which it is known.
#[derive(Serialize)]
struct Agreed<'a> {
    agreement: String,
    #[serde(flatten)]
    terms: &'a Terms,
}

fn in_full(terms: &Terms) -> String {
    let agreed = Agreed {
        agreement: hex(&terms.digest()),
        terms,
    };
    serde_json::to_string_pretty(&agreed).unwrap_or_default()
}

/// Begin a session, and say to the person at the screen what it means.
fn begin(directory: &Path, role: Role, terms: Terms) -> Result<(), Failure> {
    let agreement = in_full(&terms);
    let journal = SessionJournal::create(directory, role, terms).map_err(|error| match error {
        JournalError::Storage(error) if error.kind() == ErrorKind::AlreadyExists => {
            has_a_swap(directory)
        }
        error => fail("journal", error),
    })?;
    println!("{agreement}");
    let words = words::begun(journal.session(), unix_now());
    show(&mut std::io::stderr(), &format!("\n{words}"));
    Ok(())
}

fn offer(options: &Options) -> Result<(), Failure> {
    let directory = options.path("dir")?;
    let keys = open_keys(options, &directory)?;
    // Before anything about terms that may be too old by now.
    if directory.join(SessionJournal::NAME).exists() {
        return Err(has_a_swap(&directory));
    }
    let terms = her_terms(options, &keys)?;
    terms
        .validate_new()
        .map_err(|error| fail("agreement", error))?;
    let deadline = terms.alice_fund_deadline();
    if deadline <= unix_now() {
        return Err(format!(
            "with these terms, you had to lock yours before {}: make new ones with `terms`",
            utc(deadline)
        ));
    }
    offer_once(&directory)?;
    begin(&directory, Role::Alice, terms)
}

/// Whether an offer names exactly these two cards.
fn names_cards(terms: &Terms, alice: &Card, bob: &Card) -> bool {
    names_card(terms, Role::Alice, alice) && names_card(terms, Role::Bob, bob)
}

/// Whether all that these terms have of the party in `role` is from this card.
fn names_card(terms: &Terms, role: Role, card: &Card) -> bool {
    let party = terms.party(role);
    let is_party = party.identity == card.identity && party.account == card.account;
    let has_point = role == Role::Bob || Some(*terms.adaptor()) == card.adaptor;
    let has_keys = match terms {
        Terms::V1a(agreement) => {
            let leg = match role {
                Role::Alice => &agreement.long,
                Role::Bob => &agreement.short,
            };
            leg.lock_key == card.lock_key
        }
        Terms::V1b(agreement) => {
            let leg = &agreement.bitcoin;
            let (key, output_key) = match role {
                Role::Alice => (leg.alice_key, leg.alice_output_key),
                Role::Bob => (leg.bob_key, leg.bob_output_key),
            };
            let output = BitcoinOutput {
                network: leg.network,
                key: output_key,
            };
            key == card.bitcoin_key && card.bitcoin_output() == Some(output)
        }
    };
    is_party && has_point && has_keys
}

/// What a file for `refund` can have.
enum HerFile {
    /// An agreement as [`in_full`] writes it, which either party can keep.
    Agreement(Box<Terms>),
    /// The terms of an offer. They are an agreement only with both parties' keys.
    Offer,
}

fn her_file(path: &Path) -> Result<HerFile, Failure> {
    let context = path.display().to_string();
    let text = fs::read(path).map_err(|error| fail(&context, error))?;
    let neither = |error: serde_json::Error| {
        format!(
            "{context}: this is not an agreement, as `offer` and `accept` print it, and not the \
             terms of an offer, as `terms` prints them ({})",
            one_line(&error.to_string())
        )
    };
    let mut file: serde_json::Value = serde_json::from_slice(&text).map_err(neither)?;
    let number = file
        .as_object_mut()
        .and_then(|file| file.remove("agreement"));
    let Some(number) = number else {
        serde_json::from_value::<TermsFile>(file).map_err(neither)?;
        return Ok(HerFile::Offer);
    };
    let terms: Terms = serde_json::from_value(file).map_err(neither)?;
    match number == hex(&terms.digest()) {
        true => Ok(HerFile::Agreement(Box::new(terms))),
        false => Err(format!(
            "{context}: the number is not that of the agreement below it, so somebody has changed \
             one of them"
        )),
    }
}

/// Where `refund` has the agreement from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Source {
    Journal,
    /// A file that has it with its number.
    File,
    /// The files of her offer.
    Offer,
}

/// What `refund` goes by without a journal. A file with the agreement can be from Bob, or
/// from somebody who says so. A refund pays to the address in it, so all that it has of
/// Alice has to be from her own keys.
fn her_agreement(options: &Options, keys: &Keystore) -> Result<(Terms, Source), Failure> {
    let path = options.path("terms")?;
    let name = path.display();
    let terms = match her_file(&path)? {
        HerFile::Agreement(terms) => *terms,
        HerFile::Offer if options.0.contains_key("peer") => {
            return Ok((her_terms(options, keys)?, Source::Offer));
        }
        HerFile::Offer => {
            return Err(format!(
                "{name}: these are the terms of an offer. They need Bob's card too, as --peer. Or \
                 give the agreement that `offer` or `accept` has printed: that is enough alone"
            ));
        }
    };
    if !names_card(&terms, Role::Alice, &keys.card()) {
        return Err(format!(
            "{name}: this is agreement {}, and it was made with other keys than those in --dir. One \
             of the two is of another swap. Nothing is lost by that: look which one, and take \
             that of the swap that you have lost",
            hex(&terms.digest())
        ));
    }
    if options.0.contains_key("peer") {
        let bob: Card = read_json(&options.path("peer")?)?;
        if !names_card(&terms, Role::Bob, &bob) {
            return Err(format!(
                "--peer: this card is not in the agreement of {name}, which is enough alone: leave \
                 --peer out"
            ));
        }
    }
    Ok((terms, Source::File))
}

/// Whether an envelope holds an Offer between these two cards.
fn offers_to(envelope: &Envelope, (alice, bob): &(Card, Card)) -> Result<(), EnvelopeError> {
    match names_cards(envelope.open_offer()?, alice, bob) {
        true => Ok(()),
        false => Err(EnvelopeError::Offer),
    }
}

/// Whether Bob takes `terms` at `now`. If he has `locked` already, and lost the
/// directory that knows it, he took them while he still could.
fn takes(limits: &Expectation, terms: &Terms, now: i64, locked: bool) -> Result<(), Mismatch> {
    let at = match locked {
        true => now.min(terms.bob_fund_deadline() - 1),
        false => now,
    };
    limits.check(terms, at)
}

/// Print the agreement as `offer` or `accept` did. This also works while `run` goes on, and
/// from the beginning of a damaged journal.
fn print_agreement(options: &Options) -> Result<(), Failure> {
    println!("{}", in_full(&agreement_in(&options.path("dir")?)?));
    Ok(())
}

fn agreement_in(directory: &Path) -> Result<Terms, Failure> {
    let terms = match SessionJournal::view(directory) {
        Ok(view) => Ok(view.session.terms()),
        Err(JournalError::Invalid | JournalError::OtherVersion) => {
            SessionJournal::beginning(directory).map(|session| session.terms())
        }
        Err(error) => Err(error),
    };
    terms.map_err(|error| unreadable(directory, error))
}

fn accept(options: &Options) -> Result<(), Failure> {
    let directory = options.path("dir")?;
    let keys = open_keys(options, &directory)?;
    // He would wait for an offer in vain.
    if keys.role() == Role::Bob && directory.join(SessionJournal::NAME).exists() {
        return Err(has_a_swap(&directory));
    }
    let terms = offered(options, &keys, false)?;
    begin(&directory, Role::Bob, terms)
}

/// The terms of Alice's Offer, once it is there, if Bob takes them. He may have
/// `locked` under them already.
fn offered(options: &Options, keys: &Keystore, locked: bool) -> Result<Terms, Failure> {
    let bob = keys.card();
    let alice: Card = read_json(&options.path("peer")?)?;
    if alice.role != Role::Alice || bob.role != Role::Bob {
        return Err("only Bob does this: --dir has to be his, and --peer Alice's card".into());
    }
    // Alice writes the agreement; Bob's own limits decide whether he takes it.
    let limits: Expectation = read_json(&options.path("expect")?)?;
    let mut mailbox = transport(options, Role::Bob, keys.line(alice.identity))?;
    let cards = (alice.clone(), bob.clone());
    mailbox.only(Box::new(move |envelope| offers_to(envelope, &cards)));
    let wait = options.seconds("wait", 120)?;
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(wait))
        .ok_or("--wait is too large")?;
    // What it prints on its output is the agreement.
    let mut log = Log::new(Role::Bob);
    let mut problem = String::new();
    loop {
        for envelope in mailbox.receive().map_err(|error| fail("mailbox", error))? {
            // The mailbox gives what it finds.
            let Ok(terms) = envelope.open_offer() else {
                continue;
            };
            if !names_cards(terms, &alice, &bob) {
                continue;
            }
            let refused = |why: String| format!("{}\nrefused this Offer: {why}", in_full(terms));
            terms
                .validate_new()
                .map_err(|broken| refused(broken.to_string()))?;
            takes(&limits, terms, unix_now(), locked).map_err(|mismatch| {
                refused(match mismatch {
                    Mismatch::Late => format!(
                        "{mismatch}. If you had locked yours, and have lost the directory since, \
                         use `ptlc-swap adopt`"
                    ),
                    mismatch => mismatch.to_string(),
                })
            })?;
            return Ok(terms.clone());
        }
        let mut say = |what: &str| {
            if let Some(line) = log.line(what, unix_now()) {
                show(&mut std::io::stderr(), &line);
            }
        };
        say("waiting for Alice's offer");
        for newest in mailbox.take_problems() {
            say(&newest);
            problem = format!(". The last problem was: {newest}");
        }
        if Instant::now() > deadline {
            return Err(format!(
                "no offer for these cards arrived in {wait} s. Alice's `run` has to be going, with \
                 the same mailbox, or at the other end of --peer-address, or with this address as \
                 its own --peer-address. And both cards have to be those of her offer{problem}"
            ));
        }
        sleep(Duration::from_secs(1));
    }
}

/// What the party gives and gets, and how long each step may take. A token
/// other than ZNN and QSR has the decimals that the NoM node knows.
///
/// How long a Bitcoin transaction takes depends on the network. Without one,
/// nothing is assumed: with regtest's thirty seconds, Bob's limits would leave
/// him a minute and a half on signet.
fn deal(
    options: &Options,
    network: Option<BitcoinNetwork>,
) -> Result<((Sum, Sum), Pace, u64), Failure> {
    let decimals = |token: &TokenStandard| {
        if !options.0.contains_key("rpc") {
            return Err("a token given as zts1... needs --rpc, for its decimals".to_owned());
        }
        let known = nom_client(options)?
            .token_decimals(token)
            .map_err(|error| fail("token", error))?;
        known
            .map(u32::from)
            .ok_or_else(|| "the NoM node knows no such token".to_owned())
    };
    let side = |name| sum(options.get(name)?, decimals);
    let sums = (side("give")?, side("get")?);
    let momentums = options.depth("confirmations", 1, 1_000)?;
    let blocks = options.depth("bitcoin-confirmations", 2, 100)?;
    // Signet has a block every ten minutes on average.
    let block = match network {
        Some(BitcoinNetwork::Signet) => 3_600,
        Some(BitcoinNetwork::Regtest) => 15,
        None => {
            let on_bitcoin = matches!(sums, (Sum::Bitcoin(_), _) | (_, Sum::Bitcoin(_)));
            if on_bitcoin && !options.0.contains_key("btc-confirm") {
                return Err(
                    "a swap for bitcoin needs the network, for how long its blocks take: \
                     --bitcoin-network regtest or signet, or --bitcoin-rpc and --bitcoin-cookie. \
                     Or it needs --btc-confirm"
                        .into(),
                );
            }
            15
        }
    };
    let pace = Pace {
        start: options.seconds("start-within", 600)?,
        confirm: options.seconds("confirm", 20 * (u64::from(momentums) + 1))?,
        btc_confirm: options.seconds("btc-confirm", block * u64::from(blocks))?,
        depth: (momentums.into(), blocks),
    };
    let fee_sat = match options.0.get("fee-sat") {
        Some(fee) => fee
            .parse()
            .ok()
            .filter(|fee| *fee > 0)
            .ok_or("--fee-sat needs a number of satoshis")?,
        None => FEE_SAT,
    };
    Ok((sums, pace.check()?, fee_sat))
}

/// The Bitcoin network that `--bitcoin-network` names, or else the one of the
/// node.
fn network_of(
    options: &Options,
    node: Option<BitcoinNetwork>,
) -> Result<Option<BitcoinNetwork>, Failure> {
    let Some(name) = options.0.get("bitcoin-network") else {
        return Ok(node);
    };
    let named = BitcoinNetwork::ALL
        .into_iter()
        .find(|network| network.chain() == name)
        .ok_or("--bitcoin-network takes regtest or signet")?;
    match node {
        Some(node) if node != named => Err(format!(
            "the Bitcoin node is on {}, and --bitcoin-network says {name}",
            node.chain()
        )),
        _ => Ok(Some(named)),
    }
}

/// The network and genesis of the Bitcoin node, if the options name one.
fn bitcoin_chain(options: &Options) -> Result<Option<BitcoinChain>, Failure> {
    let Some(node) = bitcoin_client(options)? else {
        return Ok(None);
    };
    let context = |error| fail("bitcoin node", error);
    let chain = node.chain_info().map_err(context)?.chain;
    let network = BitcoinNetwork::ALL
        .into_iter()
        .find(|network| network.chain() == chain)
        .ok_or_else(|| {
            format!("the Bitcoin node is on {chain}, and the engine takes regtest and signet only")
        })?;
    Ok(Some((network, node.genesis_hash().map_err(context)?)))
}

/// Print Alice's terms, or Bob's limits, for the deal that the options name.
fn write_deal(options: &Options, role: Role) -> Result<(), Failure> {
    let bitcoin = bitcoin_chain(options)?;
    let network = network_of(options, bitcoin.map(|(network, _)| network))?;
    let (sums, pace, fee_sat) = deal(options, network)?;
    let file = match role {
        Role::Alice => {
            let node = nom_client(options)?;
            let context = |error| fail("NoM node", error);
            let chain_id = node.frontier_momentum().map_err(context)?.chain_id;
            if chain_id == 1 {
                return Err("the NoM node is on mainnet, which the engine refuses".into());
            }
            let nom = (chain_id, node.genesis_hash().map_err(context)?);
            deal::terms(sums, pace, fee_sat, nom, bitcoin, unix_now())?
        }
        Role::Bob => deal::limits(sums, pace, fee_sat)?,
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&file).map_err(|error| fail("json", error))?
    );
    Ok(())
}

/// The directory mailbox from `--mailbox`, or TCP from `--listen`,
/// `--peer-address` or both.
fn transport(options: &Options, role: Role, line: Line) -> Result<Box<dyn Transport>, Failure> {
    if let Some(root) = options.0.get("mailbox") {
        let mailbox =
            Mailbox::open(Path::new(root), role).map_err(|error| fail("mailbox", error))?;
        return Ok(Box::new(mailbox));
    }
    let (listen, address) = (options.0.get("listen"), options.0.get("peer-address"));
    if listen.is_none() && address.is_none() {
        return Err("give --mailbox, --listen, --peer-address, or the last two".into());
    }
    let listener = listen
        .map(TcpListener::bind)
        .transpose()
        .map_err(|error| fail("listen", error))?;
    let mut tcp = TcpTransport::new(listener, address.map(String::as_str), line)
        .map_err(|error| fail("listen", error))?;
    if let Some(list) = options.0.get("accept-from") {
        let addresses = list
            .split(',')
            .map(|address| address.trim().parse())
            .collect::<Result<Vec<std::net::IpAddr>, _>>()
            .map_err(|_| "--accept-from needs IP addresses separated by commas")?;
        // No connection comes from these, so they would refuse every one.
        if addresses
            .iter()
            .any(|address| address.is_unspecified() || address.is_multicast())
        {
            return Err(
                "--accept-from takes the peer's own addresses, not 0.0.0.0, :: or a \
                        multicast address"
                    .into(),
            );
        }
        tcp = tcp.accept_only(addresses);
    }
    Ok(Box::new(tcp))
}

/// The certificate digest `--NAME-pin` gives for the node at `--NAME`. An
/// `https://` URL needs one, and an `http://` URL takes none.
fn pin(options: &Options, name: &str) -> Result<Option<[u8; 32]>, Failure> {
    let pin = options.0.get(&format!("{name}-pin"));
    pin_of(options.get(name)?, pin.map(String::as_str), name)
}

/// The same for `url`, one of those in `--{name}`, with the digest `pin`.
fn pin_of(url: &str, pin: Option<&str>, name: &str) -> Result<Option<[u8; 32]>, Failure> {
    let https = url.starts_with("https://");
    if https && !cfg!(feature = "tls") {
        return Err(format!(
            "an https:// URL in --{name} needs a build with --features tls"
        ));
    }
    match pin {
        Some(text) if https => hex32(text)
            .map(Some)
            .map_err(|error| format!("--{name}-pin: {error}")),
        Some(_) => Err(format!("--{name}-pin goes only with an https:// URL")),
        None if https => Err(format!("an https:// URL in --{name} needs --{name}-pin")),
        None => Ok(None),
    }
}

/// The NoM node at `--rpc`, pinned by `--rpc-pin` when it is https.
fn nom_client(options: &Options) -> Result<NomClient, Failure> {
    let pin = pin(options, "rpc")?;
    nom_node(options.get("rpc")?, pin, Limits::default())
}

fn nom_node(url: &str, pin: Option<[u8; 32]>, limits: Limits) -> Result<NomClient, Failure> {
    let client = NomClient::new(url, limits);
    let client = match pin {
        Some(pin) => client.and_then(|client| client.with_pin(pin)),
        None => client,
    };
    client.map_err(|error| fail("rpc endpoint", error))
}

/// The NoM nodes in `--also-rpc`, which get this party's blocks too. The next
/// digest in `--also-rpc-pin` pins each https one.
fn further_nodes(options: &Options) -> Result<Vec<NomClient>, Failure> {
    let list = |name: &str| -> Vec<&str> {
        let list = options.0.get(name).map(String::as_str);
        list.map_or_else(Vec::new, |list| list.split(',').collect())
    };
    let (urls, pins) = (list("also-rpc"), list("also-rpc-pin"));
    if urls.len() > spread::MOST {
        return Err(format!("--also-rpc takes {} nodes at most", spread::MOST));
    }
    let mut pins = pins.into_iter();
    let nodes = urls.into_iter().map(|url| {
        let digest = url.starts_with("https://").then(|| pins.next()).flatten();
        nom_node(url, pin_of(url, digest, "also-rpc")?, spread::LIMITS)
    });
    let nodes = nodes.collect::<Result<_, _>>()?;
    match pins.next() {
        Some(_) => Err("--also-rpc-pin has more digests than --also-rpc has https:// URLs".into()),
        None => Ok(nodes),
    }
}

/// The Bitcoin node at `--bitcoin-rpc`, if one is given.
fn bitcoin_client(options: &Options) -> Result<Option<BitcoinClient>, Failure> {
    let Some(url) = options.0.get("bitcoin-rpc") else {
        return Ok(None);
    };
    let bitcoin_pin = pin(options, "bitcoin-rpc")?;
    let client = BitcoinClient::new(
        url,
        &options.path("bitcoin-cookie")?,
        options.0.get("bitcoin-wallet").map(String::as_str),
    )
    .map_err(|error| fail("bitcoin node", error))?;
    match bitcoin_pin {
        Some(pin) => client
            .with_pin(pin)
            .map(Some)
            .map_err(|error| fail("bitcoin node", error)),
        None => Ok(Some(client)),
    }
}

/// Check that the blocks and momentums the session's runtime noted are
/// still in the chains. A runtime stops watching once its session ends;
/// this shows a deeper reorganization that came later. It checks the nodes
/// as `run` does, reads the chains and writes no notes. The session's
/// runtime must have stopped, since this opens its journal.
fn recheck(options: &Options) -> Result<(), Failure> {
    let directory = options.path("dir")?;
    let nom = nom_client(options)?;
    let bitcoin = bitcoin_client(options)?;
    let view = SessionJournal::view(&directory).map_err(|error| unreadable(&directory, error))?;
    if matches!(view.session.terms(), Terms::V1b(_)) && bitcoin.is_none() {
        return Err(WITHOUT_BITCOIN.into());
    }
    let report =
        runtime::recheck(&directory, &nom, bitcoin.as_ref()).map_err(|error| error.to_string())?;
    for line in &report.lost {
        println!("lost: {line}");
    }
    for line in &report.unknown {
        println!("unknown: {line}");
    }
    if let Some(reason) = &report.reorganized {
        println!("the runtime saw: {reason}");
    }
    println!(
        "{} noted blocks and momentums are still in the chains",
        report.held
    );
    if !view.session.summary().done {
        println!("the swap is not over yet, and `run` may still note more: check again after it");
    }
    if report.holds() {
        Ok(())
    } else {
        Err("the chains no longer hold everything the runtime noted".into())
    }
}

/// What `--min-unlock-price` asks for, by default nothing. `unlocks` says
/// whether the party has an Unlock on NoM.
fn least_unlock_price(options: &Options, unlocks: bool) -> Result<u64, Failure> {
    match options.0.get("min-unlock-price") {
        None => Ok(0),
        Some(_) if !unlocks => {
            Err("Bob has no NoM Unlock in a v1b swap: --min-unlock-price is not his".into())
        }
        Some(times) => times
            .parse()
            .map_err(|_| "--min-unlock-price needs a whole number".into()),
    }
}

/// Print a line, if that is possible. `println` would end the program otherwise,
/// and the swap with it: the output may go to a file on a disk that is full, or
/// to a program that has ended.
fn show(out: &mut impl Write, line: &str) {
    let _ = writeln!(out, "{line}").and_then(|()| out.flush());
}

/// What `run` prints. A round comes every few seconds, and what holds a step
/// up is noted in each, so a line that was printed less than a minute ago is
/// left out.
struct Log {
    name: String,
    /// When each line of the last minute was printed.
    printed: BTreeMap<String, i64>,
    /// When a line was printed last.
    last: i64,
}

/// After so many seconds without a line, `run` says that it goes on. The peer may
/// be gone for good, and what is locked comes back only much later.
const SILENCE: i64 = 300;

impl Log {
    fn new(role: Role) -> Self {
        Self {
            name: format!("{role:?}").to_lowercase(),
            printed: BTreeMap::new(),
            last: unix_now(),
        }
    }

    /// The line to print for `what` at `now`, with the time as `status`
    /// tells it, unless it says nothing new.
    fn line(&mut self, what: &str, now: i64) -> Option<String> {
        // Also a line from the future, if the clock was set back.
        self.printed.retain(|_, at| (0..60).contains(&(now - *at)));
        if self.printed.contains_key(what) {
            return None;
        }
        self.printed.insert(what.to_owned(), now);
        self.last = now;
        Some(format!("{} {}: {what}", utc(now), self.name))
    }

    fn say(&mut self, what: &str) {
        if let Some(line) = self.line(what, unix_now()) {
            show(&mut std::io::stdout(), &line);
        }
    }

    /// Whether nothing was printed for so long that a person may wonder. Also if
    /// the clock was set back.
    fn is_silent(&self, now: i64) -> bool {
        !(0..SILENCE).contains(&(now - self.last))
    }

    /// Print a change, which is news also if it goes back to what was
    /// printed a moment ago.
    fn say_change(&mut self, what: &str) {
        self.printed.remove(what);
        self.say(what);
    }
}

/// Why the journal in `directory` does not open, and what helps.
fn unreadable(directory: &Path, error: JournalError) -> Failure {
    match error {
        JournalError::Storage(error) if error.kind() == ErrorKind::NotFound => {
            let name = directory.display();
            match fs::symlink_metadata(directory) {
                Ok(_) => format!(
                    "no swap has begun in {name}: it has no journal. If it is a copy, and its keys \
                     were in a swap, never use them for an offer: \"A lost directory\" in \
                     docs/DEVNET_SWAP.md says how to go on. Otherwise, `offer` or `accept` comes \
                     first"
                ),
                Err(error) => format!("{name}: {error}"),
            }
        }
        JournalError::Busy => format!(
            "{error}. If that is `run`, leave it: `status` shows where it is. Stop it only if you \
             have to do something by hand"
        ),
        JournalError::Invalid => {
            format!("journal: {error}. `ptlc-swap repair` lets `run` go on from what is left of it")
        }
        error => fail("journal", error),
    }
}

/// What `run` says first. Whoever closes its window may not have read more.
const KEEP: &str = "keep this running until it says `done`, or funds can be lost. It ends with its \
                    terminal, and a computer that sleeps does nothing";

/// What helps a party whose directory does not know what it has locked.
fn older_copy(role: Role, terms: &Terms) -> &'static str {
    match (role, terms) {
        (Role::Bob, _) => {
            "If there is none, use `ptlc-swap adopt` at once, and then `run`: Alice may take what \
             you have locked, and you can still answer her"
        }
        (Role::Alice, Terms::V1a(_)) => {
            "If there is none, `ptlc-swap reclaim` takes your tokens back once the entry has \
             expired, unless Bob has taken them by then. If a momentum has taken your Unlock of \
             his, `ptlc-swap receive` takes them in"
        }
        // The block may be her Unlock too, which shows `t`.
        (Role::Alice, Terms::V1b(_)) => {
            "If there is none, `ptlc-swap refund` takes your bitcoin back from the locktime on, \
             unless Bob has taken it by then. If a momentum has taken your Unlock of his tokens, \
             `ptlc-swap receive` takes them in"
        }
    }
}

/// What is left to do at `now` for a party whose lock the peer has taken. Bob can take
/// Alice's only with `t`, which her Unlock shows. If he has done that already, his
/// tokens may still wait for him.
fn taken(role: Role, terms: Option<&Terms>, now: i64) -> String {
    let run = "with `ptlc-swap run` from the newest directory, or, if only an older copy is left, \
               with `ptlc-swap adopt` and then `run`";
    let paid = "If an answer of yours was confirmed already, `ptlc-swap receive` takes in what it \
                has paid";
    match (role, terms) {
        (Role::Alice, _) => "If Bob took it, you had unlocked his before: `ptlc-swap receive` \
                             takes them in, if a momentum took your Unlock in time"
            .to_owned(),
        (Role::Bob, None) => format!(
            "If Alice took it, you may still get hers, if you are quick: {run}. {paid}, if she \
             gave tokens"
        ),
        (Role::Bob, Some(terms)) => {
            let until = answers_until(terms, now);
            match terms {
                Terms::V1a(swap) if now >= swap.long.expiry => format!(
                    "If Alice took it: {until}. If it was, `ptlc-swap receive` takes hers in. If \
                     the clock of this computer is wrong, or this is not the swap that you have \
                     lost, you may still be in time: use `ptlc-swap adopt` with the right copy at \
                     once"
                ),
                Terms::V1a(_) => {
                    format!("If Alice took it, you can still get hers: {run}. {until}. {paid}")
                }
                Terms::V1b(_) => {
                    format!("If Alice took it, you may still get the bitcoin: {run}. {until}")
                }
            }
        }
    }
}

/// Until when Bob's answer counts. The contract refuses it from her expiry on. In v1b
/// it counts for as long as Alice has not taken the bitcoin back.
fn answers_until(terms: &Terms, now: i64) -> String {
    let (until, is_v1a) = match terms {
        Terms::V1a(agreement) => (agreement.long.expiry, true),
        Terms::V1b(agreement) => (agreement.earliest_refund(), false),
    };
    let at = format!("{} ({})", utc(until), away(until, now));
    match (is_v1a, now < until) {
        (true, true) => format!("Your answer has to be confirmed before {at}"),
        (true, false) => format!("Your answer had to be confirmed before {at}"),
        (false, true) => format!(
            "From {at} on, Alice may take the bitcoin back. Until she has, your answer counts"
        ),
        (false, false) => format!(
            "Since {at}, Alice may take the bitcoin back. As long as she has not, your answer \
             counts"
        ),
    }
}

/// Why `run` ends before the swap does. Funds may be locked if the party has
/// journaled a send.
fn stopped(why: &str, at_stake: bool) -> Failure {
    match at_stake {
        true => format!(
            "{why}. Funds may be locked, so start `run` again soon: `status` says what is left to \
             do, and until when"
        ),
        false => why.to_owned(),
    }
}

fn run(options: &Options) -> Result<(), Failure> {
    let directory = options.path("dir")?;
    elsewhere::may_run(&directory)?;
    let journal =
        SessionJournal::open(&directory).map_err(|error| unreadable(&directory, error))?;
    let keys = open_keys(options, &directory)?;
    let role = journal.session().role();
    let client = nom_client(options)?;
    let peer = journal.session().terms().party(role.peer()).identity;
    let mailbox = transport(options, role, keys.line(peer))?;
    let poll = Duration::from_secs(options.seconds("poll", 2)?);
    // By default, run until the session is finished: stopping earlier can
    // leave an answer or a refund with a deadline unsent.
    let limit = match options.0.get("for") {
        Some(_) => Some(
            Instant::now()
                .checked_add(Duration::from_secs(options.seconds("for", 0)?))
                .ok_or("--for is too large")?,
        ),
        None => None,
    };
    let terms = journal.session().terms();
    if matches!(terms, Terms::V1b(_)) {
        if !options.0.contains_key("bitcoin-rpc") {
            return Err(WITHOUT_BITCOIN.into());
        }
        let funds = role == Role::Alice && journal.session().bitcoin_funding().is_none();
        if funds && !options.0.contains_key("bitcoin-wallet") {
            return Err("Alice locks bitcoin of her wallet: name it with --bitcoin-wallet".into());
        }
    }
    let bitcoin = bitcoin_client(options)?;
    let started = Runtime::new(journal, keys, client, bitcoin, mailbox, unix_now());
    let mut runtime = started.map_err(|error| match error {
        RuntimeError::BitcoinSyncing => format!("{error}: run again once it has caught up"),
        error => error.to_string(),
    })?;
    if let Some(feerate) = options.0.get("bump-feerate") {
        let Terms::V1b(agreement) = &terms else {
            return Err("only a v1b swap has a Bitcoin spend to bump".into());
        };
        if !options.0.contains_key("bitcoin-wallet") {
            return Err("--bump-feerate needs --bitcoin-wallet".into());
        }
        let output = agreement.bitcoin.amount_sat - agreement.bitcoin.fee_sat;
        let max_fee_sat = match options.0.get("bump-max-sat") {
            Some(most) => most
                .parse()
                .map_err(|_| "--bump-max-sat needs a number of satoshis")?,
            None => output / 2,
        };
        runtime.bump_spends(Bump {
            after: i64::try_from(options.seconds("bump-after", 600)?)
                .ok()
                .filter(|after| *after > 0)
                .ok_or("--bump-after needs a number of seconds, from 1 on")?,
            feerate: feerate
                .parse()
                .ok()
                .filter(|feerate| *feerate > 0)
                .ok_or("--bump-feerate needs a feerate in sat/vB")?,
            max_fee_sat,
        });
    }
    let unlocks = matches!(terms, Terms::V1a(_)) || role == Role::Alice;
    runtime.min_unlock_price(least_unlock_price(options, unlocks)?);
    runtime
        .also_send_to(further_nodes(options)?)
        .map_err(|error| fail("--also-rpc", error))?;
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
    if let Some(kind) = options.0.get("abort-after-message") {
        let entry_id = [0; 32];
        let body = match kind.as_str() {
            "short_funded" => Body::ShortFunded {
                entry_id,
                pre_signature: [0; 65],
            },
            "nom_funded" => Body::NomFunded { entry_id },
            _ => return Err("--abort-after-message takes short_funded or nom_funded".into()),
        };
        runtime.abort_after(AbortAfter::Message(body.kind()));
    }
    let mut log = Log::new(role);
    let mut last = String::new();
    if !runtime.session().summary().done {
        log.say(KEEP);
    }
    loop {
        match runtime.round(unix_now()) {
            Ok(progress) => {
                for note in runtime.take_notes() {
                    log.say(&note);
                }
                let state = progress.summary.to_string();
                if state != last {
                    log.say_change(&state);
                    last = state;
                }
                if progress.finished() {
                    if runtime.has_messages_left() {
                        log.say(
                            "the peer may not have the last of our messages yet: this waits for \
                             that for up to 30 s, and you may stop it",
                        );
                        runtime.finish();
                    }
                    return ended(progress.loss, &terms, role);
                }
            }
            // A node may be restarting, or fused plasma may be recharging;
            // the journal keeps every decision, and the round ran every
            // other action.
            Err(error) => {
                // The round's notes are shown whatever it ended with.
                for note in runtime.take_notes() {
                    log.say(&note);
                }
                if !runtime.goes_on_after(&error) {
                    if matches!(error, RuntimeError::OlderCopy(_)) {
                        return Err(format!("{error}. {}", older_copy(role, &terms)));
                    }
                    return Err(stopped(&error.to_string(), runtime.at_stake()));
                }
                log.say(&match error.is_of_the_disk() {
                    true => format!("{error}. What has to be journaled first waits for the disk"),
                    false => error.to_string(),
                });
            }
        }
        let now = unix_now();
        // Its open files outlive a directory that somebody deletes or moves.
        if fs::symlink_metadata(directory.join(SessionJournal::NAME)).is_err() {
            log.say(&format!(
                "the journal in {} is gone, and without it this can do nothing more. Put the \
                 directory back, or stop this and see \"A lost directory\" in docs/DEVNET_SWAP.md",
                directory.display()
            ));
        }
        if log.is_silent(now) {
            log.say(&format!(
                "still going on. {}",
                what_is_next(&directory, now)
            ));
        }
        if limit.is_some_and(|limit| Instant::now() > limit) {
            let why = "the time of --for is over, and the swap is not";
            return Err(stopped(why, runtime.at_stake()));
        }
        sleep(poll);
    }
}

/// The times that `status` tells for the session in `directory`, or that it waits.
fn what_is_next(directory: &Path, now: i64) -> String {
    let report = match SessionJournal::view(directory) {
        Ok(view) => report(&view, now),
        Err(error) => return unreadable(directory, error),
    };
    let times: Vec<&str> = report
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix("time: "))
        .collect();
    match times.is_empty() {
        true => "It waits for the chain or the peer".to_owned(),
        false => times.join(". "),
    }
}

const WITHOUT_BITCOIN: &str = "a v1b session also needs --bitcoin-rpc and --bitcoin-cookie";

/// What `run` ends with. A loss is a failure, also for whoever reads only the
/// exit status.
fn ended(is_loss: bool, terms: &Terms, role: Role) -> Result<(), Failure> {
    match is_loss {
        true => Err(format!("the swap is over, and {}", loss(terms, role))),
        false => Ok(()),
    }
}

fn status(options: &Options) -> Result<(), Failure> {
    let directory = options.path("dir")?;
    let view = SessionJournal::view(&directory).map_err(|error| unreadable(&directory, error))?;
    // One write: a reader such as `grep -q` may leave after the first line.
    let report = report(&view, unix_now());
    match elsewhere::marked(&directory) {
        Some(address) => print!("{}", elsewhere::told(&report, &address)),
        None => print!("{report}"),
    }
    Ok(())
}

/// What the account of the session has, or any other one that is named. Only the
/// keys tell what it has locked.
fn show_balance(options: &Options) -> Result<(), Failure> {
    let keys = match options.0.get("address") {
        Some(_) if options.0.contains_key("dir") => {
            return Err("give --dir or --address, and not both".into());
        }
        Some(_) => None,
        None => Some(open_keys(options, &options.path("dir")?)?),
    };
    let account = match &keys {
        Some(keys) => keys.account().address(),
        None => nom::address(options.get("address")?).ok_or("--address needs a z1... address")?,
    };
    let node = nom_client(options)?;
    let context = |error: RuntimeError| fail("NoM node", error);
    let holdings = holdings(&node, &account).map_err(context)?;
    let locked = keys.map(|keys| open_entries(&keys, &node, None));
    let locked = locked.transpose().map_err(context)?;
    println!("{}", balance::told(&account, &holdings, locked.as_deref()));
    let behind = left_behind(None, &node, unix_now()).map_err(context)?;
    if let Some(time) = behind {
        println!("{}", behind_since(time));
    }
    Ok(())
}

/// What to make of a node whose newest momentum is from `time`.
fn behind_since(time: i64) -> String {
    format!(
        "The node's newest momentum is from {}: it is behind or has no peers, the chain stands \
         still, or the clock of this computer is wrong. What it does not show can be there all the \
         same: ask another node too, with --rpc.",
        utc(time)
    )
}

/// Pay Alice's bitcoin back to her by hand, out of a funding transaction that
/// her session does not know.
fn refund(options: &Options) -> Result<(), Failure> {
    let directory = options.path("dir")?;
    let keys = open_keys(options, &directory)?;
    let node = bitcoin_client(options)?.ok_or("--bitcoin-rpc is required")?;
    let funding = options.0.get("funding").map(|text| {
        text.parse::<Txid>()
            .map(Txid::to_byte_array)
            .map_err(|_| "--funding needs a transaction id of 64 hexadecimal digits".to_owned())
    });
    let fee_sat = options.0.get("fee-sat").map(|fee| {
        fee.parse::<u64>()
            .map_err(|_| "--fee-sat needs a number of satoshis".to_owned())
    });
    let to = options.0.get("to").map(|to| bitcoin_output("to", to));
    let (funding, fee_sat, to) = (funding.transpose()?, fee_sat.transpose()?, to.transpose()?);
    let Hers {
        kept,
        from,
        says,
        fee_sat,
    } = what_is_hers(options, &directory, &keys, fee_sat)?;
    let address = where_it_goes(&kept.session().terms(), to)?;
    let knows = kept.session().bitcoin_funding().is_some();
    if !knows && funding.is_none() && !options.0.contains_key("bitcoin-wallet") {
        return Err(
            "this copy does not know the funding: name the wallet that paid it with \
             --bitcoin-wallet, or the transaction with --funding"
                .into(),
        );
    }
    // Also if that fails: with the copy of another swap, the bitcoin of that one is
    // spent, and hers is not.
    show(&mut std::io::stdout(), &says);
    if let Some(address) = &address {
        let has_it = to.and_then(|_| node.wallet_has(address).ok().flatten());
        let goes = goes_to(address, to.is_some(), has_it);
        show(&mut std::io::stdout(), &goes);
    }
    let key = to.map(|to| to.key);
    let refund = refund_by_hand(kept.session(), &keys, &node, funding, fee_sat, key)
        .map_err(|error| no_refund(&error, from, knows))?;
    println!(
        "sent the refund {}. If it waits too long, run this again with a higher --fee-sat",
        Txid::from_byte_array(refund)
    );
    if let Some(address) = address.filter(|_| to.is_some()) {
        let marked = elsewhere::mark(&directory, &address);
        println!(
            "Never start `run` again, also not from a copy: it does not know of this refund, and can \
             send the bitcoin to the address that you gave `keygen`. Look at your wallet"
        );
        marked.map_err(|error| {
            fail(
                "the refund has gone out, but the directory cannot note that, so nothing keeps `run` \
                 from starting",
                error,
            )
        })?;
    } else if !knows || funding.is_some() {
        println!(
            "`status` and `run` do not know of it, and go on as if the bitcoin were locked: look \
             at your wallet, and leave `run` alone once the refund is confirmed"
        );
    }
    Ok(())
}

/// The address that a refund goes to: `to`, or the one of her keys. A swap without bitcoin
/// has none, and `refund_by_hand` says so.
fn where_it_goes(terms: &Terms, to: Option<BitcoinOutput>) -> Result<Option<String>, Failure> {
    let Terms::V1b(agreement) = terms else {
        return Ok(None);
    };
    let network = agreement.bitcoin.network;
    if let Some(other) = to.filter(|to| to.network != network) {
        return Err(format!(
            "--to is a {} address, and this swap is on {}",
            other.network.chain(),
            network.chain()
        ));
    }
    let output = to.unwrap_or(BitcoinOutput {
        network,
        key: agreement.bitcoin.alice_output_key,
    });
    let address = output_address(&output).map_err(|error| fail("address", error))?;
    Ok(Some(address))
}

/// She reads that before anything is sent, and in time if she tries too early. An address
/// that she has `chosen` can be in another wallet of hers, or be somebody else's.
/// `has_it` is what the wallet that she named says, if there is one and it answers.
fn goes_to(address: &str, chosen: bool, has_it: Option<bool>) -> String {
    match (chosen, has_it) {
        (false, _) => format!("A refund goes to {address}, which you gave `keygen`."),
        (true, Some(true)) => {
            format!("A refund goes to {address}, as you say. The wallet that you named has it.")
        }
        (true, Some(false)) => format!(
            "A refund goes to {address}, as you say. The wallet that you named does not have this \
             address: be sure that it is yours."
        ),
        (true, None) => format!(
            "A refund goes to {address}, as you say. No wallet has said that it has this address: be \
             sure that it is yours."
        ),
    }
}

/// Why no refund went out, and what can help. If no payment to her output was found, the
/// wallet may not be the one that paid, or have no history. Or the files are not those of
/// her swap: whoever sent her the agreement may have changed it. And what she may have of
/// Bob does not wait for any of that.
fn no_refund(error: &RefundError, from: Source, knows: bool) -> Failure {
    let files = match from {
        Source::Journal => None,
        Source::File => Some(
            "the file of --terms is not that of your swap, or somebody has changed it: ask for the \
             right one, or give the files of your offer",
        ),
        Source::Offer => Some(
            "the terms, or the card of --peer, are those of another offer: give the two of this \
             swap, or the agreement alone",
        ),
    };
    let help = match error {
        RefundError::NoFunding(address) => {
            // The node knows its unspent outputs by itself. It takes this in a shell as it is.
            let wallet = format!(
                "If you know that you had paid, look whether this is the wallet that paid, and \
                 whether it has scanned the chain. Or name the transaction with --funding. \
                 `bitcoin-cli scantxoutset start '[\"addr({address})\"]'`, with the options for \
                 your node, finds it without a wallet, and Bob's `status` shows its id. If that \
                 finds nothing, you had not locked yet, no block has it yet, or it is spent: by \
                 Bob, and then `ptlc-swap receive` takes in his tokens, or by an earlier refund"
            );
            match files {
                Some(files) => format!("{wallet}. Only if none of that can be, {files}"),
                None => wallet,
            }
        }
        RefundError::NotThisSwap(_) => match files {
            Some(files) => format!("If it is the transaction that paid, {files}"),
            None => return error.to_string(),
        },
        RefundError::NotUnspent(_) => {
            let tokens = "If Bob took it, his tokens are yours: `ptlc-swap receive` takes them in";
            // It is the one that her session made.
            let replaced = "If your own wallet has put another transaction in its place, name that \
                            one with --funding: `run` says which it is";
            match knows {
                true => format!("{tokens}. {replaced}"),
                false => tokens.to_owned(),
            }
        }
        // Her own journal knows whether she has.
        RefundError::TooEarly(..) if !knows => {
            "If you may have unlocked Bob's tokens before you lost the directory, do not wait for \
             that: `ptlc-swap receive` takes them in now, and does no harm if there are none"
                .to_owned()
        }
        _ => return error.to_string(),
    };
    format!("{error}. {help}")
}

/// What `refund` goes by.
struct Hers {
    kept: Kept,
    from: Source,
    /// Which swap that is, in words.
    says: String,
    /// What the refund pays, if it is not what the agreement says.
    fee_sat: Option<u64>,
}

/// Which bitcoin is Alice's: what the directory has of the session, or without a journal
/// a file of the agreement, or her terms and his card.
fn what_is_hers(
    options: &Options,
    directory: &Path,
    keys: &Keystore,
    fee_sat: Option<u64>,
) -> Result<Hers, Failure> {
    if !options.0.contains_key("terms") {
        let kept = kept(directory).map_err(|error| {
            let files = "An older copy of the directory will do, or the agreement that `offer` or \
                         `accept` has printed, as --terms, or the files of the offer, --terms and \
                         --peer";
            match error {
                JournalError::Invalid => format!(
                    "journal: {error}. Not even its beginning can be read, which has the \
                     agreement. {files}"
                ),
                JournalError::Storage(_) => {
                    format!("{}. {files}", unreadable(directory, error))
                }
                error => unreadable(directory, error),
            }
        })?;
        let says = whose(keys, Some(&kept.session().terms()));
        return Ok(Hers {
            kept,
            from: Source::Journal,
            says,
            fee_sat,
        });
    }
    let (terms, from) = her_agreement(options, keys)?;
    let says = match from {
        Source::Offer => words::described(&terms, Role::Alice),
        _ => whose(keys, Some(&terms)),
    };
    let session = Session::new(Role::Alice, terms).map_err(|error| fail("agreement", error))?;
    Ok(Hers {
        kept: Kept::Beginning(Box::new(session)),
        from,
        says,
        // Nobody but her says what she pays, and such a file can be from Bob.
        fee_sat: match from {
            Source::Offer => fee_sat,
            _ => fee_sat.or(Some(FEE_SAT)),
        },
    })
}

/// What a directory has of its session, for a step by hand.
enum Kept {
    /// The journal, which `run` cannot open meanwhile.
    Whole(Box<SessionJournal>),
    /// The beginning of a damaged one. `run` cannot open that at all.
    Beginning(Box<Session>),
}

impl Kept {
    fn session(&self) -> &Session {
        match self {
            Self::Whole(journal) => journal.session(),
            Self::Beginning(session) => session,
        }
    }
}

fn kept(directory: &Path) -> Result<Kept, JournalError> {
    match SessionJournal::open(directory) {
        Ok(journal) => Ok(Kept::Whole(Box::new(journal))),
        Err(error @ (JournalError::Invalid | JournalError::OtherVersion)) => {
            let session = SessionJournal::beginning(directory)?;
            let why = "Its beginning has the agreement, so this goes on from that";
            show(
                &mut std::io::stdout(),
                &format!("the journal: {error}. {why}"),
            );
            Ok(Kept::Beginning(Box::new(session)))
        }
        Err(error) => Err(error),
    }
}

/// The same, if there is a journal. One of which nothing can be read is no
/// missing one.
fn journal_if_any(directory: &Path) -> Result<Option<Kept>, Failure> {
    match kept(directory) {
        Ok(kept) => Ok(Some(kept)),
        Err(JournalError::Storage(error)) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(JournalError::Busy) => {
            Err("another process holds this session. If it is `run`, leave \
                                        it going: it receives by itself what you are paid, and \
                                        takes back what its journal knows. If it is another \
                                        `receive` or `reclaim`, let it finish, and then start \
                                        this again"
                .into())
        }
        Err(error) => Err(format!(
            "journal: {error}. A copy of the directory with only its keystore will do"
        )),
    }
}

/// How many seconds `adopt` waits for the node, and for the confirmations of the
/// lock, unless `--wait` says so.
const ADOPT_FOR: u64 = 180;
const ADOPT_POLL: Duration = Duration::from_secs(2);

/// Take a lock on the chain for this session's own, which a newer copy of it
/// made that no longer exists. If this one has the keys alone, Bob takes the
/// same Offer again first: his session locks nothing under it any more, since
/// it knows the lock from its beginning.
fn adopt_lock(options: &Options) -> Result<(), Failure> {
    let directory = options.path("dir")?;
    let keys = open_keys(options, &directory)?;
    let named = options.0.get("entry").map(|entry| hex32(entry));
    let named = named.transpose().map_err(|error| fail("--entry", error))?;
    if keys.card().role != Role::Bob {
        return Err(AdoptError::NotBob.to_string());
    }
    let node = nom_client(options)?;
    let journal = match SessionJournal::open(&directory) {
        Err(JournalError::Storage(error)) if error.kind() == ErrorKind::NotFound => None,
        opened => Some(opened.map_err(|error| unreadable(&directory, error))?),
    };
    let terms = match &journal {
        Some(journal) => journal.session().terms(),
        None if options.0.contains_key("peer") => offered(options, &keys, true)?,
        None => {
            return Err(format!(
                "{} has no journal. If it is a copy with the keys alone, give what `accept` had \
                 too: --peer, --expect, and --mailbox, --listen or --peer-address",
                directory.display()
            ));
        }
    };
    let known = journal
        .as_ref()
        .and_then(|journal| journal.session().own_entry());
    let wait = Duration::from_secs(options.seconds("wait", ADOPT_FOR)?);
    // Before anything is looked up: also if that fails, he has to see which copy
    // this is.
    println!("{}", words::recalled(&terms, Role::Bob));
    let (entry, made) = his_lock(&terms, &keys, &node, (named, known), wait)?;
    let has_journal = journal.is_some();
    let mut journal = match journal {
        Some(journal) => journal,
        // Only now: without his lock, a session could lock again.
        None => SessionJournal::create(&directory, Role::Bob, terms.clone())
            .map_err(|error| fail("journal", error))?,
    };
    adopt(&mut journal, &keys, &node, &entry, unix_now()).map_err(|error| error.to_string())?;
    println!(
        "Your lock {} is from {} ({}). The session knows it as its own now.",
        hex(&entry),
        utc(made),
        away(made, unix_now())
    );
    // In v1b, the entry does not say which bitcoin it is for.
    println!(
        "{}",
        match has_journal {
            true =>
                "If this is not the swap that you have lost, or `accept` had printed another \
                 number, this is the copy of another swap: leave it, and take the right one.",
            false =>
                "If `accept` had printed another number the first time, Alice has sent another \
                 offer since, and `run` may be unable to answer her. Start it all the same: it \
                 takes yours back if nobody else does.",
        }
    );
    println!(
        "Otherwise start `run` at once, since the peer's Unlock may be out. {}. If the newest \
         directory turns up after all, never start `run` from it again.",
        answers_until(&terms, unix_now())
    );
    Ok(())
}

/// The lock that Bob made under `terms`: the one he has `named`, or else what
/// his account shows. It waits until that has its confirmations.
fn his_lock(
    terms: &Terms,
    keys: &Keystore,
    node: &NomClient,
    (named, known): (Option<[u8; 32]>, Option<[u8; 32]>),
    wait: Duration,
) -> Result<([u8; 32], i64), Failure> {
    let started = Instant::now();
    let mut last = String::new();
    loop {
        let found = match named {
            Some(entry) => Ok(Some(entry)),
            None => adopt::find(terms, keys, node, unix_now()),
        };
        let taken = found.and_then(|found| {
            let Some(entry) = found else { return Ok(None) };
            match known == Some(entry) {
                true => Err(AdoptError::Known),
                false => {
                    let (_, made, _) = adopt::examine(terms, keys, node, &entry)?;
                    Ok(Some((entry, made)))
                }
            }
        });
        let error = match taken {
            Ok(Some(found)) => return Ok(found),
            Ok(None) => return Err(NO_LOCK.to_owned()),
            Err(error) => error,
        };
        // The node may only need a moment, and he may have minutes.
        let passes = match &error {
            AdoptError::Unknown | AdoptError::TooFresh(..) => true,
            AdoptError::Runtime(error) => error.fails_one_action(),
            _ => false,
        };
        if matches!(error, AdoptError::Runtime(RuntimeError::Network)) {
            return Err(
                "the node is on another chain than this agreement names. Take the --rpc of the \
                 right one. If this is the right one, Alice has sent another offer since, and only \
                 `ptlc-swap reclaim` can help"
                    .into(),
            );
        }
        if !passes || started.elapsed() >= wait {
            return Err(error.to_string());
        }
        let why = error.to_string();
        if why != last {
            show(&mut std::io::stdout(), &format!("waiting: {why}"));
            last = why;
        }
        sleep(ADOPT_POLL);
    }
}

const NO_LOCK: &str = "the node shows no lock of yours under this agreement, among the last 129 \
                       blocks of the account, so you had locked nothing: a copy that has its \
                       journal goes on with `run`. Ask another node too, with --rpc, before you \
                       rely on that. If you are sure that you had, Alice has sent another offer \
                       since: never start `run` then, and take yours back with `ptlc-swap reclaim`";

/// Take the damaged end off a journal, so that `run` can go on from the rest.
fn repair(options: &Options) -> Result<(), Failure> {
    let directory = options.path("dir")?;
    let repaired = SessionJournal::repair(&directory).map_err(|error| match error {
        JournalError::Invalid => format!(
            "journal: {error}. Not even its beginning can be read, which has the agreement: only \
             an older copy of the directory helps"
        ),
        error => fail("journal", error),
    })?;
    let Some(repaired) = repaired else {
        println!("the journal is not damaged");
        return Ok(());
    };
    println!(
        "The last {} bytes of the journal are left out: from the first damage on. {}\n\
         The damaged journal is kept as {}.\n\
         Start `run` at once: what is left to do can have a deadline. It goes on from here, as from \
         an older copy. If it finds something locked that is not in this copy, it ends and names it. \
         Bob then uses `adopt` at once, since he may still have to answer Alice. She takes hers back \
         from its expiry on, with `reclaim` or `refund`, unless Bob has taken it by then. At the \
         end, `run` may name a leg wrongly: look at the account.",
        repaired.left_out,
        match repaired.last {
            0 => "No event is left, only the agreement.".to_owned(),
            last => format!("The last event that is left is from {}.", utc(last)),
        },
        repaired.aside.display()
    );
    Ok(())
}

/// How long `reclaim` goes on, and how often it asks.
const RECLAIM_FOR: Duration = Duration::from_secs(900);
const RECLAIM_POLL: Duration = Duration::from_secs(5);

/// Which swap this is, as far as the directory tells, and which account. Whoever has
/// more than one copy left can have taken the wrong one.
fn whose(keys: &Keystore, terms: Option<&Terms>) -> String {
    let (account, role) = (keys.account().address(), keys.role());
    // These are the keys that sign, whatever the journal beside them says.
    match terms.filter(|terms| terms.party(role).account == account) {
        Some(terms) => words::recalled(terms, role),
        None => format!("This is your account {}.", address_text(&account)),
    }
}

fn show_whose(keys: &Keystore, terms: Option<&Terms>) {
    show(&mut std::io::stdout(), &whose(keys, terms));
}

/// Receive by hand what the contract has paid the account, and stay until no branch
/// can take it away. The keys are enough. If there is a journal, `run` receives by
/// itself, so it is kept from it meanwhile: only one of them signs for the account.
fn receive(options: &Options) -> Result<(), Failure> {
    let directory = options.path("dir")?;
    let keys = open_keys(options, &directory)?;
    let node = nom_client(options)?;
    let kept = journal_if_any(&directory)?;
    let terms = kept.as_ref().map(|kept| kept.session().terms());
    show_whose(&keys, terms.as_ref());
    let started = Instant::now();
    let (mut last, mut taken) = (String::new(), Vec::new());
    loop {
        let step = receive_by_hand(terms.as_ref(), &keys, &node, unix_now(), &mut taken);
        let failed = step.as_ref().err().map(ToString::to_string);
        let says = match step {
            Ok(Step::Done) => {
                println!("{}", all_received(!taken.is_empty(), keys.role()));
                return Ok(());
            }
            Ok(Step::Receives(block) | Step::Reclaims(block)) => {
                // By the sum, she can tell which of two swaps from one account this is.
                let payout = taken
                    .last()
                    .map(|payment| node.account_block(&payment.payout));
                let payout = payout.and_then(|answer| answer.ok().flatten());
                let sum = match payout.as_ref().and_then(sent_in) {
                    Some((amount, token)) => format!(", {}", words::tokens(amount, &token)),
                    None => String::new(),
                };
                let block = hex(&block);
                format!("receiving what the contract paid{sum}, in block {block}")
            }
            Ok(Step::Waits) => WAITS.to_owned(),
            Ok(Step::Works) => WORKS.to_owned(),
            Err(ReclaimError::Runtime(error)) if error.fails_one_action() => again(&error),
            Err(error @ ReclaimError::Dropped) => {
                return Err(format!("{error}. {}", dropped(keys.role())));
            }
            Err(error) => return Err(error.to_string()),
        };
        if says != last {
            show(&mut std::io::stdout(), &says);
            last = says;
        }
        if started.elapsed() > RECLAIM_FOR {
            return Err(failed.map_or(NOT_YET.into(), |error| not_sure(&error)));
        }
        sleep(RECLAIM_POLL);
    }
}

/// What `receive` ends with. If nothing came in, it may have looked at the wrong
/// account, or at a node that has not heard of the payment. An earlier start may have
/// received it too. A branch that lost may have had it, and Bob's answer with it.
fn all_received(has_received: bool, role: Role) -> String {
    let has_all = "the account has all that the contract has paid it";
    let nothing = format!(
        "{has_all}, as far as this node knows. Nothing came in just now. If `ptlc-swap balance` \
         does not show what you expect, look whether this is the account of the swap that you \
         mean, and ask another node too, with --rpc"
    );
    match (has_received, role) {
        (true, _) => format!("{has_all}. `ptlc-swap balance` shows how much that is"),
        (false, Role::Alice) => nothing,
        (false, Role::Bob) => format!(
            "{nothing}. If Alice has taken yours, and you do not know for certain that you have \
             been paid, {ANSWER_AGAIN}"
        ),
    }
}

const ANSWER_AGAIN: &str = "use `ptlc-swap adopt` and then `run` at once: they answer her again if \
                            your answer is gone, and do no harm if it is not";

/// What is left to do for a party whose payment a reorganization has dropped.
fn dropped(role: Role) -> String {
    match role {
        // His balance does not tell him: it adds up what he has.
        Role::Bob => format!("If Alice has taken yours, {ANSWER_AGAIN}"),
        Role::Alice => "If that was your Unlock, only `ptlc-swap run` from the newest directory \
                        sends it again. Without that, you get back what you gave once it has \
                        expired, unless Bob takes it before: with `ptlc-swap reclaim`, or with \
                        `ptlc-swap refund` if it was bitcoin"
            .to_owned(),
    }
}

/// What `receive` ends with if the node answered with `error` to the end.
fn not_sure(error: &str) -> String {
    format!(
        "the account may not have all yet, since the node does not say: {error}. Look at \
         `ptlc-swap balance`, and run this again with the --rpc of another node: it goes on from \
         where it is. If that one's newest momentum is too old as well, set the clock of this \
         computer"
    )
}

const WAITS: &str = "waiting for the next momentums, which takes about a minute, or longer if the \
                     agreement asks for many confirmations";
const WORKS: &str = "searching for a proof of work, since the account has too little fused QSR for \
                     its next block. That can take minutes";

/// What `receive` and `reclaim` say once of an error that may pass.
fn again(error: &RuntimeError) -> String {
    format!("{error}. This tries again every few seconds")
}

const NOT_YET: &str = "the account does not have the tokens for certain yet. Run this again: it \
                       goes on from where it is. If one block has waited all the time, no pillar \
                       may be a peer of the node: try the --rpc of another one. Do that too if \
                       the node gives the same error each time. If it has searched for a proof of \
                       work all the time, fuse QSR for the account";

/// Take the tokens of an entry back by hand that this session does not know,
/// and stay until the account has them. The keys are enough, without a
/// journal. One that is there is kept from `run` meanwhile.
fn reclaim(options: &Options) -> Result<(), Failure> {
    let directory = options.path("dir")?;
    let keys = open_keys(options, &directory)?;
    let named = options.0.get("entry").map(|entry| hex32(entry));
    let named = named.transpose().map_err(|error| fail("--entry", error))?;
    let node = nom_client(options)?;
    let entry = match named {
        Some(entry) => entry,
        None => {
            let journal = journal_if_any(&directory)?;
            let terms = journal.map(|kept| kept.session().terms());
            show_whose(&keys, terms.as_ref());
            the_open_entry(&keys, &node, terms.as_ref())?
        }
    };
    if keys.card().role == Role::Bob {
        show(
            &mut std::io::stdout(),
            "Until the entry has expired, Alice can take it, and this does not answer her: if a \
             copy of the directory is left, use `ptlc-swap adopt` and `run` at once, and stop this",
        );
    }
    let mut kept = None;
    let mut started = Instant::now();
    let mut last = String::new();
    loop {
        let Reclaims { says, waits, done } =
            reclaim_step(&directory, &keys, &node, &entry, &mut kept)?;
        if says != last {
            let from = waits.map_or_else(String::new, |from| {
                format!(". That is {}", away(from, unix_now()))
            });
            show(&mut std::io::stdout(), &format!("{says}{from}"));
            last = says;
        }
        if done {
            return Ok(());
        }
        if waits.is_some() {
            started = Instant::now();
        }
        if started.elapsed() > RECLAIM_FOR {
            return Err(NOT_YET.into());
        }
        sleep(RECLAIM_POLL);
    }
}

/// How far `reclaim` is.
struct Reclaims {
    says: String,
    /// When the entry expires, if it has not yet.
    waits: Option<i64>,
    done: bool,
}

/// One step of `reclaim`. What it holds of the journal is in `kept`, and nothing
/// else of it is open once this returns.
fn reclaim_step(
    directory: &Path,
    keys: &Keystore,
    node: &NomClient,
    entry: &[u8; 32],
    kept: &mut Option<Option<Kept>>,
) -> Result<Reclaims, Failure> {
    let held = kept.is_some();
    let journal = match kept.take() {
        Some(journal) => journal,
        None => journal_if_any(directory)?,
    };
    // `run` takes back what a whole journal knows.
    let known = journal.as_ref().map(|kept: &Kept| {
        let session = kept.session();
        let own = matches!(kept, Kept::Whole(_)).then(|| session.own_entry());
        (session.terms(), own.flatten())
    });
    let known = known.as_ref().map(|(terms, entry)| (terms, *entry));
    let step = reclaim_by_hand(known, keys, node, entry);
    let holds = holds_journal(&step, held);
    let (mut waits, mut done) = (None, false);
    let says = match step {
        Ok(Step::Reclaims(block)) => format!("sent the Reclaim, block {}", hex(&block)),
        Ok(Step::Receives(block)) => {
            format!(
                "receiving what the contract paid back, in block {}",
                hex(&block)
            )
        }
        Ok(Step::Waits) => WAITS.to_owned(),
        Ok(Step::Works) => WORKS.to_owned(),
        // The contract pays nothing before that.
        Err(ReclaimError::TooEarly(expiry, _)) => {
            waits = Some(expiry);
            format!(
                "the entry can be taken back from {} on. This waits until then: keep it going, or \
                 start it again after that",
                utc(expiry)
            )
        }
        Ok(Step::Done) => {
            done = true;
            "the account has the tokens of the entry back".to_owned()
        }
        Err(ReclaimError::Runtime(error)) if error.fails_one_action() => again(&error),
        Err(error @ ReclaimError::Gone) => {
            let terms = known.map(|(terms, _)| terms);
            return Err(format!(
                "{error}. {}",
                taken(keys.role(), terms, unix_now())
            ));
        }
        Err(error) => return Err(error.to_string()),
    };
    // The beginning of a damaged one is no open journal, and says so only once.
    if holds || matches!(journal, Some(Kept::Beginning(_))) {
        *kept = Some(journal);
    }
    Ok(Reclaims { says, waits, done })
}

/// Whether `reclaim` holds the journal after this step, if it `held` it before. It
/// does once it has sent something: a `run` that starts then would take that for
/// the peer's. Before, `adopt` and `run` may have to answer the peer.
fn holds_journal(step: &Result<Step, ReclaimError>, held: bool) -> bool {
    match step {
        Ok(Step::Reclaims(_) | Step::Receives(_)) => true,
        Err(ReclaimError::TooEarly(..)) => false,
        _ => held,
    }
}

/// The one entry of the account that is still open: that of the agreement in
/// `terms`, or the only one if there is no journal.
fn the_open_entry(
    keys: &Keystore,
    node: &NomClient,
    terms: Option<&Terms>,
) -> Result<[u8; 32], Failure> {
    let open = open_entries(keys, node, terms).map_err(|error| error.to_string())?;
    let entry = match chosen(&open, terms, keys.role(), unix_now()) {
        Ok(entry) => entry,
        // Such a node may only not have heard of the lock.
        Err(error) => {
            return Err(match left_behind(terms, node, unix_now()) {
                Ok(Some(time)) => format!("{error}.\n{}", behind_since(time)),
                _ => error,
            });
        }
    };
    show(&mut std::io::stdout(), &line_of(entry));
    if terms.is_none() {
        let other = "If another swap of this account goes on, this may be its lock. Then stop \
                     this: its `run` takes it back by itself, and would call this a loss";
        show(&mut std::io::stdout(), other);
    }
    Ok(entry.id)
}

fn line_of(entry: &Open) -> String {
    let made = match entry.made {
        Some(at) => format!("locked at {}", utc(at)),
        None => "waiting for a momentum".to_owned(),
    };
    let sum = words::tokens(entry.amount, &entry.token);
    let back = match entry.is_back {
        true => ", and paid back already",
        false => "",
    };
    format!("{}: {sum}, {made}{back}", hex(&entry.id))
}

/// The entry that `reclaim` takes without being told which. If the session has
/// an agreement, it is one of that, and never that of another swap.
fn chosen<'a>(
    open: &'a [Open],
    terms: Option<&Terms>,
    role: Role,
    now: i64,
) -> Result<&'a Open, Failure> {
    let has_terms = terms.is_some();
    let mut fits = open.iter().filter(|entry| entry.agreed || !has_terms);
    if let (Some(entry), None) = (fits.next(), fits.next()) {
        return Ok(entry);
    }
    let lines = |mut entries: Vec<String>| {
        entries.insert(0, String::new());
        entries.join("\n")
    };
    let agreed = open.iter().filter(|entry| entry.agreed).count();
    let nothing = "the contract has nothing that one of the account's last 129 blocks locked for \
                   this swap";
    let bitcoin = match role {
        Role::Alice => ". For bitcoin, use `ptlc-swap refund`",
        Role::Bob => "",
    };
    let because = format!(
        "the peer took it, it is back already, or the node is behind. {}{bitcoin}",
        taken(role, terms, now)
    );
    if open.is_empty() {
        // With an account for each swap, that is all there is to see of a wrong copy.
        return Err(format!(
            "{nothing}. Look first whether this is the account that you locked from: if it is not, \
             this is the copy of another swap, and nothing is gone. If it is, {because}"
        ));
    }
    if has_terms && agreed == 0 {
        // Somebody who has lost the newest swap may hold the copy of another one.
        return Err(format!(
            "this may be the wrong copy. The account has locked this for another swap:{}\nIf that \
             is the swap that you have lost, nothing is gone: take its own copy. If you have none, \
             name the lock here with --entry, unless a `run` still goes on for it.\nFor the swap \
             of this copy, {nothing}: {because}",
            lines(open.iter().map(line_of).collect())
        ));
    }
    let asks = open.iter().filter(|entry| entry.agreed || !has_terms);
    Err(format!(
        "the account has locked this, and which of it is this swap's is for you to say, with \
         --entry. Take none that another swap still needs:{}",
        lines(asks.map(line_of).collect())
    ))
}

/// Derive a devnet test account's seed from the devnet mnemonic and write
/// it, in hexadecimal, to a new private file.
fn devnet_seed(options: &Options) -> Result<(), Failure> {
    let mnemonic = fs::read_to_string(options.path("mnemonic-file")?)
        .map_err(|error| fail("mnemonic", error))?;
    let index: u32 = options
        .get("index")?
        .parse()
        .map_err(|_| "--index needs a number")?;
    let seed = devnet::bip39_seed(&mnemonic, "").ok_or("the mnemonic must be ASCII words")?;
    let mut account = devnet::account_seed(&seed, index);
    let address = Account::from_seed(&mut account.clone()).address();
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(options.path("out")?)
        .map_err(|error| fail("seed file", error))?;
    file.write_all(hex(&account).as_bytes())
        .map_err(|error| fail("seed file", error))?;
    account.zeroize();
    println!("{}", address_text(&address));
    Ok(())
}

/// Fuse QSR from a sponsor account for another account that lacks plasma,
/// then wait until the plasma is available, and send the block again if the
/// node drops it. On a devnet that has just started, it first waits for the
/// momentum after genesis, also when the account already has enough plasma.
fn devnet_fuse(options: &Options) -> Result<(), Failure> {
    let sponsor = Account::from_seed(&mut *seed_in(options, "sponsor-seed-file")?);
    let beneficiary = Account::from_seed(&mut *seed_in(options, "for-seed-file")?).address();
    let qsr: u128 = options
        .get("qsr")?
        .parse()
        .map_err(|_| "--qsr needs a whole number")?;
    let client = NomClient::new(options.get("rpc")?, Limits::default())
        .map_err(|error| fail("rpc endpoint", error))?;
    // On a devnet that has just started, a block that acknowledges the
    // genesis momentum is dropped once the next momentum is out. Wait for
    // that momentum, so that neither the fuse nor a block the caller sends
    // after this returns acknowledges genesis.
    let chain_id = client
        .momentum_at_least(devnet::SPORKS_FROM, 60, Duration::from_secs(1))
        .map_err(|error| fail("momentum", error))?
        .ok_or("the devnet produced no momentum after genesis")?
        .chain_id;
    // It signs with a real seed, so it refuses mainnet as every signer does.
    if chain_id == 1 {
        return Err("devnet-fuse refuses chain 1 (mainnet)".into());
    }
    let enough = |client: &NomClient| -> Result<bool, Failure> {
        let quote = client
            .plasma_quote(&beneficiary, USER_SEND, &sponsor.address(), &[])
            .map_err(|error| fail("plasma", error))?;
        Ok(quote.required_difficulty == 0 && quote.available >= 4 * quote.required_fused)
    };
    let account = address_text(&beneficiary);
    if enough(&client)? {
        println!("{account} has plasma enough already: nothing was fused");
        return Ok(());
    }
    let next = || {
        client
            .next_position(chain_id, &sponsor.address())
            .map_err(|error| fail("position", error))
    };
    let publish = |position: Position| -> Result<(), Failure> {
        let data = abi::fuse(&beneficiary);
        let quote = client
            .plasma_quote(&sponsor.address(), USER_SEND, &PLASMA_CONTRACT, &data)
            .map_err(|error| fail("plasma", error))?;
        let fused = quote.fused_with_margin().unwrap_or(quote.required_fused);
        let amount = amount_from_u128(qsr * 100_000_000);
        let template = Template::send(position, PLASMA_CONTRACT, amount, QSR, data);
        let block = sponsor
            .sign(template.with_fused_plasma(fused))
            .map_err(|error| fail("sign", error))?;
        client
            .publish(&block)
            .map_err(|error| fail("publish", error))
    };
    let position = next()?;
    publish(position)?;
    for second in 1..=90 {
        if enough(&client)? {
            println!("fused {qsr} QSR for {account}");
            return Ok(());
        }
        sleep(Duration::from_secs(1));
        // The pillars of a new devnet each start a branch of their own
        // before they find each other. A node that then changes to another
        // branch drops a block that acknowledges a momentum of the old one.
        // The new block takes the place of the dropped one, so no more than
        // one of them fuses.
        if second % 15 == 0 {
            let again = next()?;
            if again.height == position.height {
                publish(again)?;
            }
        }
    }
    Err("the fused plasma did not arrive".into())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Keep this process's memory out of core dumps and, on Linux, away from
/// other processes of the same user. Lowering a limit and clearing the
/// dumpable flag are always permitted, so a failure is an error.
#[allow(unsafe_code)]
fn protect_memory() -> std::io::Result<()> {
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `setrlimit` reads one `rlimit` through a pointer to a local
    // value that outlives the call, and touches no other memory of ours.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `prctl` with PR_SET_DUMPABLE takes only integer arguments.
    #[cfg(target_os = "linux")]
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// The options of `command`, if it takes all of them and they go together.
fn taken_options(command: &str, words: &[String]) -> Result<Options, Failure> {
    let options = Options::parse(words)?;
    let allowed =
        options_of(command).ok_or_else(|| format!("unknown command {command}. {USAGE}"))?;
    options.allow(allowed)?;
    options.requires("bump-after", "bump-feerate")?;
    options.requires("bump-max-sat", "bump-feerate")?;
    options.requires("bitcoin-rpc-pin", "bitcoin-rpc")?;
    options.requires("bitcoin-cookie", "bitcoin-rpc")?;
    options.requires("bitcoin-wallet", "bitcoin-rpc")?;
    let aborts = options
        .0
        .keys()
        .filter(|name| name.starts_with("abort-after-"));
    if aborts.count() > 1 {
        return Err("only one --abort-after- option goes at a time".into());
    }
    options.requires("rpc-pin", "rpc")?;
    if command == "refund" {
        options.requires("peer", "terms")?;
    }
    options.requires("also-rpc-pin", "also-rpc")?;
    if options.0.contains_key("mailbox")
        && ["listen", "peer-address", "accept-from"]
            .iter()
            .any(|name| options.0.contains_key(*name))
    {
        return Err("--mailbox goes without --listen, --peer-address and --accept-from".into());
    }
    options.requires("accept-from", "listen")?;
    Ok(options)
}

/// Do what a person has typed. The tests come in here too: one that calls a command's
/// own function sees nothing of what is refused before it.
fn carry_out(command: &str, words: &[String]) -> Result<(), Failure> {
    let options = taken_options(command, words)?;
    match command {
        "keygen" => keygen(&options),
        "card" => card(&options),
        "terms" => write_deal(&options, Role::Alice),
        "limits" => write_deal(&options, Role::Bob),
        "offer" => offer(&options),
        "accept" => accept(&options),
        "run" => run(&options),
        "status" => status(&options),
        "agreement" => print_agreement(&options),
        "backup" => {
            let told = backup::backup(&options.path("dir")?, &options.path("to")?)?;
            println!("{told}");
            Ok(())
        }
        "balance" => show_balance(&options),
        "recheck" => recheck(&options),
        "refund" => refund(&options),
        "reclaim" => reclaim(&options),
        "receive" => receive(&options),
        "adopt" => adopt_lock(&options),
        "repair" => repair(&options),
        "devnet-seed" => devnet_seed(&options),
        "devnet-fuse" => devnet_fuse(&options),
        _ => Err(USAGE.into()),
    }
}

fn main() -> ExitCode {
    if let Err(error) = protect_memory() {
        eprintln!("ptlc-swap: cannot keep keys out of core dumps: {error}");
        return ExitCode::FAILURE;
    }
    let arguments: Vec<String> = env::args().skip(1).collect();
    let Some((command, rest)) = arguments.split_first() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let asks = |word: &String| matches!(word.as_str(), "--help" | "-h");
    if command == "help" || arguments.iter().any(asks) {
        print!("{HELP}");
        return ExitCode::SUCCESS;
    }
    match carry_out(command, rest) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ptlc-swap: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::{Address, Network, ScriptBuf, key::TweakedPublicKey, secp256k1::XOnlyPublicKey};
    use ptlc_swap_engine::session::LegId;

    use super::*;

    /// After `protect_memory`, this process leaves no core dump and, on
    /// Linux, is not dumpable.
    #[test]
    #[allow(unsafe_code)]
    fn the_process_keeps_its_memory_to_itself() {
        protect_memory().unwrap();
        let mut limit = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        // SAFETY: `getrlimit` writes one `rlimit` into a local value.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) }, 0);
        assert_eq!((limit.rlim_cur, limit.rlim_max), (0, 0));
        // SAFETY: `prctl` with PR_GET_DUMPABLE takes only integer arguments.
        #[cfg(target_os = "linux")]
        assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) }, 0);
    }

    /// Each command takes only its own options, and an option that needs
    /// another is refused alone.
    #[test]
    fn unknown_and_orphaned_options_are_refused() {
        let options = |pairs: &[&str]| {
            Options::parse(
                &pairs
                    .iter()
                    .map(|text| text.to_string())
                    .collect::<Vec<_>>(),
            )
            .unwrap()
        };
        let keygen: &[&[&str]] = &[&["dir", "role", "account-seed-file", "passphrase-file"]];
        assert!(
            options(&["--dir", "d", "--passphrase-file", "p"])
                .allow(keygen)
                .is_ok()
        );
        let twice = ["--dir", "a", "--dir", "b"].map(String::from);
        assert_eq!(
            Options::parse(&twice).err().as_deref(),
            Some("--dir given twice")
        );
        let typo = options(&["--dir", "d", "--passphrase", "p"]).allow(keygen);
        assert_eq!(
            typo.unwrap_err(),
            "--passphrase is not an option of this command"
        );
        let alone = options(&["--bump-after", "6"]).requires("bump-after", "bump-feerate");
        assert_eq!(
            alone.unwrap_err(),
            "--bump-after goes only with --bump-feerate"
        );
        assert!(
            options(&["--bump-after", "6", "--bump-feerate", "20"])
                .requires("bump-after", "bump-feerate")
                .is_ok()
        );
    }

    /// A line that says the same is printed again after a minute, and a new
    /// one at once.
    #[test]
    fn the_log_says_the_same_once_a_minute() {
        let mut log = Log::new(Role::Bob);
        let mut said = |what: &str, now| log.line(what, now).is_some();
        let held = "holding CreateShort: a node is not ready";
        assert!(said(held, 1_000));
        assert!(!said(held, 1_002));
        assert!(said("sent Accept", 1_002));
        assert!(!said(held, 1_059));
        assert!(said(held, 1_060));
        assert!(!said(held, 1_061));
        assert!(said("sent Accept", 1_062));
        // The clock was set back.
        assert!(said(held, 900));
        assert_eq!(
            log.line("sent Accept", 1_800_000_000).unwrap(),
            "2027-01-15 08:00:00 UTC bob: sent Accept"
        );
        assert_eq!(log.printed.len(), 1);

        // Five minutes without a line are long for whoever waits.
        let silent = |after: i64| {
            let mut log = Log::new(Role::Bob);
            log.line("sent Accept", 1_000).unwrap();
            log.is_silent(1_000 + after)
        };
        assert_eq!([0, 299, 300, -1].map(silent), [false, false, true, true]);
    }

    /// Whoever stops `run`, or finds it stopped, reads whether that can cost
    /// something.
    #[test]
    fn an_early_end_says_whether_funds_may_be_locked() {
        assert_eq!(stopped("the node is too old", false), "the node is too old");
        let locked = stopped("the node is too old", true);
        assert!(locked.starts_with("the node is too old. Funds may be locked"));
        assert!(locked.contains("start `run` again"));
        assert!(KEEP.contains("`done`") && KEEP.contains("terminal"));
    }

    /// A line that cannot be printed ends nothing.
    #[test]
    fn an_output_that_is_gone_ends_nothing() {
        struct Gone;
        impl Write for Gone {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(ErrorKind::StorageFull.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(ErrorKind::StorageFull.into())
            }
        }
        show(&mut Gone, "sent Accept");
        let mut out = Vec::new();
        show(&mut out, "sent Accept");
        assert_eq!(out, b"sent Accept\n");
    }

    /// `refund` reads its options before it opens the session or asks a node.
    #[test]
    fn a_refund_by_hand_reads_its_options_first() {
        let directory = fresh_directory("refund");
        let keys = Keystore::generate(&directory, Role::Alice, &[1; 32], None).unwrap();
        drop(keys);
        let cookie = directory.join("no-cookie");
        let refused = |more: &[&str]| {
            let (dir, cookie) = (directory.to_str().unwrap(), cookie.to_str().unwrap());
            let mut arguments = vec!["--dir", dir];
            arguments.extend(more);
            if more.contains(&"--bitcoin-rpc") {
                arguments.extend(["--bitcoin-cookie", cookie]);
            }
            typed("refund", &arguments).unwrap_err()
        };
        assert_eq!(refused(&[]), "--bitcoin-rpc is required");
        let node = ["--bitcoin-rpc", "http://127.0.0.1:1"];
        let with = |more: [&'static str; 2]| refused(&[node, more].concat());
        let txid = "--funding needs a transaction id of 64 hexadecimal digits";
        assert_eq!(with(["--funding", "ab"]), txid);
        let fee = "--fee-sat needs a number of satoshis";
        assert_eq!(with(["--fee-sat", "0.1"]), fee);
        // The options are fine, and there is no session.
        let session = with(["--fee-sat", "2000"]);
        assert!(session.starts_with("no swap has begun in "), "{session}");
        assert!(session.contains("--terms and --peer"), "{session}");
        // The files of the offer say as much. One of them alone does not.
        let base = directory.parent().unwrap();
        let (terms, card) = (base.join("refund.terms"), base.join("refund.card"));
        fs::write(&terms, terms_file("v1b")).unwrap();
        let (_, bob) = cards();
        fs::write(&card, serde_json::to_vec(&bob).unwrap()).unwrap();
        let (terms, card) = (terms.to_str().unwrap(), card.to_str().unwrap());
        let files = |more: &[&str]| {
            let words = [&node, &["--terms", terms, "--peer", card][..], more].concat();
            refused(&words)
        };
        // Her keys were made without an address that a refund could go to.
        assert_eq!(
            files(&["--funding", &"ab".repeat(32)]),
            "Alice's card names no Bitcoin address"
        );
        // One of which nothing can be read does not help.
        let journal = directory.join("session-v1.journal");
        private_file(&journal, "damaged");
        let nothing = with(["--fee-sat", "2000"]);
        assert!(nothing.contains("Not even its beginning"), "{nothing}");
        // The rest of this one is damaged, and it still says what was agreed.
        let older = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/fixtures/journals/01-v1b-alice.journal"
        );
        let mut bytes = fs::read(older).unwrap();
        let end = bytes.len() - 100;
        bytes[end] ^= 1;
        fs::write(&journal, bytes).unwrap();
        assert!(matches!(
            SessionJournal::open(&directory),
            Err(JournalError::Invalid)
        ));
        let node = with(["--fee-sat", "2000"]);
        assert!(!node.contains("journal"), "{node}");
        let words = ["--dir", directory.to_str().unwrap()];
        assert!(typed("status", &words).unwrap_err().contains("repair"));
        // Without the damaged end, it opens again.
        typed("repair", &words).unwrap();
        SessionJournal::open(&directory).unwrap();
        typed("repair", &words).unwrap();
        fs::remove_dir_all(&directory).unwrap();
    }

    /// If Alice has only her keys left, the agreement that Bob has kept says which output
    /// is hers. He can have changed it. What is hers in it has to be from her keys, and
    /// it does not say what fee she pays.
    #[test]
    fn a_refund_goes_by_the_agreement_that_bob_has_kept() {
        let base = fresh_directory("kept");
        let directory = base.join("alice");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let output = |key| {
            Some(BitcoinOutput {
                network: BitcoinNetwork::Regtest,
                key,
            })
        };
        let keys = Keystore::generate(&directory, Role::Alice, &[1; 32], output(KEY)).unwrap();
        let (_, bob) = cards();
        let file = |name: &str, text: &str| {
            let path = base.join(name);
            fs::write(&path, text).unwrap();
            path.to_str().unwrap().to_owned()
        };
        let card = file("bob.card", &serde_json::to_string(&bob).unwrap());
        let own_card = serde_json::to_string(&keys.card()).unwrap();
        let own_card = file("alice.card", &own_card);
        let cookie = private_file(&base.join(".cookie"), "__cookie__:word");
        // The node that this names is not there. So whoever hears of it has come through.
        let at_the_node = |more: &[&str]| {
            let words = [
                &["--dir", directory.to_str().unwrap()][..],
                &["--bitcoin-rpc", "http://127.0.0.1:1"],
                &["--bitcoin-cookie", &cookie, "--bitcoin-wallet", "alice"],
                more,
            ];
            typed("refund", &words.concat()).unwrap_err()
        };
        let hers = |path: &str, more: &[&str], fee_sat| {
            let words = [&["--terms", path][..], more].concat();
            what_is_hers(&options(&words), &directory, &keys, fee_sat)
        };
        let refused = |path: &str| match hers(path, &[], None) {
            Err(why) => why,
            Ok(_) => panic!("{path} was taken"),
        };
        for profile in ["v1a", "v1b"] {
            let terms = file("terms.json", &terms_file(profile));
            let words = options(&["--terms", &terms, "--peer", &card]);
            let agreed = her_terms(&words, &keys).unwrap();
            let kept = in_full(&agreed);
            let number = hex(&agreed.digest());
            for fee in [None, Some(2_000)] {
                let from_bob = hers(&file("kept", &kept), &[], fee).unwrap();
                assert_eq!(from_bob.kept.session().terms(), agreed);
                assert_eq!(from_bob.fee_sat, fee.or(Some(1_000)));
                assert!(from_bob.says.contains(&number), "{}", from_bob.says);
                // The files of the offer have no number, and the fee is her own.
                let own = hers(&terms, &["--peer", &card], fee).unwrap();
                assert_eq!(own.fee_sat, fee);
                assert!(own.says.contains("do not have the number"), "{}", own.says);
            }
            // As the guide has her type it, with nothing else.
            let kept_file = file("kept", &kept);
            for (more, is_right) in [
                (&["--terms", &kept_file][..], true),
                (&["--terms", &terms, "--peer", &card], true),
                (&["--terms", &kept_file, "--peer", &card], true),
                (&["--terms", &kept_file, "--peer", &own_card], false),
                (&["--terms", &terms], false),
                (&["--peer", &card], false),
            ] {
                let says = at_the_node(more);
                let reached = match profile {
                    "v1b" => says.contains("connection failed"),
                    _ => says.contains("only Alice of a v1b swap"),
                };
                assert_eq!(reached, is_right, "{more:?}: {says}");
            }
            let alone = at_the_node(&["--terms", &terms]);
            assert!(alone.contains("need Bob's card too"), "{alone}");
            let no_terms = at_the_node(&["--peer", &card]);
            assert_eq!(no_terms, "--peer goes only with --terms");
            let other = at_the_node(&["--terms", &kept_file, "--peer", &own_card]);
            assert!(other.contains("leave --peer out"), "{other}");
            // The number is that of the whole.
            let shorter = kept.replacen("\"chain_id\": 69", "\"chain_id\": 70", 1);
            assert_ne!(shorter, kept);
            let changed = refused(&file("changed", &shorter));
            assert!(changed.contains("somebody has changed"), "{changed}");
            // Without it, this is no file of terms either.
            let more = kept.replacen('{', "{\"more\": 1,", 1);
            assert!(refused(&file("more", &more)).contains("more"));

            // Whoever changes what is hers can give it the right number too.
            type Change = fn(&mut Terms);
            let party = |terms: &mut Terms, change: fn(&mut Party)| match terms {
                Terms::V1a(agreement) => change(&mut agreement.alice),
                Terms::V1b(agreement) => change(&mut agreement.alice),
            };
            let mut others = vec![agreed.clone(), agreed.clone()];
            party(&mut others[0], |alice| alice.account[19] ^= 1);
            party(&mut others[1], |alice| alice.identity[0] ^= 1);
            let changes: [Change; 2] = [
                |terms| match terms {
                    Terms::V1a(agreement) => agreement.long.lock_key[0] ^= 1,
                    Terms::V1b(agreement) => agreement.bitcoin.alice_key[0] ^= 1,
                },
                |terms| match terms {
                    Terms::V1a(agreement) => agreement.adaptor[1] ^= 1,
                    Terms::V1b(agreement) => agreement.bitcoin.alice_output_key[0] ^= 1,
                },
            ];
            for change in changes {
                let mut other = agreed.clone();
                change(&mut other);
                others.push(other);
            }
            for other in others {
                let why = refused(&file("others", &in_full(&other)));
                assert!(why.contains(&hex(&other.digest())), "{why}");
                assert!(why.contains("other keys than those in --dir"), "{why}");
            }
        }
        // Neither a log, nor Bob's limits, nor nothing at all is one of the two.
        for text in ["12:00 alice: done", "{\"answer_at_least\": 1}", ""] {
            let why = refused(&file("neither", text));
            assert!(why.contains("this is not an agreement"), "{why}");
        }
        let missing = refused(&format!("{card}.gone"));
        assert!(!missing.contains("not an agreement"), "{missing}");
        fs::remove_dir_all(&base).unwrap();
    }

    /// A wallet without its history, and a file with another output, both read as if she
    /// had never paid. She hears of the wallet first: the file is right more often. If she
    /// had unlocked Bob's tokens, she need not wait for a refund, and may never get one.
    #[test]
    fn a_refund_that_does_not_go_out_says_what_can_help() {
        use Source::{File, Journal, Offer};
        let (wallet, file) = ("the wallet that paid", "somebody has changed it");
        let (card, tokens) = ("the card of --peer", "`ptlc-swap receive` takes them in");
        let scan = "scantxoutset start '[\"addr(bcrt1pswap)\"]'";
        let spent_too = "`ptlc-swap receive` takes in his tokens";
        let replaced = "name that one with --funding: `run` says which";
        let nothing = || RefundError::NoFunding("bcrt1pswap".into());
        let other = || RefundError::NotThisSwap([1; 32]);
        let spent = || RefundError::NotUnspent([1; 32]);
        let early = || RefundError::TooEarly(2, 1);
        for (error, from, knows, says) in [
            (
                nothing(),
                File,
                false,
                &[wallet, "--funding", scan, spent_too, file][..],
            ),
            (
                nothing(),
                Offer,
                false,
                &[wallet, "--funding", scan, spent_too, card],
            ),
            (
                nothing(),
                Journal,
                false,
                &[wallet, "--funding", scan, spent_too],
            ),
            (other(), File, false, &[file]),
            (other(), Offer, false, &[card]),
            (other(), Journal, false, &[]),
            (spent(), File, false, &[tokens]),
            (spent(), Journal, true, &[tokens, replaced]),
            (early(), File, false, &[tokens]),
            (early(), Journal, false, &[tokens]),
            // Her directory is whole: it knows whether she has unlocked anything.
            (early(), Journal, true, &[]),
            (RefundError::Fee(1), File, false, &[]),
        ] {
            let told = no_refund(&error, from, knows);
            let more = told.strip_prefix(&error.to_string()).unwrap();
            let found: Vec<_> = says.iter().map(|what| more.find(what)).collect();
            assert!(found.iter().all(Option::is_some), "{told}");
            assert!(found.is_sorted(), "{told}");
            assert_eq!(more.is_empty(), says.is_empty(), "{told}");
            for what in [file, card, tokens, replaced] {
                assert_eq!(more.contains(what), says.contains(&what), "{told}");
            }
        }
    }

    /// A refund says where it goes, and goes nowhere on another network.
    #[test]
    fn a_refund_says_where_it_goes() {
        let [tokens, bitcoin] = both_kinds();
        let Terms::V1b(agreement) = &bitcoin else {
            panic!("the second is for bitcoin");
        };
        let agreed = regtest_p2tr(&agreement.bitcoin.alice_output_key);
        let own = where_it_goes(&bitcoin, None).unwrap();
        assert_eq!(own.as_ref(), Some(&agreed));
        for has_it in [None, Some(false), Some(true)] {
            let said = goes_to(&agreed, false, has_it);
            assert!(said.contains(&agreed), "{said}");
            assert!(said.contains("which you gave `keygen`"), "{said}");
            let said = goes_to(&agreed, true, has_it);
            assert!(said.contains(&agreed), "{said}");
            assert!(said.contains("as you say"), "{said}");
            let doubts = said.contains("be sure that it is yours");
            assert_eq!(doubts, has_it != Some(true), "{said}");
            let named = said.contains("The wallet that you named");
            assert_eq!(named, has_it.is_some(), "{said}");
        }
        let to = |network| {
            let key = TweakedPublicKey::dangerous_assume_tweaked(
                XOnlyPublicKey::from_slice(&OTHER_KEY).unwrap(),
            );
            let address = Address::p2tr_tweaked(key, network).to_string();
            let output = bitcoin_output("to", &address).unwrap();
            (address, where_it_goes(&bitcoin, Some(output)))
        };
        let (address, says) = to(Network::Regtest);
        assert_ne!(address, agreed);
        assert_eq!(says.unwrap(), Some(address));
        let refused = to(Network::Signet).1.unwrap_err();
        assert_eq!(
            refused,
            "--to is a signet address, and this swap is on regtest"
        );
        assert_eq!(where_it_goes(&tokens, None).unwrap(), None);
    }

    /// Keys that were in an offer are in no other one, also once somebody has
    /// deleted the journal that says so. An offer that is refused leaves them as
    /// they were.
    #[test]
    fn keys_are_offered_once() {
        let base = fresh_directory("once");
        let (alice, bob) = (base.join("alice"), base.join("bob"));
        for (directory, role, seed) in [(&alice, Role::Alice, 1), (&bob, Role::Bob, 2)] {
            fs::DirBuilder::new().mode(0o700).create(directory).unwrap();
            let keys = Keystore::generate(directory, role, &[seed; 32], None).unwrap();
            let card = serde_json::to_vec(&keys.card()).unwrap();
            fs::write(base.join(format!("{role:?}.card")), card).unwrap();
        }
        let terms = base.join("terms.json");
        fs::write(&terms, terms_file("v1a")).unwrap();
        let text = |path: &Path| path.to_str().unwrap().to_owned();
        let offer_from = |directory: &Path| {
            typed(
                "offer",
                &[
                    "--dir",
                    &text(directory),
                    "--peer",
                    &text(&base.join("Bob.card")),
                    "--terms",
                    &text(&terms),
                ],
            )
        };
        let journal = alice.join(SessionJournal::NAME);
        let good = fs::read_to_string(&terms).unwrap();
        fs::write(
            &terms,
            good.replace("\"amount\": \"200000000\"", "\"amount\": \"0\""),
        )
        .unwrap();
        offer_from(&alice).unwrap_err();
        assert!(!journal.exists() && !alice.join(OFFERED).exists());
        fs::write(&terms, good).unwrap();

        offer_from(&alice).unwrap();
        // Who has typed it again may have emptied the file of the agreement by that.
        let prints = format!("`ptlc-swap agreement --dir {}` prints it", text(&alice));
        let refused = |has_journal: bool| {
            let again = offer_from(&alice).unwrap_err();
            let never = "Never use its keys for another one";
            assert!(again.contains(never), "{again}");
            assert_eq!(again.contains(&prints), has_journal, "{again}");
        };
        refused(true);
        // Also if the terms are too old by now, or gone.
        let good = fs::read_to_string(&terms).unwrap();
        fs::write(&terms, "").unwrap();
        refused(true);
        fs::write(&terms, good).unwrap();
        fs::remove_file(&journal).unwrap();
        refused(false);
        assert!(!journal.exists());

        // A session of an older engine has a journal and no such mark.
        fs::remove_file(alice.join(OFFERED)).unwrap();
        offer_from(&alice).unwrap();
        fs::remove_file(alice.join(OFFERED)).unwrap();
        let again = offer_from(&alice).unwrap_err();
        assert!(again.contains("has a swap already"), "{again}");

        // It is there while a process holds the session, and also if its end is damaged.
        let agreed = {
            let held = SessionJournal::open(&alice).unwrap();
            let agreed = held.session().terms();
            assert_eq!(agreement_in(&alice).unwrap(), agreed);
            typed("agreement", &["--dir", &text(&alice)]).unwrap();
            agreed
        };
        let mut bytes = fs::read(&journal).unwrap();
        bytes.extend([7; 200]);
        fs::write(&journal, bytes).unwrap();
        assert!(SessionJournal::open(&alice).is_err());
        assert_eq!(agreement_in(&alice).unwrap(), agreed);
        let nothing = agreement_in(&bob).unwrap_err();
        assert!(nothing.starts_with("no swap has begun in "), "{nothing}");

        // Bob hears of it at once, and does not wait for an offer.
        begin(&bob, Role::Bob, agreed).unwrap();
        let nowhere = text(&base.join("nowhere"));
        let files = [
            "--peer",
            &nowhere,
            "--expect",
            &nowhere,
            "--mailbox",
            &nowhere,
        ];
        let again = typed("accept", &[&["--dir", &text(&bob)][..], &files].concat());
        let again = again.unwrap_err();
        assert!(again.contains("has a swap already"), "{again}");
        let prints = format!("`ptlc-swap agreement --dir {}` prints it", text(&bob));
        assert!(again.contains(&prints), "{again}");
        fs::remove_dir_all(&base).unwrap();
    }

    /// A backup has every file of the directory, can be opened, and nobody else can
    /// read it. It never touches what is there already, and there is none of a
    /// directory without a swap.
    #[test]
    fn a_backup_is_a_whole_copy_under_a_new_name() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let base = fresh_directory("backup");
        let (from, to) = (base.join("bob"), base.join("swap-1-bob"));
        fs::DirBuilder::new().mode(0o700).create(&from).unwrap();
        private_file(&from.join("keys-v1.json"), "keys");
        let without = backup::backup(&from, &to).unwrap_err();
        assert!(without.starts_with("no swap has begun in "), "{without}");
        assert!(!to.exists());

        let journals = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/journals/");
        let journal = fs::read(format!("{journals}04-v1a-bob.journal")).unwrap();
        private_file(&from.join(SessionJournal::NAME), "");
        fs::write(from.join(SessionJournal::NAME), &journal).unwrap();
        private_file(&from.join("chain-watch-v1.json"), "{}");
        symlink("/dev/null", from.join("link")).unwrap();
        fs::create_dir(from.join("folder")).unwrap();
        // Not the copy of a journal that nobody can read either.
        fs::write(from.join(SessionJournal::NAME), &journal[1..]).unwrap();
        backup::backup(&from, &to).unwrap_err();
        assert!(!to.exists());
        fs::write(from.join(SessionJournal::NAME), &journal).unwrap();

        let told = backup::backup(&from, &to).unwrap();
        let view = SessionJournal::view(&from).unwrap();
        let recalled = words::recalled(&view.session.terms(), Role::Bob);
        assert!(told.starts_with(&recalled), "{told}");
        assert!(told.contains(to.to_str().unwrap()), "{told}");
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&to), 0o700);
        let mut names = Vec::new();
        for file in fs::read_dir(&to).unwrap() {
            let file = file.unwrap();
            let original = from.join(file.file_name());
            assert_eq!(fs::read(file.path()).unwrap(), fs::read(original).unwrap());
            assert_eq!(mode(&file.path()), 0o600);
            names.push(file.file_name().into_string().unwrap());
        }
        names.sort();
        let expected = ["chain-watch-v1.json", "keys-v1.json", SessionJournal::NAME];
        assert_eq!(names, expected);
        drop(SessionJournal::open(&to).unwrap());
        assert!(!told.contains("sealed"), "{told}");

        // The copy of another swap stays as it is.
        fs::write(to.join("keys-v1.json"), "others").unwrap();
        let taken = backup::backup(&from, &to).unwrap_err();
        assert!(taken.contains("take another name"), "{taken}");
        assert_eq!(fs::read(to.join("keys-v1.json")).unwrap(), b"others");
        assert_eq!(fs::read_dir(&to).unwrap().count(), 3);
        // A folder that is not there is no reason to make one.
        let nowhere = base.join("disk").join("swap-1-bob");
        let missing = backup::backup(&from, &nowhere).unwrap_err();
        assert!(missing.starts_with("there is no folder "), "{missing}");
        assert!(
            missing.contains(base.join("disk").to_str().unwrap()),
            "{missing}"
        );
        let mistyped = backup::backup(&base.join("bbo"), &nowhere).unwrap_err();
        assert!(mistyped.contains("No such file"), "{mistyped}");
        assert!(!base.join("disk").exists());
        fs::remove_dir_all(&base).unwrap();
    }

    /// A copy that would be lost with the directory is none, and one that others could
    /// read is worse. Nothing is copied then, and nothing is left.
    #[test]
    fn a_backup_goes_to_a_place_that_keeps_it() {
        use std::os::unix::fs::PermissionsExt;

        let base = fresh_directory("backup-place");
        let from = base.join("bob");
        fs::DirBuilder::new().mode(0o700).create(&from).unwrap();
        let journals = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/journals/");
        private_file(&from.join(SessionJournal::NAME), "");
        let journal = fs::read(format!("{journals}04-v1a-bob.journal")).unwrap();
        fs::write(from.join(SessionJournal::NAME), journal).unwrap();
        // The keys need a passphrase that no copy has.
        private_file(&from.join("keys-sealed-v1.json"), "keys");
        // macOS makes these by itself, and refuses to have them made.
        private_file(&from.join("._keys-sealed-v1.json"), "");

        fs::create_dir(from.join("copies")).unwrap();
        for inside in [from.join("copy"), from.join("copies").join("copy")] {
            let refused = backup::backup(&from, &inside).unwrap_err();
            assert!(refused.contains("is in the directory itself"), "{refused}");
            assert!(!inside.exists());
        }
        // A disk that does not keep who may read a file shows such a mode.
        let to = base.join("stick");
        for mode in [0o755, 0o710, 0o701] {
            fs::create_dir(&to).unwrap();
            fs::set_permissions(&to, fs::Permissions::from_mode(mode)).unwrap();
            let refused = backup::fill(&from, &to, &base).unwrap_err();
            assert!(
                refused.starts_with("others could read the keys"),
                "{refused}"
            );
            assert!(!to.exists());
        }

        let told = backup::backup(&from, &to).unwrap();
        assert!(told.contains("the passphrase is not in it"), "{told}");
        assert_eq!(fs::read_dir(&to).unwrap().count(), 2);
        fs::remove_dir_all(&base).unwrap();
    }

    /// Only what came in just now is a reason to be content. Otherwise it may be the
    /// wrong account, or a node that has not heard of the payment.
    #[test]
    fn who_has_received_nothing_hears_where_else_to_look() {
        for role in [Role::Alice, Role::Bob] {
            assert!(!all_received(true, role).contains("another node"));
            let nothing = all_received(false, role);
            for hint in [
                "Nothing came in just now",
                "whether this is the account",
                "another node",
            ] {
                assert!(nothing.contains(hint), "{nothing}");
            }
            // A branch that lost may have had Bob's answer. He can send it again.
            for says in [&nothing, &dropped(role)] {
                let answers = says.contains("use `ptlc-swap adopt` and then `run` at once");
                assert_eq!(answers, role == Role::Bob, "{says}");
            }
        }
        // Nor does it hear that something is missing if the node only did not say.
        let error = RuntimeError::NomBehind.to_string();
        let unsure = not_sure(&error);
        assert!(unsure.contains(&error), "{unsure}");
        assert!(unsure.contains("may not have all yet"), "{unsure}");
        assert!(unsure.contains("clock"), "{unsure}");
        let behind = behind_since(1_800_000_000);
        assert!(behind.contains("2027-01-15 08:00:00 UTC"), "{behind}");
    }

    /// `balance` takes a directory or an address, and not both.
    #[test]
    fn a_balance_is_of_one_account() {
        let refused = |words: &[&str]| typed("balance", words).unwrap_err();
        let account = address_text(&[1; 20]);
        let both = refused(&["--dir", "d", "--address", &account]);
        assert_eq!(both, "give --dir or --address, and not both");
        assert_eq!(
            refused(&["--address", "z1"]),
            "--address needs a z1... address"
        );
        assert_eq!(refused(&["--address", &account]), "--rpc is required");
        assert_eq!(refused(&[]), "--dir is required");
    }

    /// `adopt` too, and it needs a session that is Bob's.
    #[test]
    fn a_lock_is_adopted_only_into_a_session_of_bob_s() {
        let directory = fresh_directory("adopt");
        drop(Keystore::generate(&directory, Role::Bob, &[2; 32], None).unwrap());
        let refused = |more: &[&str]| {
            let mut arguments = vec!["--dir", directory.to_str().unwrap()];
            arguments.extend(more);
            typed("adopt", &arguments).unwrap_err()
        };
        assert!(refused(&["--entry", "ab"]).starts_with("--entry: "));
        assert!(refused(&[]).contains("--rpc"));
        let node = ["--rpc", "http://127.0.0.1:1", "--wait", "0"];
        assert!(refused(&node).contains("has no journal"));
        let copied = |name: &str| {
            let path = directory.join("session-v1.journal");
            let _ = fs::remove_file(&path);
            let journals = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/journals/");
            let bytes = fs::read(format!("{journals}{name}.journal")).unwrap();
            private_file(&path, "");
            fs::write(&path, bytes).unwrap();
        };
        // The keys are of another session.
        copied("04-v1a-bob");
        assert!(refused(&node).contains("keys"));
        fs::remove_dir_all(&directory).unwrap();
        let directory = fresh_directory("adopt-alice");
        drop(Keystore::generate(&directory, Role::Alice, &[2; 32], None).unwrap());
        let words = ["--dir", directory.to_str().unwrap()];
        let alice = typed("adopt", &words).unwrap_err();
        assert!(alice.contains("only Bob has to answer"), "{alice}");
        fs::remove_dir_all(&directory).unwrap();
    }

    /// `reclaim` does the same, and needs no session.
    #[test]
    fn a_reclaim_by_hand_reads_its_options_first() {
        let directory = fresh_directory("reclaim");
        drop(Keystore::generate(&directory, Role::Bob, &[2; 32], None).unwrap());
        let refused = |more: &[&str]| {
            let mut arguments = vec!["--dir", directory.to_str().unwrap()];
            arguments.extend(more);
            typed("reclaim", &arguments).unwrap_err()
        };
        assert!(refused(&[]).contains("--rpc"));
        assert!(refused(&["--entry", "ab"]).starts_with("--entry: "));
        let entry = "ab".repeat(32);
        assert!(refused(&["--entry", &entry]).contains("--rpc"));
        assert!(journal_if_any(&directory).unwrap().is_none());
        // A damaged journal is no missing one.
        let journal = directory.join("session-v1.journal");
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&journal)
            .unwrap();
        let node = ["--entry", &entry, "--rpc", "http://127.0.0.1:1"];
        let damaged = refused(&node);
        assert!(damaged.starts_with("journal: it is damaged"), "{damaged}");
        assert!(damaged.ends_with("only its keystore will do"), "{damaged}");
        fs::remove_dir_all(&directory).unwrap();
    }

    /// `reclaim` takes what is this swap's. Where it cannot tell, a person has to.
    #[test]
    fn a_reclaim_takes_no_entry_of_another_swap() {
        let open = |entries: &[(u8, bool)]| -> Vec<Open> {
            let entries = entries.iter().map(|(id, agreed)| Open {
                id: [*id; 32],
                amount: 200_000_000,
                token: ptlc_swap_engine::nom::ZNN,
                made: Some(1_800_000_000),
                is_back: false,
                agreed: *agreed,
            });
            entries.collect()
        };
        let terms = &both_kinds()[0];
        let of = |role, entries: &[(u8, bool)], has_terms: bool| {
            let open = open(entries);
            chosen(&open, has_terms.then_some(terms), role, 0).map(|entry| entry.id[0])
        };
        let takes = |entries: &[(u8, bool)], has_terms| of(Role::Alice, entries, has_terms);
        assert_eq!(takes(&[(1, false), (2, true), (3, false)], true), Ok(2));
        assert_eq!(takes(&[(1, false)], false), Ok(1));
        for (entries, has_terms) in [
            (&[(1, true), (2, true)][..], true),
            // The keys alone do not say which.
            (&[(1, false), (2, false)], false),
        ] {
            let asks = takes(entries, has_terms).unwrap_err();
            assert!(asks.contains("--entry"), "{asks}");
            for (id, _) in entries {
                let line = format!("{}: 2 ZNN, locked at 2027-01-15", hex(&[*id; 32]));
                assert!(asks.contains(&line), "{asks}");
            }
        }
        // What is left is another swap's. It is not taken, but Alice may hold the
        // wrong copy, and must not think that hers is gone.
        for has_terms in [false, true] {
            let nothing = takes(&[], has_terms).unwrap_err();
            assert!(nothing.starts_with("the contract has nothing"), "{nothing}");
            assert!(!nothing.contains("copy: "), "{nothing}");
            assert!(
                nothing.contains("this is the copy of another swap"),
                "{nothing}"
            );
            // If the peer took it, what is left to do depends on who she is.
            let bobs = of(Role::Bob, &[], has_terms).unwrap_err();
            let says = |says: &str, what: &str| says.contains(&format!("`ptlc-swap {what}`"));
            assert!(says(&nothing, "receive") && !says(&nothing, "adopt"));
            assert!(says(&bobs, "receive") && says(&bobs, "adopt"), "{bobs}");
        }
        for entries in [&[(1, false)][..], &[(1, false), (2, false)]] {
            let others = takes(entries, true).unwrap_err();
            assert!(others.starts_with("this may be the wrong copy"), "{others}");
            assert!(others.contains("nothing is gone"), "{others}");
            for (id, _) in entries {
                let line = format!("{}: 2 ZNN, locked at 2027-01-15", hex(&[*id; 32]));
                assert!(others.contains(&line), "{others}");
            }
        }
    }

    /// A swap of tokens and one for bitcoin.
    fn both_kinds() -> [Terms; 2] {
        ["v1a", "v1b"].map(|profile| {
            let file = serde_json::from_str(&terms_file(profile)).unwrap();
            agreed(file, BitcoinNetwork::Regtest).unwrap()
        })
    }

    /// Alice has taken Bob's lock. Until when he can answer differs: the contract
    /// refuses him from her expiry on, and bitcoin is there until she has taken it
    /// back. And he may have answered before he lost his directory.
    #[test]
    fn a_bob_whose_lock_is_gone_reads_until_when_he_can_answer() {
        let [tokens, bitcoin] = both_kinds();
        let (Terms::V1a(v1a), Terms::V1b(v1b)) = (&tokens, &bitcoin) else {
            panic!("other kinds");
        };
        let says = |terms: &Terms, now| taken(Role::Bob, Some(terms), now);
        let has = |text: &str, whats: &[&str]| {
            for what in whats {
                assert!(text.contains(what), "{what}: {text}");
            }
        };
        let answer = ["`ptlc-swap run`", "`ptlc-swap adopt`"];
        let expiry = v1a.long.expiry;
        let early = says(&tokens, expiry - 60);
        has(&early, &answer);
        has(&early, &["you can still get hers", "`ptlc-swap receive`"]);
        let at = |at: i64, now: i64| format!("{} ({})", utc(at), away(at, now));
        let until = format!("has to be confirmed before {}", at(expiry, expiry - 60));
        has(&early, &[&until]);
        // He is not told that he can still get hers, unless that time is not his.
        let late = says(&tokens, expiry);
        assert!(!late.contains("can still get"), "{late}");
        has(
            &late,
            &["had to be confirmed before", "`ptlc-swap receive`"],
        );
        has(
            &late,
            &["If the clock", "or this is not the swap that you have lost"],
        );

        let refund = v1b.earliest_refund();
        for (now, when) in [(refund - 60, "From"), (refund + 3_600, "Since")] {
            let text = says(&bitcoin, now);
            has(&text, &answer);
            let when = format!("{when} {}", at(refund, now));
            has(&text, &[&when, "your answer counts"]);
            assert!(!text.contains("has to be"), "{text}");
            // The contract pays him nothing for bitcoin.
            assert!(!text.contains("`ptlc-swap receive`"), "{text}");
        }
        has(&taken(Role::Bob, None, 0), &answer);
        has(&taken(Role::Bob, None, 0), &["`ptlc-swap receive`"]);
    }

    /// Until `reclaim` has sent something, the journal is there for `adopt` and
    /// `run`, whatever it waits for.
    #[test]
    fn a_reclaim_holds_the_journal_once_it_has_sent_something() {
        let failed = || Err(ReclaimError::Runtime(RuntimeError::NomBehind));
        for held in [false, true] {
            assert!(holds_journal(&Ok(Step::Reclaims([1; 32])), held));
            assert!(holds_journal(&Ok(Step::Receives([1; 32])), held));
            assert!(!holds_journal(&Err(ReclaimError::TooEarly(2, 1)), held));
            assert_eq!(holds_journal(&Ok(Step::Waits), held), held);
            assert_eq!(holds_journal(&failed(), held), held);
        }
    }

    /// Without a network, nobody can say how long a Bitcoin transaction takes. With
    /// regtest's time, Bob's limits would leave him a minute and a half on signet.
    #[test]
    fn a_swap_for_bitcoin_needs_its_network() {
        use BitcoinNetwork::{Regtest, Signet};

        let words = |more: &[&'static str]| {
            let mut words = vec!["--give", "25 QSR", "--get", "0.002 BTC"];
            words.extend(more);
            options(&words)
        };
        let paces = |more: &[&'static str], node| {
            let options = words(more);
            let network = network_of(&options, node)?;
            let (_, pace, _) = deal(&options, network)?;
            Ok((pace.confirm, pace.btc_confirm, pace.depth))
        };
        let refused = |more: &[&'static str], node| -> Failure {
            let paces: Result<_, Failure> = paces(more, node);
            paces.unwrap_err()
        };
        let limits = |more: &[&'static str]| write_deal(&words(more), Role::Bob);
        let needs = refused(&[], None);
        assert!(needs.contains("--bitcoin-network"), "{needs}");
        assert_eq!(limits(&[]).unwrap_err(), needs);
        limits(&["--bitcoin-network", "signet"]).unwrap();
        limits(&["--btc-confirm", "30"]).unwrap();
        // One for tokens needs none.
        let tokens = options(&["--give", "25 QSR", "--get", "2 ZNN"]);
        write_deal(&tokens, Role::Bob).unwrap();

        let on = |name: &'static str| ["--bitcoin-network", name];
        assert_eq!(paces(&on("regtest"), None), Ok((40, 30, (1, 2))));
        assert_eq!(paces(&on("signet"), None), Ok((40, 7_200, (1, 2))));
        assert_eq!(paces(&[], Some(Signet)), Ok((40, 7_200, (1, 2))));
        assert_eq!(paces(&on("signet"), Some(Signet)), Ok((40, 7_200, (1, 2))));
        let other = refused(&on("signet"), Some(Regtest));
        assert!(other.contains("is on regtest"), "{other}");
        assert!(refused(&on("main"), None).contains("regtest or signet"));

        // More confirmations take longer.
        let deep = ["--confirmations", "6", "--bitcoin-confirmations", "3"];
        let on_signet = [&on("signet")[..], &deep].concat();
        assert_eq!(paces(&on_signet, None), Ok((140, 10_800, (6, 3))));
        let quick = [&on_signet[..], &["--confirm", "59"]].concat();
        assert!(refused(&quick, None).contains("--confirm needs"));
        for (name, refused_values) in [
            ("--confirmations", ["0", "1001", "six"]),
            ("--bitcoin-confirmations", ["0", "101", "-1"]),
        ] {
            for value in refused_values {
                let error = refused(&[&on("signet")[..], &[name, value]].concat(), None);
                assert!(error.starts_with(name), "{error}");
            }
        }
    }

    /// The help names every command with its options, and no others.
    #[test]
    fn the_help_names_every_command_and_option() {
        const COMMANDS: [&str; 19] = [
            "keygen",
            "card",
            "terms",
            "limits",
            "offer",
            "accept",
            "run",
            "status",
            "agreement",
            "backup",
            "balance",
            "recheck",
            "refund",
            "reclaim",
            "receive",
            "adopt",
            "repair",
            "devnet-seed",
            "devnet-fuse",
        ];
        // A command starts its line, after two spaces.
        let listed: Vec<&str> = HELP
            .lines()
            .filter_map(|line| line.strip_prefix("  "))
            .filter(|line| line.starts_with(|letter: char| letter.is_ascii_lowercase()))
            .filter_map(|line| line.split(' ').next())
            .collect();
        assert_eq!(listed, COMMANDS);
        let mut taken: Vec<&str> = COMMANDS
            .iter()
            .flat_map(|command| options_of(command).unwrap().concat())
            .collect();
        let mut named: Vec<&str> = HELP
            .split(|letter: char| !(letter.is_ascii_lowercase() || letter == '-'))
            .filter_map(|word| word.strip_prefix("--"))
            .collect();
        for options in [&mut taken, &mut named] {
            options.sort_unstable();
            options.dedup();
        }
        assert_eq!(named, taken);
        assert!(HELP.lines().all(|line| line.len() <= 80));
        for word in ["help", "", "Run", "status "] {
            assert!(options_of(word).is_none(), "{word}");
        }
    }

    /// The words of a command as a shell reads them, up to where its output goes.
    fn words_of(command: &str) -> Vec<String> {
        let mut words = Vec::new();
        for (index, part) in command.split('"').enumerate() {
            if index % 2 == 1 {
                words.push(part.to_owned());
                continue;
            }
            for word in part.split_whitespace() {
                if word.starts_with(['>', '|', '&', '#']) || matches!(word, "<" | "2>&1") {
                    return words;
                }
                words.push(word.to_owned());
            }
        }
        words
    }

    /// The commands of a page: those of its blocks of code, and those in its sentences.
    fn commands_of(page: &str) -> Vec<Vec<String>> {
        let page = page.replace("\\\n", " ");
        let mut commands = Vec::new();
        for (index, part) in page.split("```").enumerate() {
            let pieces: Vec<&str> = match index % 2 {
                1 => part.lines().collect(),
                _ => part.split('`').skip(1).step_by(2).collect(),
            };
            for piece in pieces {
                // Not the ones for `ps` and `grep`.
                let at = piece.find("ptlc-swap ").filter(|at| {
                    let before = piece[..*at].trim();
                    before.is_empty() || before == "nohup" || before.ends_with("$(")
                });
                if let Some(at) = at {
                    commands.push(words_of(&piece[at + "ptlc-swap ".len()..]));
                }
            }
        }
        commands
    }

    /// Whatever a page or the help has a person type, the program takes, as far as it can
    /// tell without looking at a file or a node.
    #[test]
    fn what_a_person_is_told_to_type_is_taken() {
        let pages = [
            (include_str!("../../../docs/DEVNET_SWAP.md"), 30),
            (include_str!("../../../docs/COMMAND_REFERENCE.md"), 8),
            (include_str!("../../../docs/SIGNET_RUNBOOK.md"), 4),
            (include_str!("../../../README.md"), 1),
        ];
        for (page, at_least) in pages {
            let commands = commands_of(page);
            assert!(commands.len() >= at_least, "{}", commands.len());
            for words in commands.iter().filter(|words| words[0] != "help") {
                let taken = taken_options(&words[0], &words[1..]);
                assert_eq!(taken.err(), None, "{words:?}");
            }
        }

        // In the help, each part in brackets can be left out, so each goes alone too.
        let (mut usages, mut alone) = (Vec::new(), 0);
        for line in HELP.lines() {
            if let Some(more) = line.strip_prefix("         ") {
                if let Some(usage) = usages.last_mut().filter(|_| more.starts_with('[')) {
                    *usage = format!("{usage} {more}");
                }
            } else if let Some(usage) = line
                .strip_prefix("  ")
                .filter(|line| line.starts_with(|letter: char| letter.is_ascii_lowercase()))
            {
                usages.push(usage.to_owned());
            }
        }
        for usage in &usages {
            let mut parts = usage.split(['[', ']']);
            // An option and its value. What is left stands for others, such as NODES.
            let named = |part: &str| {
                let mut words = part.split_whitespace();
                let mut named = Vec::new();
                while let Some(word) = words.next() {
                    if word.starts_with("--") {
                        named.extend([word, words.next().unwrap()].map(str::to_owned));
                    }
                }
                named
            };
            let first = parts.next().unwrap();
            let (command, needed) = (first.split(' ').next().unwrap(), named(first));
            for part in std::iter::once("").chain(parts) {
                let words = [&needed[..], &named(part)].concat();
                let taken = taken_options(command, &words);
                assert_eq!(taken.err(), None, "{command} {words:?}");
                alone += usize::from(words.len() > needed.len());
            }
        }
        assert_eq!((usages.len(), alone), (19, 13));
    }

    /// A keygen refused for its address or passphrase creates no session
    /// directory, so the same command succeeds once corrected.
    #[test]
    fn a_refused_keygen_leaves_no_directory() {
        let base = fresh_directory("keygen");
        let write = |name: &str, text: &str| private_file(&base.join(name), text);
        let seed = write("seed", &"44".repeat(32));
        let short = write("short", "too short\n");
        let directory = base.join("session");
        let session = directory.to_string_lossy().into_owned();
        let keygen_with = |extra: &[&str]| {
            let mut words = vec![
                "--dir",
                &session,
                "--role",
                "alice",
                "--account-seed-file",
                &seed,
            ];
            words.extend_from_slice(extra);
            let words: Vec<String> = words.iter().map(|word| word.to_string()).collect();
            carry_out("keygen", &words)
        };
        assert!(keygen_with(&["--bitcoin-address", "not an address"]).is_err());
        assert!(!directory.exists());
        let refused = keygen_with(&["--passphrase-file", &short]).unwrap_err();
        assert!(refused.contains("at least"), "{refused}");
        assert!(!directory.exists());
        keygen_with(&[]).unwrap();
        assert!(directory.is_dir());
        fs::remove_dir_all(&base).unwrap();
    }

    /// An https node URL needs its pin, a plain one takes none, and a pin
    /// is 64 hex digits.
    #[test]
    fn a_node_pin_goes_only_with_https() {
        let options = |pairs: &[&str]| {
            Options::parse(
                &pairs
                    .iter()
                    .map(|text| text.to_string())
                    .collect::<Vec<_>>(),
            )
            .unwrap()
        };
        let digest = "ab".repeat(32);
        let https = "https://node.example:8443";
        let pinned = pin(&options(&["--rpc", https, "--rpc-pin", &digest]), "rpc");
        if cfg!(feature = "tls") {
            assert_eq!(pinned.unwrap(), Some([0xab; 32]));
        } else {
            assert!(pinned.unwrap_err().contains("--features tls"));
        }
        assert_eq!(
            pin(&options(&["--rpc", "http://127.0.0.1:35997"]), "rpc").unwrap(),
            None
        );
        for refused in [
            options(&["--rpc", https]),
            options(&["--rpc", "http://127.0.0.1:35997", "--rpc-pin", &digest]),
            options(&["--rpc", https, "--rpc-pin", "ab"]),
            options(&["--rpc", https, "--rpc-pin", &"+a".repeat(32)]),
            options(&[
                "--rpc",
                https,
                "--rpc-pin",
                &format!("a{}a", "\u{e9}".repeat(31)),
            ]),
        ] {
            assert!(pin(&refused, "rpc").is_err());
        }
        assert!(
            pin(
                &options(&["--rpc", https, "--bitcoin-rpc-pin", &digest]),
                "rpc"
            )
            .is_err()
        );
        // A pin is exactly 64 hex digits: no sign, no other characters.
        assert_eq!(hex32(&"AB".repeat(32)).unwrap(), [0xab; 32]);
        assert!(hex32(&"+a".repeat(32)).is_err());
        assert!(hex32(&format!("a{}a", "\u{e9}".repeat(31))).is_err());
    }

    /// `--also-rpc` takes up to four nodes. Each https URL there needs the digest
    /// at its place among them, and no digest is left over.
    #[test]
    fn further_nodes_are_few_and_pinned_in_their_order() {
        let further = |urls: &str, pins: Option<&str>| {
            let mut words = vec!["--also-rpc".to_owned(), urls.to_owned()];
            if let Some(pins) = pins {
                words.extend(["--also-rpc-pin".to_owned(), pins.to_owned()]);
            }
            further_nodes(&Options::parse(&words).unwrap()).map(|nodes| nodes.len())
        };
        let none = Options::parse(&[]).unwrap();
        assert!(further_nodes(&none).unwrap().is_empty());
        let (http, https) = ("http://127.0.0.1:35997", "https://node.example:8443");
        let (one, other) = ("ab".repeat(32), "cd".repeat(32));
        assert_eq!(further(&[http; 4].join(","), None), Ok(4));
        assert!(further(&[http; 5].join(","), None).is_err());
        assert!(further("", None).is_err());
        assert!(further(&format!("{http},"), None).is_err());
        assert!(further(http, Some(&one)).is_err());
        let mixed = [https, http, https].join(",");
        assert!(further(&mixed, Some(&one)).is_err());
        let both = further(&mixed, Some(&format!("{one},{other}")));
        assert_eq!(both.is_ok(), cfg!(feature = "tls"), "{both:?}");
        assert!(further(&mixed, Some(&format!("{one},{other},{one}"))).is_err());
        assert!(further(&mixed, Some(&format!("{one},ab"))).is_err());
    }

    /// The x-coordinate of the secp256k1 generator: a public key only.
    const KEY: [u8; 32] = [
        0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b,
        0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8,
        0x17, 0x98,
    ];

    fn p2tr(network: Network) -> String {
        let key = XOnlyPublicKey::from_slice(&KEY).unwrap();
        Address::p2tr_tweaked(TweakedPublicKey::dangerous_assume_tweaked(key), network).to_string()
    }

    #[test]
    fn a_bitcoin_address_is_p2tr_on_an_accepted_network() {
        // A testnet address is spelled like a signet one.
        for (address, network) in [
            (Network::Regtest, BitcoinNetwork::Regtest),
            (Network::Signet, BitcoinNetwork::Signet),
            (Network::Testnet, BitcoinNetwork::Signet),
        ] {
            assert_eq!(
                bitcoin_output("to", &p2tr(address)),
                Ok(BitcoinOutput { network, key: KEY })
            );
        }
        assert!(bitcoin_output("to", &p2tr(Network::Bitcoin)).is_err());
        for network in [Network::Regtest, Network::Signet] {
            let p2wsh = Address::p2wsh(&ScriptBuf::new(), network).to_string();
            assert!(bitcoin_output("to", &p2wsh).is_err());
        }
        for name in ["to", "bitcoin-address"] {
            let refused = bitcoin_output(name, "not an address").unwrap_err();
            assert!(refused.starts_with(&format!("--{name} ")), "{refused}");
        }
    }

    #[test]
    fn bitcoin_terms_name_an_accepted_network_or_default_to_regtest() {
        let terms =
            r#""genesis": "00", "amount_sat": 1, "locktime": 1, "fee_sat": 0, "confirmations": 1"#;
        let parse = |json: String| serde_json::from_str::<BitcoinTerms>(&json);
        let default = parse(format!("{{{terms}}}"))
            .ok()
            .map(|terms| terms.network);
        assert_eq!(default, Some(BitcoinNetwork::Regtest));
        for network in BitcoinNetwork::ALL {
            let named = parse(format!(r#"{{"network": "{}", {terms}}}"#, network.chain()));
            assert_eq!(named.ok().map(|terms| terms.network), Some(network));
        }
        for network in ["testnet", "testnet4", "main", "bitcoin"] {
            assert!(parse(format!(r#"{{"network": "{network}", {terms}}}"#)).is_err());
        }
    }

    /// Bob in v1b would wait for nothing if he could ask for a price.
    #[test]
    fn a_least_unlock_price_is_for_a_party_with_an_unlock() {
        let price = |words: &[&str], unlocks| least_unlock_price(&options(words), unlocks);
        for unlocks in [true, false] {
            assert_eq!(price(&["--dir", "d"], unlocks).unwrap(), 0);
        }
        assert_eq!(price(&["--min-unlock-price", "23"], true).unwrap(), 23);
        assert!(price(&["--min-unlock-price", "23"], false).is_err());
        for word in ["", "-1", "2.5", "many"] {
            assert!(
                price(&["--min-unlock-price", word], true).is_err(),
                "{word}"
            );
        }
    }

    /// What the program says to `command` with these words after it.
    fn typed(command: &str, words: &[&str]) -> Result<(), Failure> {
        let words: Vec<String> = words.iter().map(|word| word.to_string()).collect();
        carry_out(command, &words)
    }

    fn options(words: &[&str]) -> Options {
        let words: Vec<String> = words.iter().map(|word| word.to_string()).collect();
        Options::parse(&words).unwrap()
    }

    /// A new private directory that no earlier run left behind.
    fn fresh_directory(name: &str) -> PathBuf {
        (0..)
            .map(|index| {
                std::env::temp_dir().join(format!("ptlc-{name}-{}-{index}", std::process::id()))
            })
            .find(|path| fs::DirBuilder::new().mode(0o700).create(path).is_ok())
            .unwrap()
    }

    fn private_file(path: &Path, text: &str) -> String {
        use std::os::unix::fs::OpenOptionsExt as _;

        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        std::io::Write::write_all(&mut file, text.as_bytes()).unwrap();
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn a_loss_is_a_failure() {
        // Only Alice can have taken bitcoin back without her session.
        let by_hand = "this is no loss: look at your wallet";
        for terms in both_kinds() {
            for role in [Role::Alice, Role::Bob] {
                assert_eq!(ended(false, &terms, role), Ok(()));
                let lost = ended(true, &terms, role).unwrap_err();
                assert!(lost.contains("the peer took what this party had locked"));
                let can_be = matches!(terms, Terms::V1b(_)) && role == Role::Alice;
                assert_eq!(lost.contains(by_hand), can_be, "{lost}");
            }
        }
    }

    /// The peer writes its card. One that cannot be read is quoted in the
    /// error, which stays one line of this program.
    #[test]
    fn a_card_cannot_write_lines_of_this_program() {
        let directory = fresh_directory("card");
        let forged = r#"{"role": "bob", "x\nptlc-swap: done\u001b[2J": 1}"#;
        let path = private_file(&directory.join("card.json"), forged);
        let error = read_json::<Card>(Path::new(&path)).unwrap_err();
        assert!(error.contains(r"x\nptlc-swap: done\u{1b}[2J"), "{error}");
        assert!(!error.contains(char::is_control), "{error}");
        fs::remove_dir_all(directory).unwrap();
    }

    /// The x-coordinate of twice the secp256k1 generator: a public key only.
    const OTHER_KEY: [u8; 32] = [
        0xc6, 0x04, 0x7f, 0x94, 0x41, 0xed, 0x7d, 0x6d, 0x30, 0x45, 0x40, 0x6e, 0x95, 0xc0, 0x7c,
        0xd8, 0x5c, 0x77, 0x8e, 0x4b, 0x8c, 0xef, 0x3c, 0xa7, 0xab, 0xac, 0x09, 0xb9, 0x5c, 0x70,
        0x9e, 0xe5,
    ];

    fn regtest_p2tr(key: &[u8; 32]) -> String {
        let key = XOnlyPublicKey::from_slice(key).unwrap();
        Address::p2tr_tweaked(
            TweakedPublicKey::dangerous_assume_tweaked(key),
            Network::Regtest,
        )
        .to_string()
    }

    /// Terms like the devnet demo's, with expiries from now.
    fn terms_file(profile: &str) -> String {
        let expiry = unix_now() + 300;
        let regtest = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206";
        let common = format!(
            r#""chain_id": 69, "genesis": "{}", "confirmations": 1"#,
            "ab".repeat(32)
        );
        if profile == "v1a" {
            format!(
                r#"{{"profile": "v1a", {common},
                "long": {{"token": "14e66318c6318c6318c6", "amount": "200000000", "expiry": {}}},
                "short": {{"token": "04066318c6318c6318c6", "amount": "3000000000", "expiry": {expiry}}},
                "timing": {{"confirm": 40, "skew": 10, "alice_window": 90, "bob_window": 40}}}}"#,
                expiry + 120
            )
        } else {
            format!(
                r#"{{"profile": "v1b", {common},
                "nom": {{"token": "04066318c6318c6318c6", "amount": "2500000000", "expiry": {expiry}}},
                "bitcoin": {{"genesis": "{regtest}", "amount_sat": 150000, "locktime": {},
                            "fee_sat": 1000, "confirmations": 2}},
                "timing": {{"confirm": 40, "skew": 10, "alice_window": 90, "btc_confirm": 30,
                           "btc_window": 60}}}}"#,
                expiry + 120
            )
        }
    }

    /// An Offer goes from Alice's keystore to Bob's card, and Bob takes one
    /// only if it names the two cards he holds: each party's identity and
    /// account, Alice's adaptor point, and the keys of both legs. The
    /// runtime checks only a party's own keys against its keystore, so for
    /// Alice's side of the agreement this is Bob's only check.
    #[test]
    fn bob_takes_an_offer_only_for_the_cards_he_holds() {
        type Change = fn(&mut Card, &mut Card);
        let common: [Change; 6] = [
            |alice, _| alice.identity[0] ^= 1,
            |alice, _| alice.account[19] ^= 1,
            |_, bob| bob.identity[0] ^= 1,
            |_, bob| bob.account[19] ^= 1,
            |alice, _| alice.adaptor = None,
            |alice, _| alice.adaptor.as_mut().unwrap()[1] ^= 1,
        ];
        let v1a: [Change; 2] = [
            |alice, _| alice.lock_key[0] ^= 1,
            |_, bob| bob.lock_key[0] ^= 1,
        ];
        let v1b: [Change; 7] = [
            |alice, _| alice.bitcoin_key[0] ^= 1,
            |_, bob| bob.bitcoin_key[0] ^= 1,
            |alice, _| alice.bitcoin_output_key.as_mut().unwrap()[0] ^= 1,
            |_, bob| bob.bitcoin_output_key.as_mut().unwrap()[0] ^= 1,
            |alice, _| alice.bitcoin_network = BitcoinNetwork::Signet,
            |_, bob| bob.bitcoin_network = BitcoinNetwork::Signet,
            // Cards that agree with each other still have to match the terms.
            |alice, bob| {
                alice.bitcoin_network = BitcoinNetwork::Signet;
                bob.bitcoin_network = BitcoinNetwork::Signet;
            },
        ];
        for (profile, changes) in [("v1a", &v1a[..]), ("v1b", &v1b[..])] {
            let base = fresh_directory("offer");
            let path = |name: &str| base.join(name).to_string_lossy().into_owned();
            let (alice_dir, bob_dir) = (path("alice"), path("bob"));
            for (dir, role, seed, key) in [
                (&alice_dir, "alice", "44", KEY),
                (&bob_dir, "bob", "55", OTHER_KEY),
            ] {
                let seed = private_file(&base.join(format!("{role}.seed")), &seed.repeat(32));
                typed(
                    "keygen",
                    &[
                        "--dir",
                        dir,
                        "--role",
                        role,
                        "--account-seed-file",
                        &seed,
                        "--bitcoin-address",
                        &regtest_p2tr(&key),
                    ],
                )
                .unwrap();
            }
            let card = |dir: &str| Keystore::open(Path::new(dir)).unwrap().card();
            let (alice, bob) = (card(&alice_dir), card(&bob_dir));
            for (name, card) in [("alice.card", &alice), ("bob.card", &bob)] {
                fs::write(base.join(name), serde_json::to_vec(card).unwrap()).unwrap();
            }
            fs::write(base.join("terms.json"), terms_file(profile)).unwrap();
            let terms = path("terms.json");
            let offer_from = |dir: &str, peer: &str| {
                typed(
                    "offer",
                    &["--dir", dir, "--peer", &path(peer), "--terms", &terms],
                )
            };
            for (dir, peer) in [(&bob_dir, "alice.card"), (&alice_dir, "alice.card")] {
                let refused = offer_from(dir, peer).unwrap_err();
                assert!(
                    refused.contains("has to be Alice's, and --peer Bob's card"),
                    "{refused}"
                );
            }
            offer_from(&alice_dir, "bob.card").unwrap();
            let journal = SessionJournal::open(Path::new(&alice_dir)).unwrap();
            let terms = journal.session().terms();
            // A session can be read while another process holds it.
            typed("status", &["--dir", &alice_dir]).unwrap();
            assert!(names_cards(&terms, &alice, &bob), "{profile}");
            // Of what reaches his port, nothing else counts as an Offer.
            let keys = Keystore::open(Path::new(&alice_dir)).unwrap();
            let seal = |body| Envelope::seal(keys.identity(), &terms, Role::Alice, 0, body);
            let agreement = Box::new(terms.clone());
            let offered = seal(Body::Offer { agreement }).unwrap();
            let mut cards = (alice.clone(), bob.clone());
            assert_eq!(offers_to(&offered, &cards), Ok(()));
            let refused = Err(EnvelopeError::Offer);
            assert_eq!(offers_to(&seal(Body::Accept {}).unwrap(), &cards), refused);
            cards.1.account[19] ^= 1;
            assert_eq!(offers_to(&offered, &cards), refused);
            for (index, change) in common.iter().chain(changes).enumerate() {
                let (mut alice, mut bob) = (alice.clone(), bob.clone());
                change(&mut alice, &mut bob);
                assert!(
                    !names_cards(&terms, &alice, &bob),
                    "{profile} change {index}"
                );
            }
            fs::remove_dir_all(&base).unwrap();
        }
    }

    /// Each party's address must be one on the network the terms name. On
    /// signet, the terms also leave two hours for its clock.
    #[test]
    fn an_offer_needs_addresses_on_the_network_of_its_terms() {
        use Network::{Regtest, Signet};

        let base = fresh_directory("network");
        let write = |name: &str, value: &serde_json::Value| {
            let path = base.join(name);
            fs::write(&path, value.to_string()).unwrap();
            path.to_string_lossy().into_owned()
        };
        let regtest_terms: serde_json::Value = serde_json::from_str(&terms_file("v1b")).unwrap();
        let mut signet_terms = regtest_terms.clone();
        signet_terms["bitcoin"]["network"] = "signet".into();
        let early = write("early.json", &signet_terms);
        let locktime = signet_terms["bitcoin"]["locktime"].as_u64().unwrap();
        signet_terms["bitcoin"]["locktime"] = (locktime + 7_200).into();
        let regtest = write("regtest.json", &regtest_terms);
        let signet = write("signet.json", &signet_terms);

        let key = |name: &str, role: &str, network: Network| {
            let dir = base.join(name).to_string_lossy().into_owned();
            let seed = if role == "alice" { "44" } else { "55" };
            let seed = private_file(&base.join(format!("{name}.seed")), &seed.repeat(32));
            typed(
                "keygen",
                &[
                    "--dir",
                    &dir,
                    "--role",
                    role,
                    "--account-seed-file",
                    &seed,
                    "--bitcoin-address",
                    &p2tr(network),
                ],
            )
            .unwrap();
            let card = Keystore::open(Path::new(&dir)).unwrap().card();
            let card = write(
                &format!("{name}.card"),
                &serde_json::to_value(card).unwrap(),
            );
            (dir, card)
        };
        let (_, bob_regtest) = key("bob-regtest", "bob", Regtest);
        let (_, bob_signet) = key("bob-signet", "bob", Signet);
        let (alice_regtest, _) = key("alice-regtest", "alice", Regtest);
        let (alice_signet, _) = key("alice-signet", "alice", Signet);
        let offer = |dir: &str, peer: &str, terms: &str| {
            typed("offer", &["--dir", dir, "--peer", peer, "--terms", terms])
        };

        for (dir, peer, terms, refusal) in [
            (
                &alice_signet,
                &bob_regtest,
                &signet,
                "Bob's card names a regtest address, but the terms are for signet",
            ),
            (
                &alice_regtest,
                &bob_signet,
                &signet,
                "Alice's card names a regtest address, but the terms are for signet",
            ),
            (
                &alice_regtest,
                &bob_signet,
                &regtest,
                "Bob's card names a signet address, but the terms are for regtest",
            ),
        ] {
            assert_eq!(offer(dir, peer, terms).unwrap_err(), refusal);
        }
        let refused = offer(&alice_signet, &bob_signet, &early).unwrap_err();
        assert!(
            refused.starts_with("agreement: the expiries leave Bob too little time"),
            "{refused}"
        );

        offer(&alice_signet, &bob_signet, &signet).unwrap();
        let journal = SessionJournal::open(Path::new(&alice_signet)).unwrap();
        // Nobody else takes it meanwhile, and `reclaim` says who has it.
        let busy = journal_if_any(Path::new(&alice_signet)).err().unwrap();
        assert!(
            busy.starts_with("another process holds this session"),
            "{busy}"
        );
        let Terms::V1b(agreement) = journal.session().terms() else {
            panic!("a v1b offer");
        };
        assert_eq!(agreement.bitcoin.network, BitcoinNetwork::Signet);
        offer(&alice_regtest, &bob_regtest, &regtest).unwrap();
        fs::remove_dir_all(&base).unwrap();
    }

    /// Both parties' cards, from keys of their own.
    fn cards() -> (Card, Card) {
        let base = fresh_directory("cards");
        let card = |role: Role, key: [u8; 32]| {
            let directory = base.join(format!("{role:?}"));
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&directory)
                .unwrap();
            let network = BitcoinNetwork::Regtest;
            let output = Some(BitcoinOutput { network, key });
            Keystore::generate(&directory, role, &[role as u8 + 1; 32], output)
                .unwrap()
                .card()
        };
        let cards = (card(Role::Alice, KEY), card(Role::Bob, OTHER_KEY));
        fs::remove_dir_all(&base).unwrap();
        cards
    }

    /// What each party reads once a session has begun.
    #[test]
    fn an_agreement_is_told_in_words() {
        let now = unix_now();
        for (profile, role, deal, begin, back) in [
            (
                "v1a",
                Role::Alice,
                "You give 2 ZNN. You get 30 QSR.",
                130,
                430,
            ),
            (
                "v1a",
                Role::Bob,
                "You give 30 QSR. You get 2 ZNN.",
                130,
                310,
            ),
            (
                "v1b",
                Role::Alice,
                "You give 0.0015 BTC and the fee of the funding. You get 25 QSR.",
                140,
                420,
            ),
            (
                "v1b",
                Role::Bob,
                "You give 25 QSR. You get 0.00149 BTC, which is less the fee of 1000 sat.",
                140,
                310,
            ),
        ] {
            let mut file: serde_json::Value = serde_json::from_str(&terms_file(profile)).unwrap();
            for (leg, time, after) in [
                ("short", "expiry", 300),
                ("nom", "expiry", 300),
                ("long", "expiry", 420),
                ("bitcoin", "locktime", 420),
            ] {
                if let Some(leg) = file.get_mut(leg) {
                    leg[time] = (now + after).into();
                }
            }
            let terms = agreed(file, BitcoinNetwork::Regtest).unwrap();
            let digest = hex(&terms.digest());
            // The number that `status` tells is in the file that the party keeps.
            let mut kept: serde_json::Value = serde_json::from_str(&in_full(&terms)).unwrap();
            let number = kept.as_object_mut().unwrap().remove("agreement");
            assert_eq!(number, Some(digest.clone().into()));
            assert_eq!(kept, serde_json::to_value(&terms).unwrap());
            // A copy found later tells the same swap.
            let account = address_text(&terms.party(role).account);
            assert_eq!(
                words::recalled(&terms, role),
                format!("This is agreement {digest}, of your account {account}. {deal}")
            );
            // The files of an offer have its sums, and not its number.
            let described = words::described(&terms, role);
            assert!(!described.contains(&digest), "{described}");
            assert!(described.contains(&account), "{described}");
            for sum in deal.trim_end_matches('.').split(". You get ") {
                let sum = sum.trim_start_matches("You give ");
                assert!(described.contains(sum), "{sum}: {described}");
            }
            let session = Session::new(role, terms).unwrap();
            let words = words::begun(&session, now);
            let lines: Vec<&str> = words.lines().collect();
            assert_eq!(lines[0], deal);
            let at = |seconds: i64| utc(now + seconds);
            assert!(lines[1].contains(&format!("from {} ", at(back))), "{words}");
            assert!(lines[2].contains(&digest), "{words}");
            assert!(lines[2].contains(&account), "{words}");
            assert!(
                lines[5].contains(&format!("before {} ", at(begin))),
                "{words}"
            );
        }
    }

    /// The agreement on the terms in `file`, if it is a valid one.
    fn agreed(file: serde_json::Value, network: BitcoinNetwork) -> Result<Terms, Failure> {
        let (mut alice, mut bob) = cards();
        (alice.bitcoin_network, bob.bitcoin_network) = (network, network);
        let file = serde_json::from_value(file).map_err(|error| fail("terms", error))?;
        let terms = agree(file, &alice, &bob, [5; 32])?;
        match terms.validate_new() {
            Ok(()) => Ok(terms),
            Err(broken) => Err(broken.to_string()),
        }
    }

    /// For the same deal and pace, Alice's terms are valid, and Bob's limits
    /// admit them until she has to fund. They admit no more than the deal.
    #[test]
    fn both_parties_files_fit_together() {
        use BitcoinNetwork::{Regtest, Signet};

        let now = 1_800_000_000;
        let nom = (69, [0xab; 32]);
        let token = |amount| Sum::Token(ptlc_swap_engine::nom::QSR, amount);
        for network in [Regtest, Signet] {
            for (start, confirm, btc_confirm, depth) in [
                (1, 20, 1, (1, 2)),
                (130, 40, 30, (1, 2)),
                (600, 90, 21_600, (6, 6)),
                (3_600, 1_800, 90, (12, 1)),
            ] {
                let pace = Pace {
                    start,
                    confirm,
                    btc_confirm,
                    depth,
                };
                let bitcoin = Some((network, [0xcd; 32]));
                for give in [
                    Sum::Token(ptlc_swap_engine::nom::ZNN, 200_000_000),
                    Sum::Bitcoin(150_000),
                ] {
                    let context = format!("{network:?} {pace:?} {give:?}");
                    let file = deal::terms((give, token(30)), pace, 1_000, nom, bitcoin, now);
                    let terms = agreed(file.unwrap(), network)
                        .unwrap_or_else(|error| panic!("{context}: {error}"));
                    let limits = |give, get, pace| -> Expectation {
                        let limits = deal::limits((give, get), pace, 1_000).unwrap();
                        serde_json::from_value(limits).unwrap()
                    };
                    let bob = limits(token(30), give, pace);
                    let start = i64::try_from(start).unwrap();
                    for at in [now, now + start - 1, now + start] {
                        assert_eq!(bob.check(&terms, at), Ok(()), "{context}");
                    }
                    assert!(bob.check(&terms, now - 1).is_err(), "{context}");
                    assert!(bob.check(&terms, now + 50_000).is_err(), "{context}");
                    // A Bob who has locked is bound by the rest of his limits.
                    for at in [now, now + 50_000] {
                        assert_eq!(takes(&bob, &terms, at, true), Ok(()), "{context}");
                    }
                    let less = limits(token(29), give, pace);
                    assert!(takes(&less, &terms, now + 50_000, true).is_err());

                    // He pays less, gets more, or needs longer for each step.
                    let more = match give {
                        Sum::Token(token, amount) => Sum::Token(token, amount + 1),
                        Sum::Bitcoin(amount) => Sum::Bitcoin(amount + 1),
                    };
                    let slower = Pace {
                        confirm: 2 * confirm + 100,
                        ..pace
                    };
                    for limits in [
                        limits(token(29), give, pace),
                        limits(token(30), more, pace),
                        limits(token(30), give, slower),
                    ] {
                        assert!(limits.check(&terms, now).is_err(), "{context}");
                    }
                    // A fee that every node relays is enough, whatever Bob
                    // would pay himself. He pays none that is higher.
                    if let Sum::Bitcoin(_) = give {
                        for (fee_sat, admitted) in [(161, true), (160, false), (1_001, false)] {
                            let file =
                                deal::terms((give, token(30)), pace, fee_sat, nom, bitcoin, now);
                            let terms = agreed(file.unwrap(), network).unwrap();
                            assert_eq!(bob.check(&terms, now).is_ok(), admitted, "{context}");
                        }
                        // Not even if Alice makes up for it.
                        let more = Sum::Bitcoin(150_001);
                        let file = deal::terms((more, token(30)), pace, 1_001, nom, bitcoin, now);
                        let terms = agreed(file.unwrap(), network).unwrap();
                        assert!(bob.check(&terms, now).is_err(), "{context}");
                    }
                    // Alice has as long as she was given.
                    let deadline = match &terms {
                        Terms::V1a(agreement) => agreement.alice_fund_deadline(),
                        Terms::V1b(agreement) => agreement.alice_fund_deadline(),
                    };
                    assert_eq!(deadline, now + start, "{context}");
                }
            }
        }
    }

    /// For how long funds can be locked, as the guide tells it.
    #[test]
    fn the_guide_s_times_are_right() {
        let guide = include_str!("../../../docs/DEVNET_SWAP.md");
        let now = 1_800_000_000;
        let seconds = |text: &str| -> i64 {
            let words: Vec<&str> = text.split_whitespace().collect();
            let each = words.chunks(2).map(|pair| {
                let number: i64 = pair[0].parse().unwrap();
                number * if pair[1] == "h" { 3_600 } else { 60 }
            });
            each.sum()
        };
        let mut rows = 0;
        let table = guide.split("| Bob's, at most |").nth(1).unwrap();
        for row in table.lines().skip(2).take_while(|row| row.starts_with('|')) {
            let cells: Vec<&str> = row.trim_matches('|').split('|').map(str::trim).collect();
            let network = match cells[0] {
                text if text.contains("on regtest") => Some(BitcoinNetwork::Regtest),
                text if text.contains("on signet") => Some(BitcoinNetwork::Signet),
                _ => None,
            };
            let (give, get) = match network {
                Some(_) => ("0.002 BTC", "25 QSR"),
                None => ("2 ZNN", "30 QSR"),
            };
            let mut words = vec!["--give", give, "--get", get];
            if let Some((_, confirm)) = cells[0].split_once("`--confirm ") {
                words.extend(["--confirm", confirm.trim_end_matches('`')]);
            }
            let (sums, pace, fee) = deal(&options(&words), network).unwrap();
            let bitcoin = network.map(|network| (network, [8; 32]));
            let file = deal::terms(sums, pace, fee, (69, [7; 32]), bitcoin, now).unwrap();
            let terms = agreed(file, network.unwrap_or(BitcoinNetwork::Regtest)).unwrap();
            let (bob, alice) = match &terms {
                Terms::V1a(swap) => (
                    swap.reclaim_from(LegId::Short),
                    swap.reclaim_from(LegId::Long),
                ),
                Terms::V1b(swap) => (swap.reclaim_from(), i64::from(swap.bitcoin.locktime)),
            };
            for (told, is) in [(cells[1], bob - now), (cells[2], alice - now)] {
                assert!((seconds(told) - is).abs() < 60, "{row}: {is} s");
            }
            rows += 1;
        }
        assert_eq!(rows, 6);
    }

    /// A Bob who has locked and then lost all but his keys takes the same Offer
    /// again, also once it is too late to lock. Nobody else does then.
    #[test]
    fn a_bob_who_has_locked_takes_the_offer_again() {
        let base = fresh_directory("again");
        let text = |name: &str| base.join(name).to_str().unwrap().to_owned();
        let keys = [("alice", Role::Alice, 1), ("bob", Role::Bob, 2)].map(|(name, role, seed)| {
            let directory = base.join(name);
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&directory)
                .unwrap();
            Keystore::generate(&directory, role, &[seed; 32], None).unwrap()
        });
        let [alice, bob] = &keys;
        fs::write(
            text("alice.card"),
            serde_json::to_vec(&alice.card()).unwrap(),
        )
        .unwrap();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(base.join("mail"))
            .unwrap();
        let sums = (
            Sum::Token(ptlc_swap_engine::nom::QSR, 3_000_000_000),
            Sum::Token(ptlc_swap_engine::nom::ZNN, 200_000_000),
        );
        let (_, pace, fee) = deal(&options(&["--give", "30 QSR", "--get", "2 ZNN"]), None).unwrap();
        let limits = deal::limits(sums, pace, fee).unwrap();
        fs::write(text("limits"), limits.to_string()).unwrap();
        // His time to lock was over seventy seconds ago.
        let mut file: serde_json::Value = serde_json::from_str(&terms_file("v1a")).unwrap();
        file["short"]["expiry"] = (unix_now() + 60).into();
        file["long"]["expiry"] = (unix_now() + 180).into();
        let file = serde_json::from_value(file).unwrap();
        let terms = agree(file, &alice.card(), &bob.card(), [5; 32]).unwrap();
        let body = Body::Offer {
            agreement: Box::new(terms.clone()),
        };
        let offer = Envelope::seal(alice.identity(), &terms, Role::Alice, 0, body).unwrap();
        let mut mail = Mailbox::open(&base.join("mail"), Role::Alice).unwrap();
        mail.send(&offer).unwrap();

        let (dir, card, limits, mail) = (
            text("bob"),
            text("alice.card"),
            text("limits"),
            text("mail"),
        );
        let words = [
            &["--dir", &dir, "--peer", &card, "--expect", &limits][..],
            &["--mailbox", &mail],
        ]
        .concat();
        let late = typed("accept", &words).unwrap_err();
        assert!(late.contains("already passed. If you had locked"), "{late}");
        // `adopt` takes it, and asks the node for his lock before it writes.
        let taken = offered(&options(&words), bob, true).unwrap();
        assert_eq!(taken, terms);
        let node = ["--rpc", "http://127.0.0.1:1", "--wait", "0"];
        let no_node = typed("adopt", &[&words[..], &node].concat()).unwrap_err();
        assert!(no_node.contains("connection failed"), "{no_node}");
        assert!(!base.join("bob").join(SessionJournal::NAME).exists());
        // Without the files, it says what it needs.
        let alone = typed("adopt", &[&["--dir", &dir][..], &node].concat()).unwrap_err();
        assert!(alone.contains("--peer, --expect, and --mailbox"), "{alone}");
        fs::remove_dir_all(&base).unwrap();
    }

    /// The files that the reference shows are read as they stand there, apart
    /// from the hashes that it leaves open.
    #[test]
    fn the_reference_s_files_are_valid() {
        let guide = include_str!("../../../docs/COMMAND_REFERENCE.md");
        let (mut terms, mut limits) = (Vec::new(), Vec::new());
        for block in guide.split("```json\n").skip(1) {
            let block = block.split("```").next().unwrap();
            let hash = "ab".repeat(32);
            let block = block
                .replace("<genesis momentum hash>", &hash)
                .replace("<getblockhash 0>", &hash);
            let file: serde_json::Value = serde_json::from_str(&block).unwrap();
            if file.get("timing").is_some() {
                terms.push(agreed(file, BitcoinNetwork::Regtest).unwrap());
            } else {
                limits.push(serde_json::from_value::<Expectation>(file).unwrap());
            }
        }
        assert_eq!((terms.len(), limits.len()), (2, 1));
        let Terms::V1a(agreement) = &terms[0] else {
            panic!("the first terms are for v1a");
        };
        let now = agreement.alice_fund_deadline() - 100;
        assert_eq!(limits[0].check(&terms[0], now), Ok(()));
    }

    /// A refusal says in words what is wrong, with the names that the
    /// person who wrote the terms knows.
    #[test]
    fn a_refusal_says_what_is_wrong() {
        let base = fresh_directory("words");
        let path = |name: &str| base.join(name).to_string_lossy().into_owned();
        let (alice, bob) = (path("alice"), path("bob"));
        for (dir, role, seed, key) in [(&alice, "alice", "44", KEY), (&bob, "bob", "55", OTHER_KEY)]
        {
            let seed = private_file(&base.join(format!("{role}.seed")), &seed.repeat(32));
            typed(
                "keygen",
                &[
                    "--dir",
                    dir,
                    "--role",
                    role,
                    "--account-seed-file",
                    &seed,
                    "--bitcoin-address",
                    &regtest_p2tr(&key),
                ],
            )
            .unwrap();
        }
        let card = Keystore::open(Path::new(&bob)).unwrap().card();
        fs::write(path("bob.card"), serde_json::to_vec(&card).unwrap()).unwrap();
        let offered = |profile: &str, change: &dyn Fn(&mut serde_json::Value)| {
            let mut terms = serde_json::from_str(&terms_file(profile)).unwrap();
            change(&mut terms);
            fs::write(path("terms.json"), terms.to_string()).unwrap();
            typed(
                "offer",
                &[
                    "--dir",
                    &alice,
                    "--peer",
                    &path("bob.card"),
                    "--terms",
                    &path("terms.json"),
                ],
            )
        };
        type Change = fn(&mut serde_json::Value);
        let cases: [(&str, Change, &str); 7] = [
            (
                "v1a",
                |t| t["short"]["amount"] = "0".into(),
                "an amount is zero",
            ),
            (
                "v1a",
                |t| t["confirmations"] = 0.into(),
                "`confirmations` has to be from 1 to 1000",
            ),
            (
                "v1a",
                |t| t["long"]["expiry"] = t["short"]["expiry"].clone(),
                "the expiries leave Bob too little time to answer",
            ),
            (
                "v1a",
                |t| t["timing"]["alice_window"] = 50.into(),
                "`alice_window` has to be longer than `confirm + skew`",
            ),
            (
                "v1b",
                |t| t["bitcoin"]["fee_sat"] = 0.into(),
                "`fee_sat` more than zero",
            ),
            (
                "v1b",
                |t| t["bitcoin"]["amount_sat"] = 1_329.into(),
                "at least 330 sat",
            ),
            (
                "v1b",
                |t| t["timing"]["btc_confirm"] = 0.into(),
                "`confirm` and `btc_confirm` cannot be zero",
            ),
        ];
        for (profile, change, words) in cases {
            let refused = offered(profile, &change).unwrap_err();
            assert!(refused.starts_with("agreement: "), "{refused}");
            assert!(refused.contains(words), "{refused}");
        }

        let missing = typed("status", &["--dir", &alice]).unwrap_err();
        assert!(
            missing.starts_with(&format!("no swap has begun in {alice}: ")),
            "{missing}"
        );
        let missing = typed("status", &["--dir", &path("nowhere")]).unwrap_err();
        assert!(!missing.contains("no swap has begun"), "{missing}");
        // Terms are for a while only.
        let late = offered("v1b", &|t| {
            t["nom"]["expiry"] = (unix_now() + 160).into();
            t["bitcoin"]["locktime"] = (unix_now() + 280).into();
        });
        assert!(late.unwrap_err().contains("make new ones with `terms`"));
        offered("v1b", &|_| ()).unwrap();
        // The session needs a Bitcoin node, and one process at a time.
        let mail = path("mail");
        fs::DirBuilder::new().mode(0o700).create(&mail).unwrap();
        let running = [
            "--dir",
            &alice,
            "--rpc",
            "http://127.0.0.1:9",
            "--mailbox",
            &mail,
        ];
        assert_eq!(
            typed("run", &running).unwrap_err(),
            "a v1b session also needs --bitcoin-rpc and --bitcoin-cookie"
        );
        // The other party's card, and the keys to go with it.
        let mixed = typed(
            "accept",
            &[
                "--dir",
                &alice,
                "--peer",
                &path("bob.card"),
                "--expect",
                &path("no.limits"),
                "--mailbox",
                &mail,
            ],
        );
        let refused = mixed.unwrap_err();
        assert!(refused.starts_with("only Bob does this"), "{refused}");
        // Alice would find out about her wallet only when she has to lock.
        let cookie = path("cookie");
        let bitcoin = [
            "--bitcoin-rpc",
            "http://127.0.0.1:9",
            "--bitcoin-cookie",
            &cookie,
        ];
        let refused = typed("run", &[&running[..], &bitcoin].concat()).unwrap_err();
        assert!(refused.contains("--bitcoin-wallet"), "{refused}");
        // Nor does it start once the bitcoin has gone elsewhere by hand, from here or from
        // a copy that is made after that. One that nobody can read is a mark too.
        let (mark, copy) = (Path::new(&alice).join(elsewhere::MARK), path("copy"));
        elsewhere::mark(Path::new(&alice), "bcrt1pnew").unwrap();
        typed("status", &["--dir", &alice]).unwrap();
        typed("backup", &["--dir", &alice, "--to", &copy]).unwrap();
        for dir in [&alice, &copy] {
            let never = typed("run", &[&["--dir", dir], &running[2..]].concat()).unwrap_err();
            assert!(never.contains("has gone to bcrt1pnew"), "{never}");
        }
        fs::remove_file(&mark).unwrap();
        fs::create_dir(&mark).unwrap();
        let never = typed("run", &running).unwrap_err();
        assert!(never.contains("has gone to another address"), "{never}");
        fs::remove_dir(&mark).unwrap();
        assert_eq!(elsewhere::marked(Path::new(&alice)), None);
        let _held = SessionJournal::open(Path::new(&alice)).unwrap();
        assert_eq!(
            typed("run", &running).unwrap_err(),
            "another process holds this session. If that is `run`, leave it: `status` shows where \
             it is. Stop it only if you have to do something by hand"
        );
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_token_is_exactly_twenty_hex_digits() {
        let terms = |token: &str| LegTerms {
            token: token.to_owned(),
            amount: "1".to_owned(),
            expiry: 1,
        };
        let znn = [0x14, 0xe6, 0x63, 0x18, 0xc6, 0x31, 0x8c, 0x63, 0x18, 0xc6];
        assert_eq!(
            leg(&terms("14e66318c6318c6318c6"), KEY).map(|leg| leg.token),
            Ok(znn)
        );
        for token in [
            "14e66318c6318c6318c600",
            "14e66318c6318c6318c",
            "14e66318c6318c6318cg",
            "",
        ] {
            assert!(leg(&terms(token), KEY).is_err(), "{token}");
        }
    }

    /// Whether these options give Bob a transport.
    fn over(words: &[&str]) -> Result<(), Failure> {
        let line = Line {
            own: ed25519_dalek::SigningKey::from_bytes(&[2; 32]),
            peer: [1; 32],
        };
        transport(&options(words), Role::Bob, line).map(|_| ())
    }

    /// One address is enough for TCP, whoever has it, and there may be two.
    #[test]
    fn one_party_that_can_be_reached_is_enough() {
        let (listen, peer) = (
            ["--listen", "127.0.0.1:0"],
            ["--peer-address", "127.0.0.1:9"],
        );
        assert_eq!(over(&listen), Ok(()));
        assert_eq!(over(&peer), Ok(()));
        assert_eq!(over(&[listen, peer].concat()), Ok(()));
        let without = "give --mailbox, --listen, --peer-address, or the last two";
        assert_eq!(over(&[]), Err(without.into()));
        let taken = TcpListener::bind("127.0.0.1:0").unwrap();
        let taken = taken.local_addr().unwrap().to_string();
        assert!(over(&["--listen", &taken]).is_err_and(|error| error.starts_with("listen: ")));
    }

    /// The TCP allow list takes the peer's own addresses only: no connection
    /// comes from an unspecified or a multicast address.
    #[test]
    fn the_allow_list_takes_only_a_peer_s_own_addresses() {
        let with = |list: &str| over(&["--listen", "127.0.0.1:0", "--accept-from", list]);
        assert_eq!(with("127.0.0.1, ::1"), Ok(()));
        for list in [
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "ff02::1",
            "127.0.0.1,0.0.0.0",
            "not an address",
        ] {
            assert!(with(list).is_err(), "{list}");
        }
    }
}
