//! The swap runtime: one role's loop over its session, its NoM node and its
//! peer transport.
//!
//! Each round journals a tick, then carries out what the session requests
//! until it requests nothing new:
//!
//! - **Messages.** Drafts are built and signed here, journaled as `Sent`, and
//!   then delivered. After a restart every journaled message is delivered
//!   again.
//! - **Chain sends.** A send is built on the account frontier, paid with
//!   fused plasma, signed, journaled as `Prepared` with its exact wire bytes,
//!   and then published. While the session still requests it, those bytes are
//!   published again as long as the node holds the block. A second block for
//!   one intent is signed only in place of one that the node does not hold,
//!   because it refused it or a reorganization dropped it, or of one that
//!   waits in its pool and pays too little.
//!   The runtime prepares a new block only when the node holds every
//!   requested send it prepared earlier, confirmed or in its pool, so blocks
//!   keep their heights.
//! - **Observation.** Entries, confirmations, peer messages and the
//!   recipient's Unlock sends are read and fed to the session as events.
//!
//! Each round also receives the PTLC contract's payouts and refunds to the
//! account. It refuses NoM mainnet, chain identifier 1, and a node on
//! another chain or genesis than the agreement names, which for Bitcoin can
//! only be regtest or signet. It also refuses a block that would need more
//! proof of work than [`pow::MAX_DIFFICULTY`], unless it is for an Unlock
//! whose `t` is out or pays only a little more than the block it replaces.
//!
//! A block that the account's fused plasma cannot pay for carries proof of
//! work instead. The search runs on every core before the block is journaled.
//! The journal records the `Prepared` event at the round's time plus the time
//! the search took, so the session refuses a block that is ready only after
//! its deadline.

pub mod adopt;
pub mod bump;
pub mod devnet;
pub mod funding;
pub mod holdings;
pub mod keystore;
pub mod mailbox;
mod nodes;
mod older;
mod outbid;
pub mod reclaim;
mod relay;
mod removal;
mod seek;
pub mod spread;
pub mod tcp;
mod time;
mod trial;

use std::{
    cell::Cell,
    collections::HashMap,
    fmt,
    num::NonZeroUsize,
    path::Path,
    thread,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};

use serde_json::Value;

use crate::{
    btc::{BitcoinClient, BitcoinRpcError, BlockHeader, ChainInfo, FeeLimit},
    http::HttpError,
    nom::{
        Address, Hash, PTLC_CONTRACT, ZNN,
        abi::{self, AbiError, PointType},
        amount_from_u128,
        block::{
            BlockError, CONTRACT_RECEIVE, Position, SignedBlock, Template, USER_RECEIVE, USER_SEND,
        },
        client::{Confirmation, MomentumHead, NomClient, NomError, ObservedBlock, PlasmaQuote},
        plasma::{self, Payment},
        pow,
    },
    peer::envelope::{Envelope, EnvelopeError},
    rpc::{as_amount, as_bech32, decode64},
    session::{
        Action, Draft, EntryView, Event, Fault, Intent, LegEnd, LegId, OutputSpend, Publish, Role,
        Session, Summary, Watch, Witness,
        agreement::Terms,
        journal::{JournalError, PreparedSend, SessionJournal},
        lock::lock,
        message::Body,
        v1a::{self, SignError},
        v1b::{self, BitcoinError},
    },
};
use keystore::{BitcoinOutput, Keystore};
use mailbox::Transport;
pub(crate) use nodes::check_nodes;
use nodes::{Head, Nodes};
use outbid::Hurry;
use removal::ContractChain as _;

/// The first four bytes of the PTLC contract's Unlock call data.
/// Blocks read per request when looking for Unlock sends.
pub(crate) const SCAN_PAGE: u64 = 64;
/// Refusals of a journaled NoM block, in as many rounds, before the runtime
/// replaces it.
const REPLACE_AFTER: u32 = 3;
/// How many of an account's own blocks still in the pool are read back from
/// its frontier, looking for a receive in flight.
const POOL_DEPTH: usize = 16;

/// The longest one round searches for proof of work, over all its
/// searches. A search that does not finish starts again, from a fresh
/// random nonce, in the next round: each try succeeds with the same chance,
/// so this costs no expected time, and the round's other actions, such as
/// a Bitcoin claim, still run. A round can try an action several times,
/// once for each pass over the session's actions, so the budget is the
/// round's rather than each search's.
const WORK_BUDGET: Duration = Duration::from_secs(30);

/// How often in a row the node must not hold a block before the next one
/// replaces it, if it refused or lost `before` others in a row right before:
/// [`REPLACE_AFTER`], then twice as many each time, up to 32 times as many.
/// At a two-second poll that is about three minutes between replacements
/// at most, which keeps a send with a deadline moving, while filling the
/// journal would take days.
pub(crate) fn replace_after(before: u32) -> u32 {
    REPLACE_AFTER << before.min(5)
}

/// go-zenon's largest page of unreceived sends, and the most of them it
/// lets a caller page through (`rpc/api/ledger.go`).
const UNRECEIVED_PAGE: u32 = 50;
const UNRECEIVED_PAGES: u32 = 10_000 / UNRECEIVED_PAGE;

/// What became of one publication of journaled bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Delivery {
    /// The node took the block or already holds it.
    Accepted,
    /// The node answered and refused the block, and does not hold it.
    Refused,
    /// The node could not be reached.
    Failed,
}

/// A block of ours that is not journaled, since a second one in its place
/// changes nothing: the receive of a payout, or a [`trial`].
#[derive(Clone, Copy, Debug)]
struct Loose {
    hash: Hash,
    /// Rounds in a row in which the node did not hold it.
    misses: u32,
    /// The chain's height when the node was first seen to hold it, or when
    /// this process last signed another one to take its place.
    held_at: Option<u64>,
    /// How many blocks in a row paid only a little more than the one before.
    offers: u32,
    /// The chain's height when the node was first seen to hold it, or one whose
    /// place it took.
    first: Option<u64>,
    /// How many blocks in a row, this one included, took the place of another.
    turns: u32,
}

impl Loose {
    fn new(hash: Hash) -> Self {
        Self {
            hash,
            misses: 0,
            held_at: None,
            offers: 0,
            first: None,
            turns: 0,
        }
    }
}

/// What this process saw the node do with the block of a journaled NoM send.
#[derive(Clone, Copy, Debug)]
struct Attempt {
    intent: Intent,
    block: Hash,
    /// How many blocks in a row, this one included, this process signed and
    /// the node refused each time. Zero if this one may be out: the node
    /// took it, its answer was lost, or another process signed it.
    refused: u32,
    /// How many blocks in a row, this one included, were signed in place of
    /// a dropped one since this process last saw the node hold one.
    lost: u32,
    /// How often in a row the node did not hold it when it was to go out.
    missed: u32,
    /// The chain's height when it was first time for another one.
    missed_at: Option<u64>,
    /// The answer to its first publication was lost.
    unanswered: bool,
    /// The chain's height when the node was first seen to hold it, or when
    /// this process last looked whether to pay more for it.
    held_at: Option<u64>,
    /// How many blocks in a row that were to pay more for this send the node
    /// refused, or did not answer. This count outlives the block.
    refused_bids: u32,
    /// How many blocks in a row paid only a little more than the one before
    /// them, also those that the node refused. This count outlives the block,
    /// unless the node has dropped it.
    offers: u32,
    /// The chain's height when the node was first seen to hold a block of this
    /// send since a momentum last had one. This outlives the block.
    first: Option<u64>,
    /// How many blocks of this send took the place of another, which waited or
    /// which the node had dropped. This count outlives the block.
    turns: u32,
}

impl Attempt {
    fn new(intent: Intent, block: Hash) -> Self {
        Self {
            intent,
            block,
            refused: 0,
            lost: 0,
            missed: 0,
            missed_at: None,
            unanswered: false,
            held_at: None,
            refused_bids: 0,
            offers: 0,
            first: None,
            turns: 0,
        }
    }

    /// How often in a row the node must not have held the block before a new
    /// one replaces it.
    ///
    /// Publishing a block again that may be out can get it nowhere
    /// ([`Runtime::republish_or_replace`]), and time counts: it is replaced
    /// at once. Only a node that takes block after block and loses each has
    /// to wait, as long as one that refuses them, so that it cannot fill the
    /// journal.
    fn replace_after(&self) -> u32 {
        let before = match self.refused {
            0 => self.lost.checked_sub(1),
            refused => Some(refused - 1),
        };
        before.map_or(1, replace_after)
    }
}

#[derive(Debug)]
pub enum RuntimeError {
    Journal(JournalError),
    Chain(NomError),
    Transport(std::io::Error),
    Envelope(EnvelopeError),
    Block(BlockError),
    Abi(AbiError),
    Sign(SignError),
    /// The keystore does not hold this session's keys.
    Keys,
    /// The node is on mainnet, or on another chain or genesis than the
    /// agreement names.
    Network,
    /// Fused plasma cannot pay for the block, and the proof of work it would
    /// need exceeds `pow::MAX_DIFFICULTY`.
    Plasma,
    /// The proof of work for a block was not found within this round's
    /// budget of 30 s; the next round searches again. It is not an error of
    /// the round: [`attempt`] skips the action, and the note says so.
    Work,
    /// The session refused an event that this runtime produced.
    Fault(Fault),
    /// The Bitcoin node failed or refused a request.
    Bitcoin(BitcoinRpcError),
    /// A Bitcoin transaction could not be built, signed or reviewed.
    BitcoinTransaction(BitcoinError),
    /// The chain watch file beside the journal is not private or not
    /// well formed.
    ChainWatch,
    /// That file could not be written.
    ChainWatchFile(std::io::Error),
    /// The Bitcoin node is older than [`crate::btc::MIN_VERSION`]; its
    /// release number is given.
    BitcoinVersion(u64),
    /// The Bitcoin node has no transaction index, or one that has not caught
    /// up yet.
    BitcoinIndex,
    /// The Bitcoin node is still downloading the chain, and this party has
    /// not journaled a send yet.
    BitcoinSyncing,
    /// The NoM node may not follow the chain ([`nodes::Lag`]): its newest
    /// momentum is older than the agreement's timing allows
    /// ([`Terms::momentum_lag`]), or its last ones came too slowly.
    NomBehind,
    /// This node has not answered the checks against the agreement yet, so
    /// nothing is read from it or sent to it.
    Unchecked,
    /// This send locked funds with this session's keys, or showed `t`, and
    /// the journal does not know it ([`older`]).
    OlderCopy(String),
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Journal(error) => write!(out, "journal: {error}"),
            Self::Chain(error) => write!(out, "{error}"),
            Self::Transport(error) => write!(out, "peer transport: {error}"),
            Self::Envelope(error) => write!(out, "peer message: {error}"),
            Self::Block(error) => write!(out, "a NoM block could not be built: {error}"),
            Self::Abi(error) => write!(out, "a contract call could not be built ({error:?})"),
            Self::Sign(error) => write!(out, "a NoM signature could not be made ({error:?})"),
            Self::Keys => out.write_str("the keystore does not hold this session's keys"),
            Self::Network => out.write_str(
                "a node is on mainnet, or on another chain than the agreement names, or the \
                 session needs one that it was not given",
            ),
            Self::Plasma => {
                out.write_str("waiting for plasma: the block needs more work than the engine does")
            }
            Self::Work => out.write_str("the proof of work goes on in the next round"),
            Self::Fault(fault) => write!(out, "the session refused an event ({fault:?})"),
            Self::Bitcoin(error) => write!(out, "{error}"),
            Self::BitcoinTransaction(error) => {
                write!(out, "a Bitcoin transaction could not be built ({error:?})")
            }
            Self::ChainWatch => out.write_str(
                "the notes on the chains beside the journal are damaged, or not private to the \
                 user who runs this",
            ),
            Self::ChainWatchFile(error) => {
                write!(out, "the notes on the chains beside the journal: {error}")
            }
            Self::BitcoinVersion(version) => write!(
                out,
                "the Bitcoin node is release {version}; the runtime needs Bitcoin Core 28.0 or \
                 later"
            ),
            Self::BitcoinIndex => {
                out.write_str("the Bitcoin node has no synced transaction index (-txindex=1)")
            }
            Self::BitcoinSyncing => {
                out.write_str("the Bitcoin node is still downloading the chain")
            }
            Self::NomBehind => out.write_str(
                "the NoM node's newest momentum is too old, or its last ones came too slowly: the \
                 node is behind, has no peers or is on a branch that few pillars make, the chain \
                 stands still, or the local clock is wrong",
            ),
            Self::Unchecked => out.write_str("the node has not passed its checks yet"),
            Self::OlderCopy(send) => write!(
                out,
                "{send} was made with the keys of this session, and its journal does not know of \
                 it: this directory is an older copy, or its keys were in a swap before. It must \
                 not go on. Use the newest copy"
            ),
        }
    }
}

impl RuntimeError {
    /// A NoM or Bitcoin node error that a later round may not meet again,
    /// including a node that is not ready or has not been checked yet. It
    /// fails one action of a round, not the round: actions on the other
    /// chain, or the next ones on the same chain, still run. Each has its own
    /// deadline.
    pub fn is_transient(&self) -> bool {
        matches!(
            self,
            Self::Chain(_)
                | Self::Bitcoin(_)
                | Self::BitcoinIndex
                | Self::BitcoinSyncing
                | Self::NomBehind
                | Self::Unchecked
        )
    }

    /// An error that fails only its own action, so that the round's other
    /// actions still run: a node error, or a NoM block the account cannot
    /// pay for yet.
    pub fn fails_one_action(&self) -> bool {
        self.is_transient() || matches!(self, Self::Plasma | Self::Work)
    }

    /// The disk is full, or fails for a while. Nothing that has to be journaled
    /// first goes out then.
    pub fn is_of_the_disk(&self) -> bool {
        matches!(
            self,
            Self::Journal(JournalError::Storage(_)) | Self::ChainWatchFile(_)
        )
    }

    /// An error after which a party cannot go on even with funds at stake:
    /// its journal is damaged, full or not the newest, or a node is not one
    /// that it may use. One [of the disk](Self::is_of_the_disk) is none: what has
    /// to be journaled first waits, and the rest goes on.
    fn ends_the_run(&self) -> bool {
        match self {
            Self::Journal(_) => !self.is_of_the_disk(),
            Self::ChainWatch | Self::Network | Self::BitcoinVersion(_) | Self::OlderCopy(_) => true,
            _ => false,
        }
    }
}

/// Whether the chain's own clock lets this NoM send go out at `chain_time`,
/// the frontier momentum's timestamp. The session decides with the local
/// clock. The contract judges a send by the momentum that confirms it, which
/// is never earlier than the frontier.
/// - A Reclaim waits until the frontier reaches the entry's expiry, so the
///   contract accepts it even when the local clock runs ahead by more than
///   `skew`. The session does not send a confirmed Reclaim again, so a
///   refused one would leave the entry locked.
/// - Alice's Unlock reveals `t`, so it goes out only while the frontier is
///   still before her unlock deadline, even when the local clock runs behind.
///   This also holds for a journaled Unlock after a restart. Only one whose
///   `t` is out goes out for longer ([`chain_lets`]).
/// - A Create goes out only while the frontier is still before this role's
///   funding deadline, which the peer's own decision to fund relies on, or
///   once it has reached the entry's expiry. The contract refuses a Create
///   confirmed then and refunds it, which ends the leg (`Funded::refused`).
///   A journaled Create that the node dropped then goes out again, instead
///   of being asked for until the process stops.
pub(crate) fn chain_permits(terms: &Terms, role: Role, publish: Publish, chain_time: i64) -> bool {
    match (publish, terms) {
        (Publish::Create { leg }, Terms::V1a(agreement)) => {
            let deadline = match role {
                Role::Alice => agreement.alice_fund_deadline(),
                Role::Bob => agreement.bob_fund_deadline(),
            };
            chain_time < deadline || chain_time >= entry_expiry(terms, leg)
        }
        (Publish::Create { leg }, Terms::V1b(agreement)) => {
            chain_time < agreement.bob_fund_deadline() || chain_time >= entry_expiry(terms, leg)
        }
        (Publish::Reclaim { leg, .. }, Terms::V1a(agreement)) => {
            chain_time >= agreement.leg(leg).expiry
        }
        (Publish::Reclaim { .. }, Terms::V1b(agreement)) => chain_time >= agreement.nom.expiry,
        (Publish::Unlock { .. }, Terms::V1a(agreement)) if role == Role::Alice => {
            chain_time < agreement.alice_unlock_deadline()
        }
        (Publish::Unlock { .. }, Terms::V1b(agreement)) if role == Role::Alice => {
            chain_time < agreement.alice_unlock_deadline()
        }
        _ => true,
    }
}

/// [`chain_permits`], except that Alice's Unlock goes out until the contract
/// refuses it at the expiry once its `t` is out (`revealed`).
pub(crate) fn chain_lets(
    terms: &Terms,
    role: Role,
    revealed: bool,
    publish: Publish,
    chain_time: i64,
) -> bool {
    match publish {
        Publish::Unlock { leg, .. } if revealed => chain_time < entry_expiry(terms, leg),
        _ => chain_permits(terms, role, publish, chain_time),
    }
}

/// The amount, token and call data of the Create of `leg`.
fn create_call(terms: &Terms, leg: LegId) -> Result<ContractCall, RuntimeError> {
    let (amount, token, data) = match (terms, leg) {
        (Terms::V1a(agreement), leg) => {
            let terms = agreement.leg(leg);
            let recipient = match leg {
                LegId::Long => &agreement.bob.account,
                LegId::Short => &agreement.alice.account,
            };
            let lock = lock(agreement, leg).ok_or(RuntimeError::Keys)?;
            let data = abi::create(terms.expiry, PointType::Bip340, &lock, recipient);
            (terms.amount, terms.token, data)
        }
        (Terms::V1b(agreement), LegId::Short) => {
            let (nom, recipient) = (&agreement.nom, &agreement.alice.account);
            let point = PointType::Secp256k1Point;
            let data = abi::create(nom.expiry, point, &agreement.adaptor, recipient);
            (nom.amount, nom.token, data)
        }
        (Terms::V1b(_), LegId::Long) => return Err(RuntimeError::Keys),
    };
    Ok((
        amount_from_u128(amount),
        token,
        data.map_err(RuntimeError::Abi)?,
    ))
}

/// The leg that `role` funds.
fn own_leg(role: Role) -> LegId {
    match role {
        Role::Alice => LegId::Long,
        Role::Bob => LegId::Short,
    }
}

/// When the NoM entry of `leg` expires.
fn entry_expiry(terms: &Terms, leg: LegId) -> i64 {
    match terms {
        Terms::V1a(agreement) => agreement.leg(leg).expiry,
        Terms::V1b(agreement) => agreement.nom.expiry,
    }
}

/// From when on the funder of `leg` takes its NoM entry back, and nobody unlocks it.
fn reclaim_from(terms: &Terms, leg: LegId) -> i64 {
    match terms {
        Terms::V1a(agreement) => agreement.reclaim_from(leg),
        Terms::V1b(agreement) => agreement.reclaim_from(),
    }
}

/// Whether Alice can no longer unlock Bob's v1a entry, if the chain is at `time`. He
/// then makes the message about it in any case ([`Runtime::may_invite_unlock`]).
pub(crate) fn is_out_of_her_reach(terms: &Terms, time: i64) -> bool {
    matches!(terms, Terms::V1a(agreement) if time >= agreement.reclaim_from(LegId::Short))
}

/// The watches among `actions` on the confirmation of our own Unlock or
/// Reclaim of `leg`'s entry.
pub(crate) fn own_confirmations(actions: &[Action], leg: LegId) -> Vec<Action> {
    let ours = match leg {
        LegId::Long => [Intent::UnlockLong, Intent::ReclaimLong],
        LegId::Short => [Intent::UnlockShort, Intent::ReclaimShort],
    };
    actions
        .iter()
        .filter(|action| {
            matches!(action, Action::Watch(Watch::Confirmation { intent, .. }) if ours.contains(intent))
        })
        .copied()
        .collect()
}

/// Keep the first error of a round. One that says only that a node has not
/// been checked yet gives way to any other: the check at the round's end
/// says why.
fn keep(trouble: &mut Option<RuntimeError>, error: RuntimeError) {
    if matches!(trouble, None | Some(RuntimeError::Unchecked)) {
        *trouble = Some(error);
    }
}

/// Execute `actions` until one changes the session. An error that
/// [fails one action](RuntimeError::fails_one_action) fails only its own:
/// the others still run, and the first such error is kept in `trouble`. Once
/// the party has funds `at_stake`, so does any other that does not
/// [end the run](RuntimeError::ends_the_run). Proof of work that this round
/// did not find is no error at all: the next round searches again.
pub(crate) fn attempt(
    actions: Vec<Action>,
    at_stake: bool,
    trouble: &mut Option<RuntimeError>,
    mut execute: impl FnMut(Action) -> Result<bool, RuntimeError>,
) -> Result<bool, RuntimeError> {
    for action in actions {
        match execute(action) {
            Ok(true) => return Ok(true),
            Ok(false) | Err(RuntimeError::Work) => {}
            Err(error) if error.fails_one_action() || at_stake && !error.ends_the_run() => {
                keep(trouble, error)
            }
            Err(error) => return Err(error),
        }
    }
    Ok(false)
}

impl From<BitcoinRpcError> for RuntimeError {
    fn from(error: BitcoinRpcError) -> Self {
        Self::Bitcoin(error)
    }
}

impl From<JournalError> for RuntimeError {
    fn from(error: JournalError) -> Self {
        match error {
            JournalError::Fault(fault) => Self::Fault(fault),
            error => Self::Journal(error),
        }
    }
}

impl From<NomError> for RuntimeError {
    fn from(error: NomError) -> Self {
        Self::Chain(error)
    }
}

impl From<std::io::Error> for RuntimeError {
    fn from(error: std::io::Error) -> Self {
        Self::Transport(error)
    }
}

/// The state after one round.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Progress {
    pub summary: Summary,
    /// Contract sends to the account that still await a receive block.
    pub payouts_pending: bool,
    /// The swap is over, the peer took what this party had locked, and nobody
    /// took the peer's leg for this party.
    pub loss: bool,
}

impl Progress {
    /// The session requests nothing and every payout was received.
    pub fn finished(&self) -> bool {
        self.summary.done && !self.payouts_pending
    }
}

pub struct Runtime<T: Transport> {
    journal: SessionJournal,
    terms: Terms,
    keys: Keystore,
    nodes: Nodes,
    transport: T,
    /// Next height to read in the unlocking account's chain, once known.
    scan_from: Option<u64>,
    /// How far the PTLC contract's receives are read for an entry's unlocks.
    contract_scan: Option<ContractScan>,
    /// The Bitcoin blocks the spend search read, by funding output and
    /// block hash. A block does not change, so the search reads each once
    /// while it stays within the depth searched.
    scanned: HashMap<(bitcoin::OutPoint, bitcoin::BlockHash), ScannedBlock>,
    /// The receive of a payout, until the payout is in.
    receiving: Option<Loose>,
    /// Since when the node has not listed what waits for the account, once
    /// nothing else keeps `run` from ending.
    unlisted: Option<Instant>,
    /// Bob's search for Alice's Unlock.
    search: seek::Search,
    /// Whether blocks get from this party's node into the chain.
    way: trial::Way,
    /// The search for a lock that the journal does not know.
    look: older::Look,
    /// What the chain says of the time.
    chain_time: time::ChainTime,
    /// When this process prepared its claim or refund of bitcoin, by the local
    /// clock. The journal has the session's time, which can be far behind.
    spend_prepared: Option<i64>,
    /// More NoM nodes that get this party's blocks.
    further: Vec<spread::Further>,
    /// The wallet's change output that this run's bump children pay.
    /// Children of one spend replace one another, so at most one of them
    /// confirms; a child the node refuses does not take another address
    /// from the wallet next round.
    bump_output: Option<bitcoin::ScriptBuf>,
    /// Where the climb of the bump stands.
    climb: Option<bump::Step>,
    /// The Bitcoin node's newest headers, for the time that Bob's claim has
    /// left.
    headers: Vec<BlockHeader>,
    /// The Bitcoin node's newest block, watched for the sake of a bump.
    tip: Option<bump::TipWatch>,
    /// When this process made the runtime.
    started: Instant,
    /// When the current round began, by the monotonic clock. A round's
    /// `now` is the wall clock at that moment; a block prepared later in
    /// the round is timed from it, so that the session judges its deadline
    /// by the time the block was ready, not by when the round began.
    round_started: Instant,
    /// The newest momentum of the NoM node and what it says of its chain, as this
    /// round has read it once. Confirmations count up to there.
    newest: Cell<Option<Head>>,
    /// Up to this height, what the round has found stays where it is.
    final_to: Cell<u64>,
    /// When the party last read of that.
    told_of_slow: Option<Instant>,
    /// Tests of something else take the agreed confirmations for final.
    #[cfg(test)]
    assumes_final: bool,
    /// How long proof-of-work searches may still take in this round, and
    /// how long a round may search in all: [`WORK_BUDGET`] outside tests.
    work_left: Duration,
    work_budget: Duration,
    /// How the current block of each journaled NoM send fared.
    attempts: Vec<Attempt>,
    /// When the momentums come, once a block of this party has waited.
    pace: Option<outbid::Pace>,
    /// The least that this party's Unlock has to be able to pay before the
    /// party commits to the swap, and what it could pay when last noted.
    min_unlock_price: u64,
    noted_unlock_price: Option<outbid::UnlockPrice>,
    /// A test aid: sign the next block with too little plasma.
    underpay: bool,
    /// A test aid: intents this runtime never prepares or publishes.
    withheld: Vec<Intent>,
    notes: Vec<String>,
    /// A crash test aid: abort the process right after this journal write.
    abort_after: Option<AbortAfter>,
    /// When this process last delivered every journaled message.
    delivered_at: Option<i64>,
    /// Bob's message about his entry is journaled and waits for his nodes.
    invites_later: bool,
    /// This process has given that message to the transport.
    gave_invitation: bool,
    /// Alice has it, as far as the transport knows.
    invited: bool,
    /// Since when it has listened for the message that a Bob who has adopted his
    /// Create lacks.
    listens: Option<Instant>,
    /// Where each watched entry was first seen missing from the contract's
    /// account pool.
    removals: removal::Removals,
    /// Where deep transactions and Creates were seen, and whether a deeper
    /// reorganization showed. Kept beside the journal across restarts.
    watch: ChainWatch,
    /// Whether the last write of that failed.
    unsaved: bool,
    /// The node has taken Alice's Unlock from this process, so `t` is out. The
    /// journal may not know it yet.
    showed_t: bool,
    /// Messages that the transport has brought and that could not be journaled.
    unread: Vec<Envelope>,
    /// Events journaled by this process.
    written: usize,
    /// How this party bumps its own claim or refund while it waits
    /// unconfirmed, if it does.
    bump: Option<bump::Bump>,
}

/// When a kill harness wants the process to stop, simulating a crash between
/// a durable journal write and the action that follows it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AbortAfter {
    /// After the n-th event this process journals, counting from one.
    Records(usize),
    /// After journaling the prepared bytes of this send.
    Prepared(Intent),
    /// After journaling a message of this kind (`Body::kind`), before it is
    /// delivered.
    Message(u8),
}

/// The bytes in which a block is journaled and published.
fn wire_form(block: &SignedBlock) -> Result<Vec<u8>, RuntimeError> {
    serde_json::to_vec(&block.rpc_json()).map_err(|_| RuntimeError::Network)
}

fn short(hash: &Hash) -> String {
    crate::session::wire::hex::encode(&hash[..6])
}

/// The amount, token and call data of a send to the PTLC contract.
type ContractCall = ([u8; 32], [u8; 10], Vec<u8>);

/// The Bitcoin sends of v1b, which the NoM node does not hold.
fn on_bitcoin(intent: Intent) -> bool {
    matches!(
        intent,
        Intent::FundBitcoin | Intent::ClaimBitcoin | Intent::RefundBitcoin
    )
}

/// Whether the keystore holds this role's keys for these terms.
fn keys_match(keys: &Keystore, terms: &Terms, role: Role) -> bool {
    let party = terms.party(role);
    let adaptor_ok = match role {
        Role::Alice => keys.adaptor().as_ref() == Some(terms.adaptor()),
        Role::Bob => keys.adaptor().is_none(),
    };
    let profile_ok = match terms {
        Terms::V1a(agreement) => {
            keys.lock().verification_key().to_bytes() == agreement.leg(own_leg(role)).lock_key
        }
        Terms::V1b(agreement) => {
            let leg = &agreement.bitcoin;
            // The output key is where this party's claim or refund pays.
            let (key, output) = match role {
                Role::Alice => (leg.alice_key, leg.alice_output_key),
                Role::Bob => (leg.bob_key, leg.bob_output_key),
            };
            keys.bitcoin().verification_key().to_bytes() == key
                && keys.bitcoin_output()
                    == Some(BitcoinOutput {
                        network: leg.network,
                        key: output,
                    })
        }
    };
    keys.role() == role
        && keys.identity().verifying_key().to_bytes() == party.identity
        && keys.account().address() == party.account
        && adaptor_ok
        && profile_ok
}

impl<T: Transport> Runtime<T> {
    /// Bind the journal, keys, nodes and transport after checking that they
    /// belong together, then deliver every journaled message again. A v1b
    /// session needs a Bitcoin node on the agreement's network and genesis,
    /// with a synced transaction index (`-txindex=1`).
    ///
    /// A party that has journaled no send has nothing at stake, and waits
    /// for nodes that answer, are on the agreed chains and are ready. Once a
    /// send is journaled, its funds may be locked, and refusing to start
    /// would keep back a claim, refund or Reclaim that the other node could
    /// still take. It then starts although a node does not answer or is not
    /// ready, with a note, and [`Runtime::round`] checks that node again.
    /// [`nodes::Nodes`] gives none out before it has passed its checks,
    /// except that a Bitcoin node which lacks only its index takes a claim
    /// or refund. A signet node still downloading the chain has passed them
    /// and is used: it may only have seen no block for a day.
    ///
    /// A journaled send may also never have left this process, so that
    /// nothing is locked yet. A send that commits funds, and the message by
    /// which Bob has Alice unlock his entry, therefore wait until every node
    /// answers, the NoM node follows its chain, and no signet node is in its
    /// initial block download, journaled ones too. `now` is the local clock.
    pub fn new(
        journal: SessionJournal,
        keys: Keystore,
        client: NomClient,
        bitcoin: Option<BitcoinClient>,
        mut transport: T,
        now: i64,
    ) -> Result<Self, RuntimeError> {
        let session = journal.session();
        let role = session.role();
        let terms = session.terms();
        if !keys_match(&keys, &terms, role) {
            return Err(RuntimeError::Keys);
        }
        let expected = terms.clone();
        transport.only(Box::new(move |envelope| {
            envelope.open(&expected, role.peer()).map(|_| ())
        }));
        let mut nodes = Nodes::new(client, bitcoin);
        let mut notes = Vec::new();
        for checked in [nodes.check(&terms), nodes.synced(&terms)] {
            match checked {
                Err(error) if error.is_transient() && !journal.prepared_sends().is_empty() => {
                    notes.push(match error {
                        RuntimeError::BitcoinSyncing => "the Bitcoin node says it is still \
                                                         downloading the chain: it may not know \
                                                         the newest blocks"
                            .to_owned(),
                        error => format!("starting although a node is not ready: {error}"),
                    });
                }
                checked => checked?,
            }
        }
        // A watch file that cannot be read may have held sends. Hold them
        // again, and keep the protective sends going.
        let mut unsaved = false;
        let (watch, unreadable) = match ChainWatch::load(journal.directory()) {
            Err(RuntimeError::ChainWatch) => {
                // Keep the file aside for a look, and write the hold at
                // once, so that a restart before any new note still holds.
                let path = journal.directory().join(CHAIN_WATCH);
                let seconds = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |elapsed| elapsed.as_secs());
                let aside = path.with_extension(format!("json.unreadable-{seconds}"));
                let _ = std::fs::rename(&path, &aside);
                let watch = ChainWatch::unreadable();
                if watch.save(journal.directory()).is_err() {
                    // Without either file, the next start would hold nothing.
                    let _ = std::fs::rename(&aside, &path);
                    unsaved = true;
                }
                (watch, true)
            }
            loaded => (loaded?, false),
        };
        let way = trial::Way::new(journal.prepared_sends())?;
        let chain_time = time::ChainTime::new(journal.last_time());
        let mut runtime = Self {
            journal,
            terms,
            keys,
            nodes,
            transport,
            scan_from: None,
            contract_scan: None,
            scanned: HashMap::new(),
            round_started: clock(),
            newest: Cell::new(None),
            final_to: Cell::new(0),
            told_of_slow: None,
            #[cfg(test)]
            assumes_final: true,
            work_left: WORK_BUDGET,
            work_budget: WORK_BUDGET,
            receiving: None,
            unlisted: None,
            search: seek::Search::default(),
            way,
            look: older::Look::default(),
            chain_time,
            spend_prepared: None,
            further: Vec::new(),
            bump_output: None,
            climb: None,
            headers: Vec::new(),
            tip: None,
            started: clock(),
            attempts: Vec::new(),
            pace: None,
            min_unlock_price: 0,
            noted_unlock_price: None,
            underpay: false,
            withheld: Vec::new(),
            notes,
            abort_after: None,
            delivered_at: None,
            invites_later: false,
            gave_invitation: false,
            invited: false,
            listens: None,
            removals: removal::Removals::default(),
            watch,
            unsaved,
            showed_t: false,
            unread: Vec::new(),
            written: 0,
            bump: None,
        };
        if unreadable && let Some(reason) = runtime.watch.reorganized.clone() {
            runtime.notes.push(reason);
        }
        // A message that cannot be delivered now goes out again each minute.
        // It must not stop a restart before a Reclaim or a refund.
        runtime.invites_later = runtime.invitation().is_some();
        runtime.deliver_all("could not deliver a message", now);
        Ok(runtime)
    }

    pub fn session(&self) -> &Session {
        self.journal.session()
    }

    /// Notes about what the runtime did since the last call.
    pub fn take_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
    }

    fn role(&self) -> Role {
        self.session().role()
    }

    /// A test aid: sign the next block with at most one unit of fused plasma
    /// and proof of work of difficulty 1, so that the node refuses it and the
    /// runtime has to replace it.
    pub fn underpay_next_block(&mut self) {
        self.underpay = true;
    }

    /// A test aid: never prepare or publish `intent`, as a counterparty does
    /// that publishes it some other way, for example as a ProxyUnlock from
    /// another account.
    pub fn withhold(&mut self, intent: Intent) {
        self.withheld.push(intent);
    }

    /// Bump this party's own Bitcoin spend, Bob's claim or Alice's refund,
    /// with a child when it waits unconfirmed, as `policy` says. The Bitcoin
    /// client needs the wallet that holds the spend's output key.
    pub fn bump_spends(&mut self, policy: bump::Bump) {
        self.bump = Some(policy);
    }

    /// Abort the process at a chosen journal write, as a crash test aid. The
    /// abort skips every destructor and buffered write, like `SIGKILL`.
    pub fn abort_after(&mut self, point: AbortAfter) {
        self.abort_after = Some(point);
    }

    /// Keep what this process has noted of the chains. It must be in the file
    /// before any event that comes after it.
    fn save_the_watch(&mut self) -> Result<(), RuntimeError> {
        self.unsaved = true;
        self.watch.save(self.journal.directory())?;
        self.unsaved = false;
        Ok(())
    }

    fn record(&mut self, event: Event, now: i64) -> Result<bool, RuntimeError> {
        if self.unsaved {
            self.save_the_watch()?;
        }
        let now = self.session_time(now);
        let changed = self.journal.record(&event, now)?;
        if changed {
            self.written += 1;
            let reached = match self.abort_after {
                Some(AbortAfter::Records(count)) => self.written == count,
                Some(AbortAfter::Prepared(intent)) => {
                    matches!(event, Event::Prepared { intent: prepared, .. } if prepared == intent)
                }
                Some(AbortAfter::Message(kind)) => {
                    matches!(&event, Event::Sent { body } if body.kind() == kind)
                }
                None => false,
            };
            if reached {
                std::process::abort();
            }
        }
        Ok(changed)
    }

    /// Whether this party journaled a send, so that funds of its own may be
    /// locked.
    pub fn at_stake(&self) -> bool {
        !self.journal.prepared_sends().is_empty()
    }

    /// Whether the next round is worth trying after a round that ended with
    /// `error`. A step that cannot be built must not keep a party from the
    /// one that takes its funds back.
    pub fn goes_on_after(&self, error: &RuntimeError) -> bool {
        error.fails_one_action() || self.at_stake() && !error.ends_the_run()
    }

    /// Run one round at time `now`.
    pub fn round(&mut self, now: i64) -> Result<Progress, RuntimeError> {
        self.round_started = clock();
        self.newest.set(None);
        self.final_to.set(0);
        self.nodes.begin_round();
        self.work_left = self.work_budget;
        self.read_the_chain_s_time(now);
        // A node error, or a block without plasma, fails one action. The
        // round still tries the others and reports the first such error at
        // its end. So does a disk that is full: a claim that is journaled has to
        // go out all the same.
        let mut trouble = None;
        let begun = self.record(Event::Tick, now).and_then(|_| {
            match self.showed_t && !self.session().revealed() {
                true => self.record(Event::Revealed, now),
                false => Ok(false),
            }
        });
        match begun {
            Err(error) if self.goes_on_after(&error) => trouble = Some(error),
            begun => _ = begun?,
        }
        self.look_at_the_start(now)?;
        match self.take_a_create_back(now) {
            Err(error) if self.goes_on_after(&error) => keep(&mut trouble, error),
            back => _ = back?,
        }
        for _ in 0..32 {
            let (actions, at_stake) = (self.session().actions(), self.at_stake());
            let execute = |action| self.execute(action, now);
            if !attempt(actions, at_stake, &mut trouble, execute)? {
                break;
            }
        }
        // After the actions, since it can ask a node that does not answer.
        self.deliver_again(now);
        self.exchange(now);
        let payouts = self
            .receive_payouts(now)
            .and_then(|receiving| Ok(receiving | self.payouts_owed()?));
        let payouts_pending = match payouts {
            Ok(pending) => pending,
            // A receive whose proof of work this round did not find.
            Err(RuntimeError::Work) => true,
            Err(error) if self.goes_on_after(&error) => {
                keep(&mut trouble, error);
                true
            }
            Err(error) => return Err(error),
        };
        self.nodes.free_coins();
        let mut progress = Progress {
            summary: self.session().summary(),
            payouts_pending,
            loss: false,
        };
        progress.summary.done |= self.gives_up(now);
        // A finished session needs no node any more.
        if trouble.is_none() && progress.finished() {
            let looked = self.look_at_the_end(now);
            match looked.and_then(|()| self.lost(&progress.summary)) {
                Ok(loss) => {
                    progress.loss = loss;
                    return Ok(progress);
                }
                Err(error) if self.goes_on_after(&error) => trouble = Some(error),
                Err(error) => return Err(error),
            }
        }
        // Only now, so that a node that does not answer has held up no action
        // on the other chain.
        match self.seek_an_unlock(now) {
            Err(error) if self.goes_on_after(&error) => keep(&mut trouble, error),
            sought => sought?,
        }
        self.spread(now);
        self.note_a_slow_chain();
        match self.nodes.check(&self.terms) {
            Err(error) if error.is_transient() => match &trouble {
                None | Some(RuntimeError::Unchecked) => trouble = Some(error),
                Some(_) => self.notes.push(format!("a node is not ready: {error}")),
            },
            checked => checked?,
        }
        self.watch_tip(now);
        match trouble {
            Some(error) => Err(error),
            None => Ok(progress),
        }
    }

    /// Note the Bitcoin node's newest block for the sake of a bump. Returns
    /// the time, which a slow round has moved on from `now`.
    fn watch_tip(&mut self, now: i64) -> i64 {
        let at = later(now, self.round_started);
        if self.bump.is_some() {
            let tip = self.nodes.bitcoin_on_chain().map(BitcoinClient::tip);
            let tip = tip.ok().and_then(Result::ok);
            let up = i64::try_from(since(self.started).as_secs()).unwrap_or(i64::MAX);
            bump::TipWatch::note(&mut self.tip, tip, at, up);
        }
        at
    }

    fn execute(&mut self, action: Action, now: i64) -> Result<bool, RuntimeError> {
        match action {
            Action::Send(draft) => {
                if matches!(draft, Draft::ShortFunded { .. } | Draft::NomFunded { .. })
                    && !self.may_invite_unlock(now)
                {
                    return Ok(false);
                }
                if matches!(draft, Draft::Offer | Draft::Accept)
                    && !self.may_commit(&format!("{draft:?}"), 2)?
                {
                    return Ok(false);
                }
                let body = self.build(draft)?;
                let changed = self.record(Event::Sent { body: body.clone() }, now)?;
                let sequence = self.journal.sent().len() as u64 - 1;
                // The message is journaled and goes out again each minute.
                self.deliver_or_note(sequence, body, "could not deliver a message");
                self.notes.push(match draft {
                    Draft::LongFunded { entry_id } => {
                        format!("sent LongFunded {}", short(&entry_id))
                    }
                    Draft::ShortFunded { entry_id } => {
                        format!("sent ShortFunded {}", short(&entry_id))
                    }
                    Draft::NomFunded { entry_id } => {
                        format!("sent NomFunded {}", short(&entry_id))
                    }
                    Draft::Abort { reason } => {
                        format!("sent Abort: {reason}. The swap does not go on from here")
                    }
                    draft => format!("sent {draft:?}"),
                });
                Ok(changed)
            }
            Action::Publish(publish) => self.publish(publish, now),
            Action::Watch(Watch::Peer) => {
                let received = self.receive_messages(now)?;
                // Only after an adoption does he wait for it with funds locked.
                if !received && self.role() == Role::Bob && self.session().own_entry().is_some() {
                    self.note_the_wait(now);
                }
                Ok(received)
            }
            Action::Watch(Watch::Entry { leg, id }) => {
                // Before the entry and the blocks.
                let required = self.required(leg, now)?;
                let entry = self.nodes.nom()?.ptlc_entry(&id)?;
                // A noted Create must keep its momentum whether or not the
                // entry is still in the pool: a deeper reorganization can
                // drop the Create itself.
                self.check_momentum(&id)?;
                // `getById` reads the account-pool frontier, so an entry
                // shows before any momentum holds its Create, and goes
                // before any momentum holds the receive that removed it. An
                // entry counts as live only once its Create send has the
                // agreement's confirmations, as the peer's own sends must,
                // and as gone only once that receive has them. Until then
                // this watch reports nothing.
                if entry.is_some() {
                    self.removals.present(&id);
                    let create = self.nodes.nom()?.account_block(&id)?;
                    self.note_momentum(&id, create.as_ref())?;
                    if !deep_enough(create.as_ref(), required) {
                        return Ok(false);
                    }
                } else {
                    // Bob waits for no more than for his Create: the peer may have
                    // taken his entry, and he has to answer. Anything else ends a
                    // leg.
                    let answers = self.role() == Role::Bob
                        && leg == LegId::Short
                        && self.journal.prepared(Intent::ReclaimShort).is_none();
                    let least = match answers {
                        true => required,
                        false => self.terms.confirmations(),
                    };
                    self.newest()?;
                    if self.was_never_made(leg, &id, now)? {
                        return Ok(true);
                    }
                    let deep = self.removals.deep_enough(self.nodes.nom()?, &id, least)?;
                    // The contract's frontier was read after `getById`. If a
                    // reorganization in between brought the entry back, the
                    // frontier noted for it is forgotten.
                    if self.nodes.nom()?.ptlc_entry(&id)?.is_some() {
                        self.removals.present(&id);
                        return Ok(false);
                    }
                    match deep {
                        Some(_) if answers => {}
                        Some(taken) if self.is_final(&taken)? => {}
                        _ => return Ok(false),
                    }
                    if self.confirm_before_gone(leg, now)? {
                        return Ok(true);
                    }
                }
                if leg == LegId::Short {
                    self.search.missing = entry.is_none();
                }
                let entry = entry.as_ref().map(EntryView::from);
                self.record(Event::Entry { leg, id, entry }, now)
            }
            Action::Watch(Watch::Confirmation { intent, hash }) => {
                // A Create is a step on the way. An Unlock or a Reclaim ends a leg.
                let created = match intent {
                    Intent::CreateLong => Some(self.required(LegId::Long, now)?),
                    Intent::CreateShort => Some(self.required(LegId::Short, now)?),
                    _ => None,
                };
                self.newest()?;
                let block = self.nodes.nom()?.account_block(&hash)?;
                // Note the momentum, so that the checks before a held send,
                // and a recheck after the session, can tell whether the
                // send still has it.
                self.note_momentum(&hash, block.as_ref())?;
                if let Some(taken) = block.as_ref().and_then(|block| block.confirmation) {
                    let first = self.attempt(intent, hash).first.take();
                    self.note_wait(first, taken);
                }
                match block.and_then(|block| block.confirmation) {
                    Some(confirmation)
                        if match created {
                            Some(required) => confirmation.confirmations >= required,
                            None => self.is_final(&confirmation)?,
                        } =>
                    {
                        self.notes.push(format!("{intent:?} confirmed"));
                        self.record(
                            Event::Confirmed {
                                intent,
                                momentum_timestamp: confirmation.momentum_timestamp,
                            },
                            now,
                        )
                    }
                    // The process can stop, or lose the answer, right after
                    // the node took Alice's Unlock. See `submit`.
                    _ if intent == Intent::UnlockShort
                        && !self.session().revealed()
                        && self.holds(&hash)? =>
                    {
                        self.record(Event::Revealed, now)
                    }
                    None => match self.replaced_block(intent)? {
                        Some(earlier) => self.restore(intent, earlier, now),
                        None => Ok(false),
                    },
                    Some(_) => Ok(false),
                }
            }
            Action::Watch(Watch::Verdict { intent, hash }) => {
                // A node that is still syncing knows no Reclaim either.
                if !self.own_entry_removed(intent)? {
                    return Ok(false);
                }
                match reclaim_verdict(
                    self.nodes.nom()?.account_block(&hash)?.as_ref(),
                    &crate::nom::encode::address(&self.keys.account().address()),
                ) {
                    Some(executed) => {
                        self.notes.push(if executed {
                            format!("the contract executed {intent:?}")
                        } else {
                            format!("the contract did not execute {intent:?}")
                        });
                        self.record(Event::Verdict { intent, executed }, now)
                    }
                    None => Ok(false),
                }
            }
            Action::Watch(Watch::Lapse { leg, id, from }) => self.judge_lapse(leg, id, from, now),
            Action::Watch(Watch::Unlocks { leg, id }) => self.scan_unlocks(leg, id, now),
            Action::Watch(Watch::BitcoinTx { intent, txid }) => {
                let place = self.nodes.bitcoin()?.transaction_place(&txid)?;
                self.track_place(&format!("{intent:?}"), &txid, place.as_ref())?;
                let confirmations = place.map(|(depth, _)| depth);
                self.record(
                    Event::BitcoinTx {
                        intent,
                        confirmations,
                    },
                    now,
                )
            }
            Action::Watch(Watch::Funding { txid, vout }) => {
                let Ok(node) = self.nodes.bitcoin() else {
                    return self.unspent_without_index(txid, vout, now);
                };
                // Every answer below must describe one chain. Read the tip
                // first and again at the end, and try again next round if a
                // block arrived in between.
                let tip = node.best_block_hash()?;
                let place = node.transaction_place(&txid)?;
                self.track_place("the funding transaction", &txid, place.as_ref())?;
                let Some(confirmations) = place.map(|(depth, _)| depth) else {
                    self.restore_funding(&txid, now);
                    return Ok(false);
                };
                let node = self.nodes.bitcoin()?;
                // Only a spend in a block counts. The parties keep publishing
                // their own spend until one is final. A claim that dropped out
                // of the mempool must not read as Alice's refund.
                let spent = confirmations > 0 && node.output_spent(&txid, vout)?;
                let (spend, deep_block) = if spent {
                    let (spend, deep_block) = self.funding_spend(&tip, &txid, vout)?;
                    (Some(spend), deep_block)
                } else {
                    (None, None)
                };
                if self.nodes.bitcoin()?.best_block_hash()? != tip {
                    return Ok(false);
                }
                match (self.watch.spend.clone(), deep_block) {
                    (Some(noted), _) => self.check_block(SPEND_RELATION, &noted)?,
                    (None, Some(block)) => {
                        self.watch.spend = Some(block);
                        self.save_the_watch()?;
                    }
                    (None, None) => {}
                }
                self.record(
                    Event::Funding {
                        txid,
                        vout,
                        confirmations,
                        spent,
                        spend,
                    },
                    now,
                )
            }
            Action::Watch(Watch::BitcoinTip) => {
                let median_time = self.nodes.bitcoin_on_chain()?.chain_info()?.median_time;
                self.record(Event::BitcoinTip { median_time }, now)
            }
        }
    }

    /// The funding output while the node still builds its transaction index.
    /// That no block spends it is known without the index, and is what a
    /// party has to know: a reorganization may have dropped its claim or
    /// refund, which then has to go out again. An index can take hours.
    fn unspent_without_index(
        &mut self,
        txid: Hash,
        vout: u32,
        now: i64,
    ) -> Result<bool, RuntimeError> {
        let node = self.nodes.bitcoin_on_chain()?;
        let Some(confirmations) = node.unspent_depth(&txid, vout)? else {
            return Err(RuntimeError::Unchecked);
        };
        self.record(
            Event::Funding {
                txid,
                vout,
                confirmations,
                spent: false,
                spend: None,
            },
            now,
        )
    }

    /// Note the block of a watched Bitcoin transaction once it is
    /// `bitcoin.confirmations` deep. Once noted, report a reorganization
    /// deeper than the agreement assumes when that block leaves the active
    /// chain. A reorganization that only replaces newer blocks lowers the
    /// depth for a while but keeps that block.
    fn track_place(
        &mut self,
        what: &str,
        txid: &Hash,
        place: Option<&(u32, Option<String>)>,
    ) -> Result<(), RuntimeError> {
        let Terms::V1b(agreement) = &self.terms else {
            return Ok(());
        };
        let required = agreement.bitcoin.confirmations;
        if let Some(noted) = self.watch.block(txid).map(str::to_owned) {
            let relation = format!("which held {what} {}", &crate::btc::txid_text(txid)[..12]);
            return self.check_block(&relation, &noted);
        }
        if let Some((depth, Some(block))) = place
            && *depth >= required
        {
            self.watch.blocks.push(DeepBlock {
                txid: *txid,
                block: block.clone(),
            });
            self.save_the_watch()?;
        }
        Ok(())
    }

    /// Report a deeper reorganization if noted Bitcoin `block` has left the
    /// active chain. `relation` says what it held. A node that cannot tell,
    /// or an error, is asked again next round.
    fn check_block(&mut self, relation: &str, block: &str) -> Result<(), RuntimeError> {
        if let Ok(Standing::Moved(line)) = ChainWatch::block_standing(relation, block, &self.nodes)
        {
            return self.reorganized(deeper(&line));
        }
        Ok(())
    }

    /// Note the momentum that confirmed NoM block `id`, such as an entry's
    /// Create or one of this role's own sends, once the block has the
    /// agreement's confirmations.
    fn note_momentum(
        &mut self,
        id: &Hash,
        block: Option<&crate::nom::client::ObservedBlock>,
    ) -> Result<(), RuntimeError> {
        if self.watch.momentum(id).is_some() {
            return Ok(());
        }
        // Of a branch that few pillars make, only the peer's entry is noted. It counts
        // there too, and nothing may be given for it once it is gone with the branch.
        let is_the_peers = self.session().peers_entry() == Some(*id);
        if !is_the_peers && self.newest()?.slow.is_some() {
            return Ok(());
        }
        let required = self.terms.confirmations();
        if let Some(confirmation) = block.and_then(|block| block.confirmation.as_ref())
            && confirmation.confirmations >= required
        {
            self.watch.momentums.push(DeepMomentum {
                id: *id,
                momentum: confirmation.momentum_hash,
                height: confirmation.momentum_height,
            });
            self.save_the_watch()?;
        }
        Ok(())
    }

    /// Report a deeper reorganization if the momentum noted for NoM block
    /// `id` is no longer at its height. A node that is behind, or an error,
    /// is asked again next round.
    fn check_momentum(&mut self, id: &Hash) -> Result<(), RuntimeError> {
        let Some(deep) = self.watch.momentum(id).cloned() else {
            return Ok(());
        };
        if let Ok(Standing::Moved(line)) = ChainWatch::momentum_standing(&deep, &self.nodes) {
            return self.reorganized(deeper(&line));
        }
        Ok(())
    }

    /// Hold every new send that commits funds or reveals `t` from now on,
    /// across restarts too.
    fn reorganized(&mut self, reason: String) -> Result<(), RuntimeError> {
        if self.watch.reorganized.is_some() {
            return Ok(());
        }
        self.notes.push(reason.clone());
        self.watch.reorganized = Some(reason);
        self.save_the_watch()
    }

    /// Which transaction spends the funding output on the chain that ends
    /// at `tip`, and how deep: whether it is this role's own claim or
    /// refund, and its depth up to the agreement's `bitcoin.confirmations`.
    /// The newest blocks are read one by one. A spend deeper than that is
    /// this role's own exactly when its own spend is that deep. A spend at
    /// least that deep comes with the block at that depth, which holds the
    /// spend or is above it, for the chain watch.
    fn funding_spend(
        &mut self,
        tip: &str,
        txid: &Hash,
        vout: u32,
    ) -> Result<(OutputSpend, Option<String>), RuntimeError> {
        use bitcoin::hashes::Hash as _;
        let agreement = self.session().bitcoin_pair().ok_or(RuntimeError::Keys)?;
        let required = agreement.bitcoin.confirmations;
        let own_intent = match self.role() {
            Role::Alice => Intent::RefundBitcoin,
            Role::Bob => Intent::ClaimBitcoin,
        };
        let own = self
            .journal
            .prepared_sends()
            .iter()
            .find(|send| send.intent == own_intent)
            .map(|send| send.hash);
        let funding = bitcoin::OutPoint::new(bitcoin::Txid::from_byte_array(*txid), vout);
        let tip = tip
            .parse()
            .map_err(|_| RuntimeError::Bitcoin(BitcoinRpcError::Response))?;
        let node = self.nodes.bitcoin()?;
        let search = search_spend(&mut self.scanned, funding, tip, required, |hash| {
            Ok(node.block(&hash.to_string())?)
        })?;
        let at_required = search.at_required.map(|hash| hash.to_string());
        if let Some((spender, depth)) = search.spender {
            let spend = OutputSpend {
                own: Some(spender.to_byte_array()) == own,
                depth,
            };
            return Ok((spend, at_required));
        }
        let node = self.nodes.bitcoin()?;
        let own_deep = match own {
            Some(own) => node
                .transaction_depth(&own)?
                .is_some_and(|depth| depth >= required),
            None => false,
        };
        Ok((
            OutputSpend {
                own: own_deep,
                depth: required,
            },
            at_required,
        ))
    }

    /// How many more blocks can take Bob's claim before Alice's refund, which
    /// is locked until `locktime`, can be in one. A header does not change, so
    /// each is read once.
    fn blocks_left(
        &mut self,
        chain: &ChainInfo,
        locktime: i64,
        regtest: bool,
    ) -> Result<u64, RuntimeError> {
        let node = self.nodes.bitcoin_on_chain()?;
        let mut newest = Vec::new();
        let mut next = Some(chain.best.clone().ok_or(BitcoinRpcError::Response)?);
        while let Some(hash) = next.take_if(|_| newest.len() < bump::MEDIAN_OF) {
            let known = self.headers.iter().find(|header| header.hash == hash);
            let header = match known {
                Some(header) => header.clone(),
                None => node.header(&hash)?,
            };
            next = header.previous.clone();
            newest.push(header);
        }
        self.headers = newest;
        let times: Vec<i64> = self.headers.iter().map(|header| header.time).collect();
        // Regtest's blocks come as fast as someone mines them.
        let spacing = match times.as_slice() {
            [newest, .., oldest] if regtest => {
                ((newest - oldest) / (times.len() as i64 - 1)).clamp(1, bump::BLOCK)
            }
            _ => bump::BLOCK,
        };
        Ok(bump::blocks_left(&times, locktime, spacing))
    }

    /// Bump our spend `txid` with a child once a step of the policy is due,
    /// unless a child already lifts it far enough.
    fn bump_spend(
        &mut self,
        intent: Intent,
        txid: &Hash,
        depth: Option<u32>,
        now: i64,
    ) -> Result<(), RuntimeError> {
        use bitcoin::{
            Transaction,
            consensus::{deserialize, serialize},
            hashes::Hash as _,
        };
        let Some(policy) = self.bump.filter(|policy| policy.after > 0) else {
            return Ok(());
        };
        // A spend in a block needs no bump. One the node does not know,
        // because it refuses it at its own fee, goes out with its child as a
        // package.
        let packaged = match depth {
            Some(0) => false,
            None => true,
            Some(_) => return Ok(()),
        };
        let Some(prepared_at) = self
            .journal
            .prepared_sends()
            .iter()
            .find(|send| send.intent == intent && send.hash == *txid)
            .map(|send| self.spend_prepared.unwrap_or(send.prepared_at))
        else {
            return Ok(());
        };
        // The node may have come back only since the last round. On regtest a
        // new block comes only when someone mines one.
        let at = self.watch_tip(now);
        let agreement = self.session().bitcoin_pair().ok_or(RuntimeError::Keys)?;
        let leg = &agreement.bitcoin;
        let (fee_sat, locktime) = (leg.fee_sat, i64::from(leg.locktime));
        let regtest = leg.network.is_regtest();
        if !regtest && !self.tip.as_ref().is_some_and(|tip| tip.settled(at)) {
            let climbs = self.climb.is_some_and(|step| step.child);
            if packaged || climbs || now - prepared_at >= policy.after {
                self.notes.push(format!(
                    "not bumping {intent:?} yet: the Bitcoin node may still be catching up, and \
                     the network may have confirmed it"
                ));
            }
            return Ok(());
        }
        let review = || RuntimeError::BitcoinTransaction(BitcoinError::Review);
        let bytes = self
            .journal
            .prepared(intent)
            .ok_or(RuntimeError::Keys)?
            .to_vec();
        let spend: Transaction = deserialize(&bytes).map_err(|_| review())?;
        let spend_txid = spend.compute_txid();
        // The claim and the refund each have one output, to this party.
        let ([input], [output], true) = (
            spend.input.as_slice(),
            spend.output.as_slice(),
            spend_txid.to_byte_array() == *txid,
        ) else {
            return Err(review());
        };
        let node = self.nodes.bitcoin_on_chain()?;
        // A node whose transaction index lags, or is being built, reports a
        // confirmed spend as unknown. The funding's output tells: once a
        // block spends it, no child helps.
        let funding = input.previous_output;
        if packaged && node.output_spent(&funding.txid.to_byte_array(), funding.vout)? {
            return Ok(());
        }
        let chain = node.chain_info()?;
        let (value, parent_vsize) = (output.value.to_sat(), spend.vsize() as u64);
        let alone = bump::package_feerate(parent_vsize, fee_sat, 0, 0);
        let mut child = None;
        if !packaged
            && let Some(existing) = node.mempool_spender(txid, 0)?
            && let Some(bytes) = node.raw_transaction(&existing)?
            && let Ok(found) = deserialize::<Transaction>(&bytes)
            && let Some(fee) = bump::fee_of_child(&found, spend_txid, 0, value)
        {
            let vsize = found.vsize() as u64;
            let lifted = bump::package_feerate(parent_vsize, fee_sat, vsize, fee);
            child = Some((existing, fee, lifted));
        }
        // After a start, the mempool says where the climb stands: with a
        // child of an earlier run, or one that the user sent, or with the
        // spend alone. That one waits from its journaled preparation, so that
        // a restart does not begin the wait again.
        let entered = |txid: &Hash| node.mempool_entry(txid).ok();
        let mut last = match (self.climb, child) {
            (last, Some((existing, _, lifted))) if last.is_none_or(|last| last.offer < lifted) => {
                let entry = entered(&existing);
                bump::Step {
                    offer: lifted,
                    child: true,
                    since: entry.map_or(now, |(time, _)| time),
                    height: Some(entry.map_or(chain.blocks, |(_, height)| height)),
                }
            }
            (Some(last), _) => last,
            (None, _) => bump::Step {
                offer: alone,
                child: false,
                since: prepared_at,
                height: Some(entered(txid).map_or(chain.blocks, |(_, height)| height)),
            },
        };
        // Neither a clock that was set back, nor one of the node's that is
        // ahead, stretches a step.
        last.since = last.since.min(now);
        self.climb = Some(last);
        // Size the child with a stand-in output of the same kind as the
        // wallet's change, so that a change address is used only for a
        // child that is signed.
        let stand_in = bitcoin::ScriptBuf::from_bytes([&[0x51, 32][..], &[0; 32]].concat());
        let template = bump::child(spend_txid, 0, value, stand_in, 0).ok_or_else(review)?;
        let child_vsize = bump::signed_vsize(&template);
        let fee_for = |target| {
            bump::capped_fee(&policy, parent_vsize, fee_sat, child_vsize, value, target)
                .ok_or_else(review)
        };
        let feerate_with = |fee| bump::package_feerate(parent_vsize, fee_sat, child_vsize, fee);
        // On a network with fee data, start from the node's estimate for the
        // next two blocks when it is higher. A failed estimate changes
        // nothing.
        let estimate = node.fee_estimate(2).ok().flatten();
        // The node refuses what pays less than it asks for now: the step
        // would be for nothing, and the next one can come too late for Bob's
        // claim.
        let asked = node.relay_fees().ok();
        let asked = asked.map(|fees| fees.least().div_ceil(1000));
        let base = policy
            .feerate
            .max(estimate.unwrap_or(0))
            .max(asked.unwrap_or(0));
        // A spend the node refuses on its own gains nothing from waiting: it
        // goes out with its child at once. If its price is not what the node
        // refuses, only a higher one is left to try.
        if packaged && !last.child {
            last.since = now - policy.after;
            last.height = (base > alone).then_some(chain.blocks);
        }
        let most = feerate_with(fee_for(u64::MAX)?);
        // Her own refund has no such deadline.
        let blocks = match intent {
            Intent::ClaimBitcoin => Some(self.blocks_left(&chain, locktime, regtest)?),
            _ => None,
        };
        let view = bump::View {
            now,
            height: chain.blocks,
            base,
            most,
            blocks,
        };
        let step = policy.step(last, &view);
        let (paid, lifted) = child.map_or((0, alone), |(_, paid, lifted)| (paid, lifted));
        if !step.child || !packaged && child.is_some() && lifted >= step.offer {
            return Ok(());
        }
        // A replacement must pay more than the child it replaces, by at least
        // the node's incremental relay fee for its own size: one sat per vbyte
        // at most. A child that the user sent may be larger, and pay more at a
        // lower feerate.
        let replaces = if paid > 0 { paid + child_vsize } else { 0 };
        let fee = fee_for(step.offer)?.max(replaces);
        let offer = feerate_with(fee);
        // Within its limit, a child may not lift the spend at all, or no more
        // than the last one did.
        if offer <= alone || fee > fee_for(u64::MAX)? {
            return Ok(());
        }
        let script = self.bump_output()?;
        let node = self.nodes.bitcoin_on_chain()?;
        let unsigned = bump::child(spend_txid, 0, value, script, fee).ok_or_else(review)?;
        let signed = node.sign_with_wallet(
            &serialize(&unsigned),
            &[(*txid, 0, output.script_pubkey.as_bytes(), value)],
        )?;
        let child = bump::signed_child(&unsigned, &signed).ok_or_else(review)?;
        let sent = if packaged {
            node.submit_package(&[&bytes, &signed])
        } else {
            node.send_raw(&signed, FeeLimit::Engine)
        };
        // Only a refusal says that the offer has failed. If the answer was
        // lost, the node may have taken it.
        let height = match &sent {
            Err(BitcoinRpcError::Rpc { .. }) => None,
            _ => step.height.or(Some(chain.blocks)),
        };
        self.climb = Some(bump::Step {
            offer,
            height,
            ..step
        });
        sent?;
        let spend_name = match intent {
            Intent::RefundBitcoin => "refund",
            _ => "claim",
        };
        self.notes.push(format!(
            "bumped the {spend_name} to {offer} sat/vB with child {} paying {fee} sat{}",
            &child.compute_txid().to_string()[..12],
            if packaged { ", as a package" } else { "" },
        ));
        Ok(())
    }

    /// A message of this party. One that is built again is the same, down to
    /// its pre-signature, although the journal may have lost the first: the
    /// peer keeps that one, and in v1a Bob takes `t` from no other. The nonce
    /// depends on the key, the point and the message too, so an auxiliary
    /// input that never changes repeats none.
    fn build(&self, draft: Draft) -> Result<Body, RuntimeError> {
        let auxiliary = self.terms.digest();
        let funded = |leg, entry_id: Hash| {
            let agreement = self.session().nom_pair().ok_or(RuntimeError::Keys)?;
            v1a::pre_sign(
                agreement,
                leg,
                &entry_id,
                self.keys.lock_secret(),
                &auxiliary,
            )
            .map_err(RuntimeError::Sign)
        };
        Ok(match draft {
            Draft::Offer => Body::Offer {
                agreement: Box::new(self.terms.clone()),
            },
            Draft::BtcFunded => {
                let agreement = self.session().bitcoin_pair().ok_or(RuntimeError::Keys)?;
                let funding = self
                    .session()
                    .bitcoin_funding()
                    .ok_or(RuntimeError::Keys)?
                    .to_vec();
                let (vout, template, pre_signature) =
                    v1b::pre_sign_claim(agreement, &funding, self.keys.bitcoin(), &auxiliary)
                        .map_err(RuntimeError::BitcoinTransaction)?;
                Body::BtcFunded {
                    funding,
                    vout,
                    template,
                    pre_signature,
                }
            }
            Draft::NomFunded { entry_id } => Body::NomFunded { entry_id },
            Draft::Accept => Body::Accept {},
            Draft::LongFunded { entry_id } => Body::LongFunded {
                entry_id,
                pre_signature: funded(LegId::Long, entry_id)?,
            },
            Draft::ShortFunded { entry_id } => Body::ShortFunded {
                entry_id,
                pre_signature: funded(LegId::Short, entry_id)?,
            },
            Draft::Abort { reason } => Body::Abort { reason },
        })
    }

    /// A transport can lose a message that its sender took as delivered, for
    /// example a TCP connection that the peer's read budget cut short. So
    /// every journaled message goes out again at an interval until the
    /// session ends. A message the peer already has changes nothing there.
    fn deliver_again(&mut self, now: i64) {
        let done = self.session().summary().done;
        if !redelivery_due(&mut self.delivered_at, now, done) {
            return;
        }
        self.deliver_all("could not deliver a message again", now);
        self.note_problems();
    }

    /// Deliver every journaled message, up to the first that fails.
    fn deliver_all(&mut self, failure: &str, now: i64) {
        let sent = self.journal.sent().to_vec();
        for (sequence, body) in sent.into_iter().enumerate() {
            // It may have been journaled and never delivered.
            if is_invitation(&body) && !self.may_invite_unlock(now) {
                self.invites_later = !self.invited;
                continue;
            }
            if !self.deliver_or_note(sequence as u64, body, failure) {
                break;
            }
        }
    }

    /// Whether Bob may tell Alice of his entry, with `ShortFunded` in v1a or
    /// `NomFunded` in v1b. She then unlocks it, which reveals `t`, and he
    /// must be able to read `t` and take his side: like a send that commits
    /// funds, this waits until every node of the session answers and the NoM
    /// node follows its chain, and in v1b until his claim could go out. If
    /// that comes too late, he reclaims the entry.
    ///
    /// Once she has his entry, or can have it no more, nothing is left to wait for. In
    /// v1a he needs what the message has to read `t`, and a process that starts from an
    /// older copy of his directory has not made it yet. She may have taken the entry
    /// right before it expired. By the chain's clock, since his own can be hours ahead.
    /// In v1b he needs nothing of the message, and it is of no use to her then.
    fn may_invite_unlock(&mut self, now: i64) -> bool {
        let newest = self.newest();
        let is_over = newest.is_ok_and(|head| is_out_of_her_reach(&self.terms, head.time));
        if is_over || self.session().summary().short == LegEnd::Redeemed {
            return true;
        }
        let obstacle = self.nodes_answer(now).and_then(|()| self.spend_obstacle());
        let reason = match obstacle {
            Ok(None) => return true,
            Ok(Some(obstacle)) => obstacle,
            Err(error) => format!("a node is not ready: {error}"),
        };
        // If she has it already, she may have unlocked, and there is nothing to
        // hold.
        if !self.invited {
            let earlier = match self.gave_invitation {
                true => ". She may have it from an earlier try",
                false => "",
            };
            self.notes.push(format!(
                "holding the message about our entry: Alice would unlock it, and {reason}{earlier}"
            ));
        }
        false
    }

    /// Bob's message about his entry, with its number, once it is journaled.
    fn invitation(&self) -> Option<(u64, Body)> {
        let mut sent = (0..).zip(self.journal.sent());
        let found = sent.find(|(_, body)| is_invitation(body));
        found.map(|(sequence, body)| (sequence, body.clone()))
    }

    /// A message that the peer could not be given stays with the transport and
    /// goes out from there. The one that has Alice unlock Bob's entry has to wait
    /// there for the same as before it was sent. If it has to wait, it is taken
    /// back, and each round tries it again. Once his session is over, it is of no
    /// use.
    fn hold_back(&mut self, now: i64) {
        let Some((sequence, body)) = self.invitation() else {
            return;
        };
        let done = self.session().summary().done;
        if self.invites_later && !done && self.may_invite_unlock(now) {
            self.deliver_or_note(sequence, body, "could not deliver a message");
        } else if self.transport.undelivered().contains(&sequence)
            && (done || !self.may_invite_unlock(now))
        {
            self.transport.take_back(sequence);
            self.invites_later = !self.invited;
        }
    }

    /// Hand over what waits and take what comes, whatever the session waits for:
    /// a peer that calls gets its messages in no other way.
    fn exchange(&mut self, now: i64) {
        self.hold_back(now);
        let exchanged = self.transport.exchange();
        self.note_problems();
        if let Err(error) = exchanged {
            self.notes
                .push(format!("could not receive messages: {error}"));
        }
        if let Some((sequence, _)) = self.invitation() {
            let waits = self.invites_later || self.transport.undelivered().contains(&sequence);
            self.invited |= !waits;
        }
    }

    /// What went wrong with the messages. Once the session is over, the peer is
    /// free to go.
    fn note_problems(&mut self) {
        let problems = self.transport.take_problems();
        if !self.session().summary().done {
            self.notes.extend(problems);
        }
    }

    /// Whether the peer may still need one of our messages, once the session is
    /// over.
    pub fn has_messages_left(&self) -> bool {
        !self.transport.undelivered().is_empty()
    }

    /// Give the peer a moment to take them.
    pub fn finish(&mut self) {
        self.transport.finish();
    }

    fn deliver_or_note(&mut self, sequence: u64, body: Body, failure: &str) -> bool {
        let invites = is_invitation(&body);
        let delivered = self.deliver(sequence, body);
        if let Err(error) = &delivered {
            self.notes.push(format!("{failure}: {error}"));
        }
        if invites {
            self.invites_later = delivered.is_err();
            self.gave_invitation |= delivered.is_ok();
        }
        delivered.is_ok()
    }

    fn deliver(&mut self, sequence: u64, body: Body) -> Result<(), RuntimeError> {
        let envelope = Envelope::seal(
            self.keys.identity(),
            &self.terms,
            self.role(),
            sequence,
            body,
        )
        .map_err(RuntimeError::Envelope)?;
        self.transport.send(&envelope)?;
        Ok(())
    }

    fn receive_messages(&mut self, now: i64) -> Result<bool, RuntimeError> {
        // A transport that cannot receive, for example while a flood of
        // connections exhausts file descriptors, brings no message this
        // round. Chain actions must not wait for it.
        self.hold_back(now);
        let received = match self.unread.is_empty() {
            true => self.transport.receive(),
            false => Ok(std::mem::take(&mut self.unread)),
        };
        self.note_problems();
        let envelopes = match received {
            Ok(envelopes) => envelopes,
            Err(error) => {
                self.notes
                    .push(format!("could not receive messages: {error}"));
                return Ok(false);
            }
        };
        let mut changed = false;
        // Anyone can send messages; one note covers those ignored in a call.
        let (mut ignored, mut first) = (0, None);
        let mut left = envelopes.into_iter();
        while let Some(envelope) = left.next() {
            let body = match envelope.open(&self.terms, self.role().peer()) {
                // The Offer started this session already.
                Ok(Body::Offer { .. }) => continue,
                Ok(body) => body.clone(),
                Err(error) => {
                    ignored += 1;
                    first.get_or_insert_with(|| error.to_string());
                    continue;
                }
            };
            match self.record(Event::Received { body }, now) {
                Ok(applied) => changed |= applied,
                // A message this role never receives changes nothing.
                Err(RuntimeError::Fault(fault)) => {
                    ignored += 1;
                    first.get_or_insert_with(|| format!("{fault:?}"));
                }
                // The transport does not bring it again.
                Err(error) => {
                    self.unread = [envelope].into_iter().chain(left).collect();
                    return Err(error);
                }
            }
        }
        if let Some(first) = first {
            self.notes
                .push(format!("ignored {ignored} message(s), the first: {first}"));
        }
        Ok(changed)
    }

    /// Whether the node holds every send the session still requests and this
    /// runtime prepared, confirmed or in its pool, so a new block can follow
    /// it. `intent` is the send that the block is for, new or in the place of
    /// an earlier one, and `None` for a receive.
    fn ready_to_prepare(&self, intent: Option<Intent>) -> Result<bool, RuntimeError> {
        // A send can follow a receive the node holds, as it follows a send:
        // should the node drop the receive, it refuses the send, which is
        // then replaced. Only a receive the node does not know holds it up,
        // and not an Unlock whose `t` is out: that has no round to lose, and
        // pays more than a receive that another node may still have.
        if !intent.is_some_and(|intent| self.hurries_for(intent))
            && let Some(receiving) = self.receiving
            && !self.holds(&receiving.hash)?
        {
            return Ok(false);
        }
        let requested: Vec<_> = self
            .session()
            .actions()
            .into_iter()
            .filter_map(|action| match action {
                Action::Publish(publish) => Some(publish.intent()),
                _ => None,
            })
            .collect();
        // The sends prepared after the one being replaced do not hold it up:
        // most were built on it, so the node cannot know them either. Nor
        // does an Unlock wait for a Reclaim, which has no deadline and is
        // then built on it.
        let sends = self.journal.prepared_sends();
        let place = |intent| sends.iter().position(|send| send.intent == intent);
        let before = intent.and_then(place).unwrap_or(sends.len());
        let unlocks = intent.is_some_and(outbid::must_not_wait);
        if intent.is_some_and(outbid::reclaims) && self.unlock_to_come()? {
            return Ok(false);
        }
        for send in &sends[..before] {
            if !send.confirmed
                && !(unlocks && outbid::reclaims(send.intent))
                && !on_bitcoin(send.intent)
                && requested.contains(&send.intent)
                && !self.holds(&send.hash)?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Fill and sign a block of this account on its current frontier. It
    /// pays what `pay` makes of the node's quote. `publish` is what it is for,
    /// unless it is a receive. An Unlock whose `t` is out does not wait for all
    /// of its proof of work (see [`Hurry`]).
    fn sign(
        &mut self,
        template: impl FnOnce(Position) -> Template,
        pay: impl FnOnce(&PlasmaQuote) -> Option<Payment>,
        publish: Option<Publish>,
    ) -> Result<SignedBlock, RuntimeError> {
        let account = self.keys.account();
        let address = account.address();
        let chain_id = self.terms.chain_id();
        let mut unpaid = template(self.nodes.nom()?.next_position(chain_id, &address)?);
        let quote = self.nodes.nom()?.plasma_quote(
            &address,
            unpaid.block_type,
            &unpaid.to_address,
            &unpaid.data,
        )?;
        // A momentum in between can have given plasma back to the account.
        // Only a block that acknowledges it has that plasma.
        unpaid.position = self.nodes.nom()?.next_position(chain_id, &address)?;
        let mut payment = pay(&quote).ok_or(RuntimeError::Plasma)?;
        if std::mem::take(&mut self.underpay) {
            payment.fused = payment.fused.min(1);
            payment.difficulty = payment.difficulty.min(1);
        }
        let hurry = Hurry {
            base: quote.base,
            rival: None,
            limit: None,
        };
        let hurry = publish
            .is_some_and(|publish| self.hurries(publish))
            .then_some(hurry);
        let whole = publish.is_some_and(|publish| !outbid::reclaims(publish.intent()));
        self.sign_paid(unpaid, payment, whole, hurry)
    }

    /// Sign `unpaid` with `payment`, once its proof of work is there.
    fn sign_paid(
        &mut self,
        unpaid: Template,
        payment: Payment,
        whole: bool,
        hurry: Option<Hurry>,
    ) -> Result<SignedBlock, RuntimeError> {
        let started = clock();
        let work = self.work(&unpaid.position, payment, whole, hurry)?;
        let pow::Work { difficulty, nonce } = work;
        let fused = payment.fused;
        let paid = if difficulty > 0 {
            self.notes.push(format!(
                "paid with proof of work: difficulty {difficulty} in {:.1} s",
                since(started).as_secs_f64()
            ));
            unpaid.with_work(fused, difficulty, nonce)
        } else {
            if payment.difficulty > 0 {
                self.notes
                    .push(format!("paid with fused plasma {fused} alone"));
            }
            unpaid.with_fused_plasma(fused)
        };
        self.keys.account().sign(paid).map_err(RuntimeError::Block)
    }

    /// The proof of work for a block at `position` that pays `payment`: that
    /// of a journaled block, or one found in the time that this round has
    /// left for it. For a block in a [`Hurry`] it can be less than `payment`
    /// says, down to none. The block names nearly the `whole` of what its nonce
    /// is worth, or only what it asks for: an Unlock has to pay more than a
    /// Reclaim or a receive that waits below it.
    fn work(
        &mut self,
        position: &Position,
        payment: Payment,
        whole: bool,
        hurry: Option<Hurry>,
    ) -> Result<pow::Work, RuntimeError> {
        let asked = payment.difficulty;
        let address = self.keys.account().address();
        let data = pow::data_hash(&address, &position.previous_hash);
        let Some(Hurry { base, rival, limit }) = hurry else {
            if asked == 0 {
                return Ok(pow::Work::default());
            }
            let mut best = self.known_work(&data);
            if best.difficulty < asked {
                best = best.max(self.search(&data, asked, self.work_left)?);
            }
            if best.difficulty < asked {
                return Err(RuntimeError::Work);
            }
            return Ok(match whole {
                true => best.named(asked),
                false => pow::Work {
                    difficulty: asked,
                    ..best
                },
            });
        };
        let mut best = self.known_work(&data);
        if let Some(limit) = limit
            && best.difficulty < asked
        {
            let limit = self.search_in_time(limit.min(self.work_left));
            best = best.max(self.search(&data, asked, limit)?);
            // What the nodes say comes before the next search.
            self.work_left = Duration::ZERO;
        }
        loop {
            // The price may have risen during the search.
            let prices = self.nodes.nom()?.frontier_momentum()?.prices;
            let least = plasma::least_work(prices, base, payment.fused, rival);
            let least = least.ok_or(RuntimeError::Work)?;
            if best.difficulty >= least {
                // Never less than was asked for, if it is worth that.
                let enough = best.difficulty >= asked;
                return Ok(best.named(if enough { least.max(asked) } else { least }));
            }
            if self.work_left.is_zero() {
                return Err(RuntimeError::Work);
            }
            best = best.max(self.search(&data, least, self.work_left)?);
        }
    }

    /// The best nonce that a search of at most `limit` finds. One that meets
    /// `difficulty` ends it.
    fn search(
        &mut self,
        data: &Hash,
        difficulty: u64,
        limit: Duration,
    ) -> Result<pow::Work, RuntimeError> {
        if limit.is_zero() {
            return Ok(pow::Work::default());
        }
        let mut start = [0; 8];
        start.copy_from_slice(&keystore::random()?[..8]);
        let start = u64::from_le_bytes(start);
        let started = clock();
        let found = solve(data, difficulty, start, limit);
        self.work_left = self.work_left.saturating_sub(since(started));
        if found.difficulty < difficulty {
            self.notes.push(format!(
                "no proof of work for difficulty {difficulty} within {:.0} s: it goes on in the \
                 next round. More fused QSR makes it unnecessary",
                limit.as_secs_f64()
            ));
        }
        Ok(found)
    }

    /// The best proof of work of a journaled block for one with this data
    /// hash. Work covers only the block's position, and a replacement often
    /// takes that of the block it replaces.
    fn known_work(&self, data: &Hash) -> pow::Work {
        let sends = self.journal.prepared_sends().iter();
        sends
            .flat_map(|send| {
                let earlier = send.earlier.iter().map(|(_, signed)| signed);
                earlier.chain([&send.signed])
            })
            .filter_map(|signed| {
                let block: Value = serde_json::from_slice(signed).ok()?;
                // A block that pays with fused plasma alone has no nonce.
                block["difficulty"].as_u64().filter(|paid| *paid > 0)?;
                let nonce = crate::rpc::as_hex(block["nonce"].as_str()?).ok()?;
                Some(pow::Work::on(nonce, data))
            })
            .max()
            .unwrap_or_default()
    }

    fn publish(&mut self, publish: Publish, now: i64) -> Result<bool, RuntimeError> {
        let intent = publish.intent();
        if self.withheld.contains(&intent) {
            return Ok(false);
        }
        let mut commits = matches!(publish, Publish::Create { .. } | Publish::FundBitcoin);
        if matches!(
            publish,
            Publish::Create { .. } | Publish::Reclaim { .. } | Publish::Unlock { .. }
        ) {
            let head = self.nodes.nom()?.frontier_momentum()?;
            let chain_time = i64::try_from(head.timestamp).unwrap_or(i64::MAX);
            if !self.chain_lets(publish, chain_time) {
                self.notes.push(format!(
                    "holding {intent:?}: by the time of the chain, {}, it is too early or too late for \
                     it. The local clock says {}",
                    crate::session::status::utc(chain_time),
                    crate::session::status::utc(now)
                ));
                return Ok(false);
            }
            if let Some(reason) = self.keeps_t_back(publish, &head, now)? {
                self.notes.push(format!("holding {intent:?}: {reason}"));
                return Ok(false);
            }
            // The contract refuses a Create after the expiry and pays it
            // back, which ends the leg.
            if let Publish::Create { leg } = publish
                && chain_time >= entry_expiry(&self.terms, leg)
            {
                commits = false;
            }
        }
        // This also holds for a send journaled before: it may never have
        // left, and then nothing is locked yet. One that did leave needs no
        // help from here until both nodes are back.
        if commits && let Err(error) = self.nodes_answer(now) {
            self.notes.push(format!(
                "holding {intent:?}: it commits funds, and a node is not ready: {error}"
            ));
            return Ok(false);
        }
        let prepared = self
            .journal
            .prepared_sends()
            .iter()
            .find(|send| send.intent == intent)
            .cloned();
        if let Some(send) = prepared {
            if on_bitcoin(intent) {
                // A funding that never left has locked nothing yet.
                if commits {
                    let known = self.nodes.bitcoin()?.transaction_depth(&send.hash)?;
                    // Another transaction in its place keeps it out for good.
                    if known.is_none()
                        && (self.funding_was_replaced(&send.hash) || !self.may_lock(intent, now)?)
                    {
                        return Ok(false);
                    }
                }
                let depth = |runtime: &Self| -> Result<Option<u32>, RuntimeError> {
                    let node = runtime.nodes.bitcoin_on_chain()?;
                    Ok(node.transaction_depth(&send.hash)?)
                };
                // The node refuses one that is in a block already, and the
                // note would read as if it were lost.
                let waits = !matches!(depth(self), Ok(Some(1..)));
                if waits {
                    self.rebroadcast(&send.signed, intent);
                }
                if waits && matches!(intent, Intent::ClaimBitcoin | Intent::RefundBitcoin) {
                    self.rebroadcast_child(&send.hash, intent);
                }
                // The session publishes its claim or refund again while no
                // block spends the output. A bump only helps: the spend
                // itself already waits in the mempool. A failed one is
                // noted and tried again next round.
                if self.bump.is_some()
                    && matches!(intent, Intent::ClaimBitcoin | Intent::RefundBitcoin)
                {
                    let depth = depth(self)?;
                    if let Err(error) = self.bump_spend(intent, &send.hash, depth, now) {
                        self.notes
                            .push(format!("could not bump {intent:?}: {error}"));
                    }
                }
                return Ok(false);
            }
            return self.republish_or_replace(publish, &send, commits, now);
        }
        if self.reorganization_holds(publish)? || !self.may_show_t(publish, now)? {
            return Ok(false);
        }
        if commits && !self.may_lock(intent, now)? {
            return Ok(false);
        }
        if commits {
            self.no_other_lock()?;
        }
        if on_bitcoin(intent) {
            return self.publish_bitcoin(publish, now);
        }
        if !self.ready_to_prepare(Some(intent))? {
            return Ok(false);
        }
        let started = self.round_started;
        let (block, signed) = match self.below_the_others(publish, now)? {
            Some(built) => built,
            None => self.build_block(publish)?,
        };
        // A proof-of-work search can take minutes, so the chain's clock read
        // before it may be stale: read it again before the block is kept.
        if let Some(reason) = self.chain_objects(publish, now)? {
            self.notes.push(format!("dropped {intent:?}: {reason}"));
            return Ok(false);
        }
        let changed = match self.record(
            Event::Prepared {
                intent,
                hash: block.hash(),
                signed: signed.clone(),
            },
            later(now, started),
        ) {
            Ok(changed) => changed,
            Err(RuntimeError::Fault(Fault::Unrequested)) => {
                return Ok(self.dropped(intent, later(now, started)));
            }
            Err(error) => return Err(error),
        };
        self.notes.push(format!(
            "prepared {intent:?} {}",
            crate::session::wire::hex::encode(&block.hash())
        ));
        self.submit_new(intent, block.hash(), &signed, now)?;
        Ok(changed)
    }

    /// Whether `publish` waits because it commits funds, or reveals `t` for
    /// the first time, and the chain proved less final than the agreement
    /// assumes. Every noted block and momentum is checked first: the watches
    /// that note them may not have run since, after a latched depth, a
    /// restart or a long wait.
    fn reorganization_holds(&mut self, publish: Publish) -> Result<bool, RuntimeError> {
        let intent = publish.intent();
        let revealed = intent == Intent::UnlockShort && self.t_is_out();
        if revealed || !holds_after_reorganization(publish, self.role()) {
            return Ok(false);
        }
        if self.watch.reorganized.is_none() {
            match before_held_send(self.watch.recheck(&self.nodes)) {
                BeforeHeldSend::Proceed => return Ok(false),
                BeforeHeldSend::Hold(reason) => self.reorganized(reason)?,
                BeforeHeldSend::Wait(why) => {
                    self.notes.push(format!("waiting with {intent:?}: {why}"));
                    return Ok(true);
                }
            }
        }
        if let Some(reason) = &self.watch.reorganized {
            self.notes.push(format!("holding {intent:?}: {reason}"));
        }
        Ok(true)
    }

    /// Fill and sign the block for a send to the PTLC contract. An Unlock
    /// whose `t` is out is in a [`Hurry`].
    fn build_block(&mut self, publish: Publish) -> Result<(SignedBlock, Vec<u8>), RuntimeError> {
        let (amount, token, data) = self.nom_call(publish)?;
        let prices = match outbid::must_not_wait(publish.intent()) {
            true => Some(self.nodes.nom()?.frontier_momentum()?.prices),
            false => None,
        };
        let most = outbid::most_work(self.hurries(publish));
        let block = self.sign(
            |position| Template::send(position, PTLC_CONTRACT, amount, token, data),
            |quote| match prices {
                Some(prices) => quote.in_full(prices, most, None),
                None => quote.with_margin(),
            },
            Some(publish),
        )?;
        let signed = wire_form(&block)?;
        Ok((block, signed))
    }

    /// Publish a journaled block again, or sign a new one in its place.
    ///
    /// A block the node holds, or has only refused, goes out again as it is.
    /// After some refusals a new one replaces it ([`Attempt::replace_after`]),
    /// and so it does when it waits and pays too little ([`Runtime::outbid`]).
    ///
    /// A block that may be out, but that the node does not hold, is not
    /// published again: a reorganization may have dropped it. A go-zenon node
    /// offers a block to a connected peer once (`protocol/peer.go`), and its
    /// peers dropped it too. It would wait in our node's pool alone. A new
    /// block replaces it instead ([`Attempt::replace_after`]).
    ///
    /// The replacement is built on the account's frontier, and the node
    /// holds no block of this send once that is read ([`Runtime::held`]). So
    /// none is below the replacement, and at most one of them all can
    /// execute: they exclude each other at some height of the account. If
    /// another node still has one of the others and gets it confirmed, it is
    /// taken back as the send ([`Event::Restored`]).
    fn republish_or_replace(
        &mut self,
        publish: Publish,
        send: &PreparedSend,
        commits: bool,
        now: i64,
    ) -> Result<bool, RuntimeError> {
        let (intent, old) = (publish.intent(), send.hash);
        let held = self.held(send)?;
        if let Some(hash) = held
            && hash != old
        {
            return self.restore(intent, hash, now);
        }
        // The node holds none of them, so whatever goes out now is a new
        // commitment. A Create that the contract pays back is none, and
        // ends the leg.
        let pays_back = matches!(publish, Publish::Create { .. }) && !commits;
        if held.is_none() && !pays_back && self.reorganization_holds(publish)? {
            return Ok(false);
        }
        if held.is_none()
            && (commits && !self.may_lock(intent, now)? || !self.may_show_t(publish, now)?)
        {
            return Ok(false);
        }
        // The session does not know yet that `t` is out, and past her deadline it
        // would refuse another block. This one needs no write.
        let unknown = self.showed_t && !self.session().revealed();
        if held.is_none() && intent == Intent::UnlockShort && unknown {
            self.submit(intent, &send.signed, now)?;
            return Ok(false);
        }
        let refused = self.attempt(intent, old).refused;
        if held.is_some() || refused > 0 {
            let delivery = self.submit(intent, &send.signed, now)?;
            let attempt = self.attempt(intent, old);
            match delivery {
                Delivery::Accepted => {
                    attempt.refused = 0;
                    attempt.missed = 0;
                    attempt.missed_at = None;
                    if held.is_none() {
                        return Ok(false);
                    }
                    attempt.lost = 0;
                    return self.outbid(publish, send, pays_back, now);
                }
                // The node may have taken it all the same.
                Delivery::Failed => {
                    attempt.refused = 0;
                    return Ok(false);
                }
                Delivery::Refused => {}
            }
        }
        let attempt = self.attempt(intent, old);
        attempt.missed += 1;
        attempt.held_at = None;
        attempt.offers = 0;
        let (ready, turns) = (attempt.missed >= attempt.replace_after(), attempt.turns);
        if !ready || !self.ready_to_prepare(Some(intent))? {
            return Ok(false);
        }
        // If another one was lost before, when it goes out matters: this one waits
        // until the next momentum is near, but for no more than two of them.
        let head = self.nodes.nom()?.frontier_momentum()?;
        let is_early = self.look_at(&head, turns);
        let attempt = self.attempt(intent, old);
        let since = *attempt.missed_at.get_or_insert(head.height);
        if refused == 0 && is_early && head.height < since.saturating_add(2) {
            return Ok(false);
        }
        if matches!(publish, Publish::Create { .. }) {
            self.no_other_lock()?;
        }
        let (block, signed) = self.build_block(publish)?;
        let known =
            |hash: Hash| hash == old || send.earlier.iter().any(|(earlier, _)| *earlier == hash);
        // One of them may have reached the node, from a peer, since they
        // were read as missing: a replacement built on top of it would
        // execute too. It is accepted after all.
        let below = block.template().position.previous_hash;
        if known(below) || self.held(send)?.is_some() {
            self.notes.push(format!(
                "the node took the {} {intent:?} after all; it is not replaced",
                if refused > 0 { "refused" } else { "dropped" }
            ));
            return Ok(false);
        }
        // Another block of the account can have come and gone with it. If
        // the replacement is built on that one, both may come back again.
        let address = self.keys.account().address();
        let top = self.nodes.nom()?.frontier_account_block(&address)?;
        if top.map_or([0; 32], |top| top.hash) != below {
            self.notes.push(format!(
                "the account changed while the replacement of {intent:?} was built"
            ));
            return Ok(false);
        }
        // Built on the same frontier and momentum, the replacement is the
        // same block again, which the session refuses as a conflict. Wait
        // for the next momentum instead.
        let hash = block.hash();
        if known(hash) {
            self.notes.push(format!(
                "the replacement of {intent:?} would be the same block; waiting for a new momentum"
            ));
            return Ok(false);
        }
        if let Some(reason) = self.chain_objects(publish, now)? {
            self.notes
                .push(format!("dropped the replacement of {intent:?}: {reason}"));
            return Ok(false);
        }
        let lost = self.attempt(intent, old).lost;
        let why = if refused > 0 { "refused" } else { "dropped" };
        let changed = match self.replace(intent, old, (hash, signed), why, now) {
            // The replacement waits for the disk. A node that has started again
            // since hands the old one to its peers anew.
            Err(error)
                if error.is_of_the_disk()
                    && self.journal.prepared(intent) == Some(&send.signed[..])
                    && self.held(send)?.is_none() =>
            {
                let _ = self.submit(intent, &send.signed, now);
                // Another node would not hand it on. So this counts as one that
                // momentums have passed over, and is replaced as soon as the
                // disk has room.
                let height = self.nodes.nom()?.frontier_momentum()?.height;
                self.attempt(intent, old).held_at =
                    Some(height.saturating_sub(outbid::OUTBID_AFTER));
                return Err(error);
            }
            replaced => replaced?,
        };
        let attempt = self.attempt(intent, hash);
        if refused > 0 {
            attempt.lost = lost;
            if attempt.refused > 0 {
                attempt.refused += refused;
            }
        } else {
            attempt.lost = lost + 1;
            attempt.turns += 1;
        }
        Ok(changed)
    }

    /// Journal the block `hash`, `signed`, in place of `old`, and publish it.
    /// `why` says what became of `old`.
    fn replace(
        &mut self,
        intent: Intent,
        old: Hash,
        (hash, signed): (Hash, Vec<u8>),
        why: &str,
        now: i64,
    ) -> Result<bool, RuntimeError> {
        let at = later(now, self.round_started);
        let event = Event::Replaced {
            intent,
            old,
            hash,
            signed: signed.clone(),
        };
        let changed = match self.record(event, at) {
            Ok(changed) => changed,
            Err(RuntimeError::Fault(Fault::Unrequested)) => return Ok(self.dropped(intent, at)),
            Err(error) => return Err(error),
        };
        self.notes.push(format!(
            "replaced {why} {intent:?} {} with {}",
            crate::session::wire::hex::encode(&old),
            crate::session::wire::hex::encode(&hash)
        ));
        self.submit_new(intent, hash, &signed, now)?;
        Ok(changed)
    }

    /// What this process saw the node do with `block`, the current one of
    /// `intent`.
    fn attempt(&mut self, intent: Intent, block: Hash) -> &mut Attempt {
        let known = self
            .attempts
            .iter()
            .position(|attempt| attempt.intent == intent);
        let index = known.unwrap_or_else(|| {
            self.attempts.push(Attempt::new(intent, block));
            self.attempts.len() - 1
        });
        let attempt = &mut self.attempts[index];
        if attempt.block != block {
            *attempt = Attempt {
                refused_bids: attempt.refused_bids,
                offers: attempt.offers,
                first: attempt.first,
                turns: attempt.turns,
                ..Attempt::new(intent, block)
            };
        }
        attempt
    }

    /// Which block of this send the node holds, confirmed or in its pool:
    /// the current one or one that it replaced. Only one of them can be on
    /// the account's chain.
    fn held(&self, send: &PreparedSend) -> Result<Option<Hash>, RuntimeError> {
        let mut blocks = vec![send.hash];
        blocks.extend(send.earlier.iter().map(|(hash, _)| *hash));
        self.held_of(&blocks)
    }

    /// A block of `intent` that was replaced and that the node holds.
    fn replaced_block(&self, intent: Intent) -> Result<Option<Hash>, RuntimeError> {
        let mut sends = self.journal.prepared_sends().iter();
        match sends.find(|send| send.intent == intent) {
            Some(send) if !send.earlier.is_empty() => {
                Ok(self.held(send)?.filter(|hash| *hash != send.hash))
            }
            _ => Ok(None),
        }
    }

    /// Take a replaced block back as the send: the node holds it.
    fn restore(&mut self, intent: Intent, hash: Hash, now: i64) -> Result<bool, RuntimeError> {
        self.notes.push(format!(
            "the node holds the replaced {intent:?} {} after all",
            crate::session::wire::hex::encode(&hash)
        ));
        self.record(Event::Restored { intent, hash }, now)
    }

    /// The amount, token and call data of a send to the PTLC contract.
    fn nom_call(&self, publish: Publish) -> Result<ContractCall, RuntimeError> {
        let abi = |result: Result<Vec<u8>, AbiError>| result.map_err(RuntimeError::Abi);
        Ok(match (&self.terms, publish) {
            (terms, Publish::Create { leg }) => create_call(terms, leg)?,
            (
                terms,
                Publish::Unlock {
                    leg,
                    entry_id,
                    witness,
                },
            ) => {
                let data = match witness {
                    Witness::Signature(signature) => {
                        abi::unlock(&entry_id, PointType::Bip340, &signature)
                    }
                    Witness::CompleteWithSecret { pre_signature } => {
                        let Terms::V1a(agreement) = terms else {
                            return Err(RuntimeError::Keys);
                        };
                        let secret = self.keys.adaptor_secret().ok_or(RuntimeError::Keys)?;
                        let signature =
                            v1a::complete(agreement, leg, &entry_id, &pre_signature, &secret)
                                .map_err(RuntimeError::Sign)?;
                        abi::unlock(&entry_id, PointType::Bip340, &signature)
                    }
                    Witness::Scalar => {
                        let scalar = self.keys.adaptor_scalar().ok_or(RuntimeError::Keys)?;
                        abi::unlock(&entry_id, PointType::Secp256k1Point, &*scalar)
                    }
                };
                ([0; 32], ZNN, abi(data)?)
            }
            (_, Publish::Reclaim { entry_id, .. }) => ([0; 32], ZNN, abi::reclaim(&entry_id)),
            _ => return Err(RuntimeError::Keys),
        })
    }

    /// Build, review and journal a v1b Bitcoin transaction, then broadcast it.
    fn publish_bitcoin(&mut self, publish: Publish, now: i64) -> Result<bool, RuntimeError> {
        let agreement = self
            .session()
            .bitcoin_pair()
            .ok_or(RuntimeError::Keys)?
            .clone();
        let sign = |result: Result<Vec<u8>, BitcoinError>| {
            result.map_err(RuntimeError::BitcoinTransaction)
        };
        let transaction = match publish {
            Publish::FundBitcoin => self.build_funding(&agreement)?,
            Publish::ClaimBitcoin { alice_signature } => {
                let parts = self.session().bitcoin_claim().ok_or(RuntimeError::Keys)?;
                sign(v1b::sign_claim(
                    &agreement,
                    parts.funding,
                    parts.template,
                    &alice_signature,
                    self.keys.bitcoin_secret(),
                    &keystore::random()?,
                ))?
            }
            Publish::RefundBitcoin => {
                let funding = self.session().bitcoin_funding().ok_or(RuntimeError::Keys)?;
                sign(v1b::sign_refund(
                    &agreement,
                    funding,
                    self.keys.bitcoin_secret(),
                    &keystore::random()?,
                ))?
            }
            _ => return Err(RuntimeError::Keys),
        };
        let parsed: bitcoin::Transaction = bitcoin::consensus::deserialize(&transaction)
            .map_err(|_| RuntimeError::BitcoinTransaction(BitcoinError::Review))?;
        let txid = bitcoin::hashes::Hash::to_byte_array(parsed.compute_txid());
        let intent = publish.intent();
        let coins: Vec<_> = parsed
            .input
            .iter()
            .map(|coin| coin.previous_output)
            .collect();
        if intent == Intent::FundBitcoin {
            self.lock_funding(&coins)?;
        }
        // The node and wallet calls before this can take a while, and a
        // funding has a deadline. A claim or refund has none that it would
        // help to keep.
        let at = match publish {
            Publish::FundBitcoin => later(now, self.round_started),
            _ => now,
        };
        let changed = match self.record(
            Event::Prepared {
                intent,
                hash: txid,
                signed: transaction.clone(),
            },
            at,
        ) {
            Err(error) if intent == Intent::FundBitcoin => {
                self.release_funding(&coins)?;
                return match error {
                    RuntimeError::Fault(Fault::Unrequested) => Ok(self.dropped(intent, at)),
                    error => Err(error),
                };
            }
            recorded => recorded?,
        };
        if intent != Intent::FundBitcoin {
            self.spend_prepared = Some(now);
        }
        self.notes.push(format!(
            "prepared {intent:?} {}",
            <bitcoin::Txid as bitcoin::hashes::Hash>::from_byte_array(txid)
        ));
        self.rebroadcast(&transaction, intent);
        Ok(changed)
    }

    /// Alice broadcasts her funding again when the node knows it neither in
    /// a block nor in its mempool. This happens, for example, after a node
    /// restart that loses the mempool, or after a reorganization whose
    /// blocks the mempool did not take back. Her refund needs the funding's
    /// output. A funding that was never deep may never have left this
    /// process: it waits for both nodes, and until she would commit to the
    /// swap, as a new one does.
    fn restore_funding(&mut self, txid: &Hash, now: i64) {
        let Some(send) =
            funding_to_restore(self.role(), self.journal.prepared_sends(), txid).cloned()
        else {
            return;
        };
        // First of all: this does not depend on whether she may lock now.
        if self.funding_was_replaced(txid) {
            return;
        }
        let was_deep = self.watch.blocks.iter().any(|deep| deep.txid == *txid);
        if !was_deep
            && (self.nodes_answer(now).is_err()
                || !matches!(self.may_lock(Intent::FundBitcoin, now), Ok(true)))
        {
            return;
        }
        self.notes.push(format!(
            "the node does not know the funding transaction {}; broadcasting it again",
            &crate::btc::txid_text(txid)[..12]
        ));
        self.rebroadcast(&send.signed, Intent::FundBitcoin);
    }

    /// Read the confirmation of our own Unlock or Reclaim on `leg` before
    /// its entry counts as gone, and record it if it has come. Returns
    /// whether it recorded one.
    ///
    /// The leg closes once the entry is gone, and with it the watch on our
    /// send's confirmation. If a node error had failed that watch in the
    /// round where the entry went, the leg would end with the confirmation
    /// unknown: a redeemed leg would read as reclaimed, and its payout
    /// would not be found from our sends. So a node error here fails the
    /// entry's watch too. A removal deep enough has a send of ours behind
    /// it confirmed deeper still, so the confirmation can be read here.
    fn confirm_before_gone(&mut self, leg: LegId, now: i64) -> Result<bool, RuntimeError> {
        for action in own_confirmations(&self.session().actions(), leg) {
            if self.execute(action, now)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Record that our Unlock of the peer's entry `id` is too late for good,
    /// if it is. Returns whether it is.
    ///
    /// The newest momentum that stays ([`Runtime::newest_sure`]) must be from
    /// `from`, past the expiry, or later. Our Unlock is looked for only after that
    /// momentum was read. So if one up to there holds it, or a block that it
    /// replaced, the node shows that. Its confirmations may be fewer than
    /// agreed for a while, when the chain has just lost its newest momentums:
    /// the watch on the send waits for the rest. A block that is in none up
    /// to there can be confirmed only by a later momentum, for which the
    /// contract refuses it.
    fn judge_lapse(
        &mut self,
        leg: LegId,
        id: Hash,
        from: i64,
        now: i64,
    ) -> Result<bool, RuntimeError> {
        let node = self.nodes.nom()?;
        let Some((final_height, momentum_timestamp)) = self.newest_sure()? else {
            return Ok(false);
        };
        if momentum_timestamp < from {
            return Ok(false);
        }
        let unlock = match leg {
            LegId::Long => Intent::UnlockLong,
            LegId::Short => Intent::UnlockShort,
        };
        let mut sends = self.journal.prepared_sends().iter();
        let Some(send) = sends.find(|send| send.intent == unlock) else {
            return Ok(false);
        };
        if let Some(hash) = self.held(send)?
            && let Some(block) = node.account_block(&hash)?
            && let Some(taken) = block.confirmation
            && taken.momentum_height <= final_height
        {
            return Ok(false);
        }
        // An entry that is gone, though not deep enough yet, says itself how
        // it ended. The entry's own watch waits for that.
        if node.ptlc_entry(&id)?.is_none() {
            return Ok(false);
        }
        let lapsed = Event::Lapsed {
            leg,
            momentum_timestamp,
        };
        let changed = self.record(lapsed, now)?;
        self.notes.push(format!(
            "no momentum took our Unlock of {} before it expired: too late for good",
            short(&id)
        ));
        Ok(changed)
    }

    /// Go on with a Create of ours that was replaced, if the chain has that one for good.
    /// The later one can have counted all the same, in a branch that the node has given
    /// up. Returns whether there is one.
    ///
    /// The session asks for nothing that would tell this once it takes the later one for
    /// paid back. So each round looks, which costs nothing while no Create was replaced.
    /// The node can be on such a branch with the earlier one too, so that one has to be
    /// below a momentum that stays ([`Runtime::newest_sure`]).
    fn take_a_create_back(&mut self, now: i64) -> Result<bool, RuntimeError> {
        let create = Publish::Create {
            leg: own_leg(self.role()),
        };
        let Some(hash) = self.replaced_block(create.intent())? else {
            return Ok(false);
        };
        let Some((height, _)) = self.newest_sure()? else {
            return Ok(false);
        };
        let block = self.nodes.nom()?.account_block(&hash)?;
        let taken = block.and_then(|block| block.confirmation);
        if taken.is_none_or(|taken| taken.momentum_height > height) {
            return Ok(false);
        }
        self.restore(create.intent(), hash, now)
    }

    /// Record that the chain never took our Create of entry `id`, if that is so and can
    /// no longer change. Returns whether it is.
    ///
    /// The session has the Create confirmed, or the entry live, from a branch that the
    /// node has given up, so the Create does not go out again. Nothing of ours is in the contract then, and no
    /// Reclaim would ever find anything. This goes by the same momentum as
    /// [`Runtime::judge_lapse`], and looks for the Create only after that was read.
    fn was_never_made(&mut self, leg: LegId, id: &Hash, now: i64) -> Result<bool, RuntimeError> {
        let create = Publish::Create { leg }.intent();
        let goes_out = |action: &Action| matches!(action, Action::Publish(publish) if publish.intent() == create);
        let mut sends = self.journal.prepared_sends().iter();
        let Some(send) = sends.find(|send| send.intent == create) else {
            return Ok(false);
        };
        if self.session().actions().iter().any(goes_out) {
            return Ok(false);
        }
        let from = reclaim_from(&self.terms, leg);
        let sure = self.newest_sure()?.filter(|(_, time)| *time >= from);
        let Some((_, momentum_timestamp)) = sure else {
            return Ok(false);
        };
        if self.held(send)?.is_some() {
            return Ok(false);
        }
        let lapsed = Event::Lapsed {
            leg,
            momentum_timestamp,
        };
        let changed = self.record(lapsed, now)?;
        self.notes.push(format!(
            "our {create:?} {} was only in a branch that the node has given up: nothing of it is \
             in the contract",
            short(id)
        ));
        Ok(changed)
    }

    /// Whether the node's chain made the entry that `reclaim` takes back,
    /// and removed it.
    fn own_entry_removed(&self, reclaim: Intent) -> Result<bool, RuntimeError> {
        let create = match reclaim {
            Intent::ReclaimLong => Intent::CreateLong,
            _ => Intent::CreateShort,
        };
        let mut sends = self.journal.prepared_sends().iter();
        let Some(create) = sends.find(|send| send.intent == create) else {
            return Ok(false);
        };
        let node = self.nodes.nom()?;
        Ok(node.received_create(&create.hash)? && node.ptlc_entry(&create.hash)?.is_none())
    }

    /// Whether Alice's `t` is out, also if that could not be journaled yet.
    fn t_is_out(&self) -> bool {
        self.showed_t || self.session().revealed()
    }

    /// [`chain_lets`], for this session.
    fn chain_lets(&self, publish: Publish, chain_time: i64) -> bool {
        let revealed = self.t_is_out();
        chain_lets(&self.terms, self.role(), revealed, publish, chain_time)
    }

    /// Why the chain's clock, read again once the block is built, does not
    /// let `publish` go out any more, if it does not.
    fn chain_objects(&self, publish: Publish, now: i64) -> Result<Option<String>, RuntimeError> {
        // A send with no deadline, such as a Reclaim, which time only
        // permits more, needs no new reading. A Create is permitted again
        // from the entry's expiry on, but not between its deadline and the
        // expiry, so it is read again.
        if !matches!(publish, Publish::Create { .. }) && self.chain_lets(publish, i64::MAX) {
            return Ok(None);
        }
        let head = self.nodes.nom()?.frontier_momentum()?;
        let chain_time = i64::try_from(head.timestamp).unwrap_or(i64::MAX);
        if self.chain_lets(publish, chain_time) {
            return self.keeps_t_back(publish, &head, now);
        }
        Ok(Some(
            "the chain passed its deadline while the block was being built".to_owned(),
        ))
    }

    /// Why Alice's Unlock waits, if it does, with a node whose newest
    /// momentum is `head`. It reveals `t`, and has to be
    /// confirmed before the expiry. So her deadline must not have passed by
    /// either clock: the session goes by the one that is behind
    /// ([`Runtime::session_time`]). Once `t` is out, nothing is left to keep
    /// back. A slow round counts: the momentum has aged in it.
    fn keeps_t_back(
        &self,
        publish: Publish,
        head: &MomentumHead,
        now: i64,
    ) -> Result<Option<String>, RuntimeError> {
        if publish.intent() != Intent::UnlockShort || self.t_is_out() {
            return Ok(None);
        }
        let at = later(now, self.round_started);
        if !self.chain_lets(publish, at) {
            let why = "it reveals `t`, and the local clock is past its deadline";
            return Ok(Some(why.to_owned()));
        }
        let lag = nodes::lag(Some(&self.terms), self.nodes.nom()?, head, at)?;
        Ok(lag
            .map(|lag| format!("it reveals `t`, and the NoM node may not follow the chain: {lag}")))
    }

    /// What the newest momentum of the NoM node says of its chain. The first one
    /// to ask in a round reads it, and that has to be before the blocks that it is
    /// for.
    fn newest(&self) -> Result<Head, RuntimeError> {
        if let Some(head) = self.newest.get() {
            return Ok(head);
        }
        let node = self.nodes.nom()?;
        let head = Head::of(node, &node.frontier_momentum()?)?;
        self.newest.set(Some(head));
        Ok(head)
    }

    /// How many confirmations are enough for the Create of `leg`. For this party's own
    /// none are on a branch that few pillars make: the node can give that up whole, and
    /// then the party makes the entry anew. Once the entry has expired, Alice wants
    /// hers back, and Bob may have to answer an Unlock of his. So then the agreed ones
    /// are enough in any case, as they are for the peer's.
    fn required(&self, leg: LegId, now: i64) -> Result<u64, RuntimeError> {
        let waits = leg == own_leg(self.role()) && now < entry_expiry(&self.terms, leg);
        Ok(match waits && self.newest()?.slow.is_some() {
            true => u64::MAX,
            false => self.terms.confirmations(),
        })
    }

    /// Whether a block with this confirmation stays where it is ([`Head::settles`]).
    /// What ends a leg has to: nobody does it again once it is journaled. What a party
    /// has to answer in time does not wait for that.
    ///
    /// A momentum that stays keeps all below it. Without that, the pace could say of
    /// an entry's end that it stays, and not of the Unlock below that brought it about,
    /// if the chain stood still between the two.
    fn is_final(&self, taken: &Confirmation) -> Result<bool, RuntimeError> {
        let agreed = self.terms.confirmations();
        if self.takes_agreed_for_final() {
            return Ok(taken.confirmations >= agreed);
        }
        let (height, time) = (taken.momentum_height, taken.momentum_timestamp);
        if height > self.final_to.get() {
            if taken.confirmations < agreed || !self.newest()?.settles(height, time, agreed) {
                return Ok(false);
            }
            self.final_to.set(height);
        }
        Ok(true)
    }

    /// The height and the time of a momentum that stays where it is, if one is known.
    /// This is for what the chain does not have up to there. Any six momentums in a row
    /// that keep the pace would do for [`Runtime::is_final`], and a branch of one pillar
    /// has such six now and then. So this takes more of them.
    fn newest_sure(&self) -> Result<Option<(u64, i64)>, RuntimeError> {
        let (head, agreed) = (self.newest()?, self.terms.confirmations());
        let above = match self.takes_agreed_for_final() {
            true => agreed - 1,
            false => agreed.max(nodes::SURE),
        };
        let Some(height) = head.height.checked_sub(above) else {
            return Ok(None);
        };
        let time = self.nodes.nom()?.momentum_time_at(height)?;
        let time = time.and_then(|time| i64::try_from(time).ok());
        let stays = |time: &i64| self.takes_agreed_for_final() || head.is_in_pace(above, *time);
        Ok(time.filter(stays).map(|time| (height, time)))
    }

    /// Only in tests of something else.
    fn takes_agreed_for_final(&self) -> bool {
        #[cfg(test)]
        return self.assumes_final;
        #[cfg(not(test))]
        false
    }

    /// Tell the party that it needs another node, every ten minutes at most.
    fn note_a_slow_chain(&mut self) {
        let Some(lag) = self.newest.get().and_then(|head| head.slow) else {
            return;
        };
        if self.told_of_slow.is_some_and(|at| since(at) < SLOW_AGAIN) {
            return;
        }
        self.told_of_slow = Some(clock());
        self.notes.push(format!(
            "the NoM node may not follow the chain: {lag}. What it confirms is not final, and what \
             it is sent may not get into the chain. If this goes on, stop `run`, and start it with \
             the --rpc of another node"
        ));
    }

    /// [`Nodes::answer`], at the time this round has reached.
    fn nodes_answer(&self, now: i64) -> Result<(), RuntimeError> {
        self.nodes
            .answer(&self.terms, later(now, self.round_started))
    }

    /// A block built with proof of work can outlast its send's deadline, and
    /// so can a funding behind slow nodes: the session then no longer wants
    /// the send. Nothing was published, so it is dropped and the round goes
    /// on. Before, the refused record stopped the process. A tick at `at`,
    /// the time the send was ready, records the passed deadline, so that the
    /// round does not build the same send again.
    fn dropped(&mut self, intent: Intent, at: i64) -> bool {
        self.notes.push(format!(
            "dropped {intent:?}: its deadline passed while it was being built"
        ));
        self.record(Event::Tick, at).unwrap_or(false)
    }

    /// Broadcast a prepared Bitcoin send under [`fee_limit`]. A refusal does
    /// not stop the round; the session keeps the request and the next round
    /// tries again.
    fn rebroadcast(&mut self, transaction: &[u8], intent: Intent) {
        if let Ok(node) = self.nodes.bitcoin_on_chain()
            && let Err(error) = node.send_raw(transaction, fee_limit(intent))
        {
            self.notes.push(format!("broadcast refused: {error}"));
        }
    }

    /// Broadcast the child that lifts our claim or refund `txid` again, if the
    /// node holds one, right after the spend itself. A node tells its peers of
    /// a transaction when it takes it, and again when it is asked to send it.
    /// So a peer that connects later, or that has lost its mempool, would hear
    /// of the spend alone, and no block would take that at its own fee. Without
    /// an answer the next round asks again.
    fn rebroadcast_child(&mut self, txid: &Hash, intent: Intent) {
        let child = self.nodes.bitcoin_on_chain().ok().and_then(|node| {
            let child = node.mempool_spender(txid, 0).ok()??;
            node.raw_transaction(&child).ok()?
        });
        if let Some(child) = child {
            self.rebroadcast(&child, intent);
        }
    }

    /// [`Runtime::republish`]. A node that took a block sends it to its peers
    /// by itself, so with Alice's Unlock `t` is out. That is journaled: her
    /// session then no longer holds the Unlock back after her deadline, if a
    /// reorganization drops it.
    fn submit(
        &mut self,
        intent: Intent,
        signed: &[u8],
        now: i64,
    ) -> Result<Delivery, RuntimeError> {
        let delivery = self.republish(signed);
        if delivery == Delivery::Accepted && intent == Intent::UnlockShort {
            self.showed_t = true;
            self.record(Event::Revealed, now)?;
        }
        Ok(delivery)
    }

    /// Publish a block that this process just signed. A refused one is not
    /// out.
    fn submit_new(
        &mut self,
        intent: Intent,
        block: Hash,
        signed: &[u8],
        now: i64,
    ) -> Result<(), RuntimeError> {
        let delivery = self.submit(intent, signed, now)?;
        let attempt = self.attempt(intent, block);
        attempt.refused = (delivery == Delivery::Refused).into();
        attempt.unanswered = delivery == Delivery::Failed;
        Ok(())
    }

    /// Publish journaled bytes. A node that already holds the block, or that
    /// refuses it now, does not stop the round: the session keeps the
    /// request and the next round tries again.
    fn republish(&mut self, signed: &[u8]) -> Delivery {
        let Ok(node) = self.nodes.nom() else {
            return Delivery::Failed;
        };
        let Err(error) = node.publish_raw(signed) else {
            return Delivery::Accepted;
        };
        let hash = serde_json::from_slice::<Value>(signed)
            .ok()
            .and_then(|block| block["hash"].as_str().map(str::to_owned))
            .unwrap_or_default();
        // A block the node still holds in its pool is no refusal, whatever
        // the publish answered: a replacement would be built on top of it,
        // and both would execute.
        let known = crate::rpc::as_hex::<32>(&hash)
            .ok()
            .map(|hash| self.holds(&hash));
        match known {
            Some(Ok(true)) => Delivery::Accepted,
            Some(Ok(false)) if matches!(error, NomError::Rpc { .. }) => {
                self.notes.push(format!("publish refused: {error}"));
                Delivery::Refused
            }
            _ => {
                self.notes.push(format!("publish failed: {error}"));
                Delivery::Failed
            }
        }
    }

    /// Feed every Unlock or ProxyUnlock send for `id`, from any account.
    ///
    /// Two sources are read:
    /// - **The recipient's own account chain.** Unconfirmed blocks included,
    ///   so its Unlock is seen as soon as it is published.
    /// - **The PTLC contract's receives** from the one that created the
    ///   entry on. A ProxyUnlock may come from any account, so only the
    ///   contract sees every send that can unlock the entry. A send is
    ///   received once a momentum confirms it.
    ///
    /// A send reveals `t` whether or not it is confirmed. It counts as
    /// confirmed only with the agreement's confirmations, since a
    /// reorganization can drop it until then.
    ///
    /// Either source is enough, so an error in one keeps nobody from the other.
    fn scan_unlocks(&mut self, leg: LegId, id: Hash, now: i64) -> Result<bool, RuntimeError> {
        let own = self.scan_unlocker(leg, id, now);
        if own.as_ref().is_err_and(|error| !error.is_transient()) {
            return own;
        }
        let contract = self.scan_contract(leg, id, now);
        match &contract {
            Ok(_) => self.search.complete = true,
            Err(_) => _ = self.search.back.get_or_insert(true),
        }
        match (own, contract) {
            (Ok(own), Ok(contract)) => Ok(own | contract),
            (Err(error), Ok(true)) | (Ok(true), Err(error)) if error.is_transient() => {
                self.notes.push(format!(
                    "one of two searches for the Unlock failed: {error}"
                ));
                Ok(true)
            }
            (_, Err(error)) | (Err(error), _) => Err(error),
        }
    }

    fn scan_unlocker(&mut self, leg: LegId, id: Hash, now: i64) -> Result<bool, RuntimeError> {
        let required = self.terms.confirmations();
        let unlocker = match leg {
            LegId::Long => self.terms.party(Role::Bob).account,
            LegId::Short => self.terms.party(Role::Alice).account,
        };
        // This scan finds the unlocker's sends before they are confirmed.
        // Confirmed ones come from the contract's receives. So a process
        // starts reading at the unconfirmed top of the chain, not at its
        // first block.
        // Unless those cannot be read: then it goes back, once, to where the
        // entry began.
        let back = self.search.back == Some(true);
        let mut next = match self.scan_from {
            Some(next) if !back => next,
            _ => {
                let node = self.nodes.nom()?;
                let frontier = node.frontier_account_block(&unlocker)?;
                let frontier = frontier.map(|block| block.height);
                let read = |start, count| node.account_blocks_by_height(&unlocker, start, count);
                match back {
                    true => {
                        let since = node
                            .account_block(&id)?
                            .and_then(|block| block.confirmation);
                        let since = since.map_or(0, |since| since.momentum_height);
                        seek::from_momentum(frontier, read, since)?
                    }
                    false => unconfirmed_tail(frontier, read)?,
                }
            }
        };
        let mut changed = false;
        let mut first_unconfirmed = None;
        loop {
            let blocks = self
                .nodes
                .nom()?
                .account_blocks_by_height(&unlocker, next, SCAN_PAGE)?;
            let count = blocks.len() as u64;
            for block in blocks {
                next = next.max(block.height + 1);
                if block.confirmation.is_none() {
                    first_unconfirmed.get_or_insert(block.height);
                }
                if let Some(event) = unlock_event(leg, &id, &block, required) {
                    changed |= self.record(event, now)?;
                }
            }
            if count < SCAN_PAGE {
                break;
            }
        }
        if back {
            self.search.back = Some(false);
        }
        // Read unconfirmed blocks again until their confirmation is known.
        self.scan_from = Some(first_unconfirmed.unwrap_or(next));
        Ok(changed)
    }

    fn scan_contract(&mut self, leg: LegId, id: Hash, now: i64) -> Result<bool, RuntimeError> {
        let scanned = self.contract_scan.filter(|scan| scan.entry == id);
        let mut next = match scanned {
            Some(scan) if scan.created_deep => scan.next,
            _ => {
                // Start at the receive that created the entry: no send
                // received before it can unlock it. A reorganization can
                // move that receive lower until it is deep, and an unlock
                // with it, so its height is read again until then.
                let created = self
                    .nodes
                    .nom()?
                    .account_block(&id)?
                    .and_then(|block| json(&block))
                    .and_then(|send| send["pairedAccountBlock"]["height"].as_u64());
                match (created, scanned) {
                    (Some(height), Some(scan)) => scan.next.min(height),
                    (Some(height), None) => height,
                    (None, Some(scan)) => scan.next,
                    (None, None) => return Ok(false),
                }
            }
        };
        let mut changed = false;
        let required = self.terms.confirmations();
        let mut first_shallow = None;
        let mut created_deep = scanned.is_some_and(|scan| scan.created_deep);
        loop {
            let blocks =
                self.nodes
                    .nom()?
                    .account_blocks_by_height(&PTLC_CONTRACT, next, SCAN_PAGE)?;
            let count = blocks.len() as u64;
            for block in blocks {
                next = next.max(block.height + 1);
                let deep = block
                    .confirmation
                    .as_ref()
                    .is_some_and(|confirmation| confirmation.confirmations >= required);
                if !deep {
                    first_shallow.get_or_insert(block.height);
                }
                let Some(receive) = json(&block) else {
                    continue;
                };
                if receive["blockType"].as_u64() != Some(CONTRACT_RECEIVE) {
                    continue;
                }
                let Some(from) = receive["fromBlockHash"]
                    .as_str()
                    .and_then(|hash| crate::rpc::as_hex::<32>(hash).ok())
                else {
                    continue;
                };
                if from == id {
                    // The receive of the entry's own Create unlocks nothing.
                    created_deep |= deep;
                    continue;
                }
                // The node shows the send with its receive. Anyone can call the
                // contract as often as they pay for, and to ask for each send
                // again, in every round until its receive is deep, would cost
                // Bob the time that he has to answer.
                let shown = block
                    .paired()
                    .filter(|send| send.hash == from && send.confirmation.is_some());
                let send = match shown {
                    Some(send) => Some(send),
                    None => self.nodes.nom()?.account_block(&from)?,
                };
                let Some(send) = send else {
                    continue;
                };
                if let Some(event) = unlock_event(leg, &id, &send, required) {
                    changed |= self.record(event, now)?;
                }
            }
            if count < SCAN_PAGE {
                break;
            }
        }
        // A reorganization can put a different receive at a height read
        // before, so read again every block not yet deep enough to stay.
        self.contract_scan = Some(ContractScan {
            entry: id,
            next: first_shallow.unwrap_or(next),
            created_deep,
        });
        Ok(changed)
    }

    /// Whether the contract still owes this account a payout or refund for a
    /// confirmed send of ours: it has not received the send yet, or a send it
    /// made in return has no receive block yet. This survives restarts,
    /// because the node links each send to the block that received it.
    fn payouts_owed(&self) -> Result<bool, RuntimeError> {
        Ok(self.own_payouts()?.0)
    }

    /// Whether the contract still owes this account a payout for a send of
    /// ours, as [`Runtime::payouts_owed`] says, and the first such payout
    /// that waits to be received. They are found by hash from the session's
    /// own sends, so sends from others cannot hide them.
    fn own_payouts(&self) -> Result<(bool, Option<Hash>), RuntimeError> {
        let address = crate::nom::encode::address(&self.keys.account().address());
        let mut owed = false;
        for send in self.journal.prepared_sends() {
            if on_bitcoin(send.intent) {
                continue;
            }
            // A send the journal has not seen confirmed, because its leg
            // closed first, still counts once the contract has received
            // it. Until then it owes nothing: it may never be confirmed.
            let confirmed = send.confirmed;
            let Some(block) = self.nodes.nom()?.account_block(&send.hash)? else {
                owed |= confirmed;
                continue;
            };
            let Some(sent) = json(&block) else {
                owed |= confirmed;
                continue;
            };
            let received = &sent["pairedAccountBlock"];
            if received.is_null() {
                owed |= confirmed;
                continue;
            }
            let returned = received["descendantBlocks"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            for payout in returned {
                if payout["toAddress"].as_str() != Some(address.as_str())
                    || payout["amount"].as_str() == Some("0")
                {
                    continue;
                }
                let Some(hash) = payout["hash"]
                    .as_str()
                    .and_then(|hash| crate::rpc::as_hex::<32>(hash).ok())
                else {
                    owed = true;
                    continue;
                };
                self.newest()?;
                let payout = self.nodes.nom()?.account_block(&hash)?;
                let Some(received) = payout.and_then(|payout| payout.paired()) else {
                    return Ok((true, Some(hash)));
                };
                // A reorganization can still drop a shallow receive, and
                // nobody receives the payout again once the process is gone.
                owed |= match received.confirmation {
                    Some(taken) => !self.is_final(&taken)?,
                    None => true,
                };
            }
        }
        Ok((owed, None))
    }

    /// The topmost receive of this account that pays what a leg pays and is not
    /// final yet, if there is one. Momentums confirm an account's blocks in height
    /// order, so the search ends at the first block from the top that is.
    fn unsettled_receive(&self) -> Result<Option<ObservedBlock>, RuntimeError> {
        let address = self.keys.account().address();
        let Some(frontier) = self.nodes.nom()?.frontier_account_block(&address)? else {
            return Ok(None);
        };
        self.newest()?;
        let proceeds = self.proceeds();
        let mut above = frontier.height + 1;
        while above > 1 {
            let start = above.saturating_sub(POOL_DEPTH as u64).max(1);
            let node = self.nodes.nom()?;
            let blocks = node.account_blocks_by_height(&address, start, above - start)?;
            for block in blocks.into_iter().rev() {
                let taken = block.confirmation;
                if taken.map_or(Ok(false), |taken| self.is_final(&taken))? {
                    return Ok(None);
                }
                if receives_a_leg(&block, &proceeds) {
                    return Ok(Some(block));
                }
                // On a branch that few pillars make, nothing is final.
                if deep_enough(Some(&block), LOOKS_DEEP) {
                    return Ok(None);
                }
            }
            above = start;
        }
        Ok(None)
    }

    /// A receive of `from` among this account's blocks still in the pool,
    /// read from its frontier back.
    fn receive_in_pool(&self, from: &Hash) -> Result<Option<Hash>, RuntimeError> {
        let from = crate::nom::encode::hex(from);
        let pending = self.pooled(|block| {
            block.confirmation.is_none()
                && json(block).is_some_and(|fields| {
                    fields["blockType"].as_u64() == Some(USER_RECEIVE)
                        && fields["fromBlockHash"].as_str() == Some(from.as_str())
                })
        })?;
        Ok(pending.map(|block| block.hash))
    }

    /// Whether the node holds our block `hash`, confirmed or still in its
    /// pool.
    fn holds(&self, hash: &Hash) -> Result<bool, RuntimeError> {
        Ok(self.held_of(&[*hash])?.is_some())
    }

    /// The one of `blocks`, all of one send of ours, that the node holds,
    /// confirmed or still in its pool. `ledger.getAccountBlockByHash` reads
    /// only blocks a momentum has confirmed, while an account's blocks by
    /// height include the pool.
    fn held_of(&self, blocks: &[Hash]) -> Result<Option<Hash>, RuntimeError> {
        let confirmed = |hash: &Hash| -> Result<Option<Hash>, RuntimeError> {
            Ok(self.nodes.nom()?.account_block(hash)?.map(|_| *hash))
        };
        let Some((current, earlier)) = blocks.split_first() else {
            return Ok(None);
        };
        if let Some(hash) = confirmed(current)? {
            return Ok(Some(hash));
        }
        // Many blocks can have come before this one, each a request of its own.
        // If one of them all waits, it is among the account's last blocks.
        if let Some(block) = self.pooled(|block| blocks.contains(&block.hash))? {
            return Ok(Some(block.hash));
        }
        for hash in earlier {
            if let Some(hash) = confirmed(hash)? {
                return Ok(Some(hash));
            }
        }
        Ok(None)
    }

    /// The topmost of this account's last [`POOL_DEPTH`] blocks, read with
    /// the pool, for which `wanted` holds.
    fn pooled(
        &self,
        wanted: impl Fn(&ObservedBlock) -> bool,
    ) -> Result<Option<ObservedBlock>, RuntimeError> {
        self.own_block(POOL_DEPTH as u64, wanted)
    }

    /// The topmost of this account's blocks for which `wanted` holds, among
    /// its newest and the `depth` below that.
    fn own_block(
        &self,
        depth: u64,
        wanted: impl Fn(&ObservedBlock) -> bool,
    ) -> Result<Option<ObservedBlock>, RuntimeError> {
        let address = self.keys.account().address();
        let Some(frontier) = self.nodes.nom()?.frontier_account_block(&address)? else {
            return Ok(None);
        };
        if wanted(&frontier) {
            return Ok(Some(frontier));
        }
        let top = frontier.height;
        if top <= 1 {
            return Ok(None);
        }
        let start = top.saturating_sub(depth).max(1);
        let blocks = self
            .nodes
            .nom()?
            .account_blocks_by_height(&address, start, top - start)?;
        Ok(blocks.into_iter().rev().find(|block| wanted(block)))
    }

    /// The token and amount of each leg whose entry pays this party.
    fn proceeds(&self) -> Vec<(crate::nom::TokenStandard, u128)> {
        match (&self.terms, self.role()) {
            (Terms::V1a(agreement), Role::Alice) => {
                vec![(agreement.short.token, agreement.short.amount)]
            }
            (Terms::V1a(agreement), Role::Bob) => {
                vec![(agreement.long.token, agreement.long.amount)]
            }
            (Terms::V1b(agreement), Role::Alice) => {
                vec![(agreement.nom.token, agreement.nom.amount)]
            }
            (Terms::V1b(_), Role::Bob) => Vec::new(),
        }
    }

    /// Whether receiving `from` now would need proof of work.
    fn receive_needs_work(&self, from: Hash) -> Result<bool, RuntimeError> {
        let address = self.keys.account().address();
        let position = self
            .nodes
            .nom()?
            .next_position(self.terms.chain_id(), &address)?;
        let unpaid = Template::receive(position, from);
        let quote = self.nodes.nom()?.plasma_quote(
            &address,
            unpaid.block_type,
            &unpaid.to_address,
            &unpaid.data,
        )?;
        Ok(quote.fused_with_margin().is_none())
    }

    /// Whether the session asks for a NoM send it has not prepared yet. Such
    /// a send has a deadline, and a receive in flight holds it up.
    fn wants_a_new_send(&self) -> bool {
        let prepared = self.journal.prepared_sends();
        self.session()
            .actions()
            .into_iter()
            .any(|action| match action {
                Action::Publish(publish) => {
                    let intent = publish.intent();
                    !on_bitcoin(intent) && !prepared.iter().any(|send| send.intent == intent)
                }
                _ => false,
            })
    }

    /// Receive the PTLC contract's sends to this account, one block at a time.
    /// Returns whether any remain.
    ///
    /// The payout that a search `found`. At the `end`, a node that answers and
    /// cannot list what waits for the account keeps `run` from ending for
    /// [`UNLISTED_FOR`] only. The session's own payouts are received by then:
    /// they are found by hash.
    fn listed(
        &mut self,
        found: Result<Option<Hash>, RuntimeError>,
        end: bool,
    ) -> Result<Option<Hash>, RuntimeError> {
        let Err(RuntimeError::Chain(NomError::Rpc { .. })) = &found else {
            self.unlisted = None;
            return found;
        };
        if !end || since(*self.unlisted.get_or_insert_with(clock)) < UNLISTED_FOR {
            return found;
        }
        self.notes.push(
            "the NoM node cannot list what waits for this account. If someone else unlocked an \
             entry for this party, that payout still waits there: look at the account with \
             another node"
                .to_owned(),
        );
        Ok(None)
    }

    /// Anyone can make the contract pay this account, by creating and
    /// unlocking an entry for it. So a receive never goes ahead of a send
    /// the session still has to prepare. The session's own payouts come
    /// first and are found by hash. Others are received once this party's
    /// NoM Unlock is confirmed, while the session runs. At its end only those
    /// that pay what a leg pays are, such as that of an entry of ours that
    /// someone else unlocked for us, so that no stream of them keeps it from
    /// ending.
    fn receive_payouts(&mut self, now: i64) -> Result<bool, RuntimeError> {
        let done = self.session().summary().done;
        if let Some(receiving) = self.receiving {
            let hash = receiving.hash;
            match self.nodes.nom()?.account_block(&hash)? {
                // It need not be deep yet: if a reorganization drops it, the
                // payout is found again, and a send that was dropped with it
                // does not wait for it.
                Some(_) => self.receiving = None,
                // `getAccountBlockByHash` reads only confirmed blocks.
                None if self.pooled(|block| block.hash == hash)?.is_some() => {
                    let mut waits = receiving;
                    let again = self.again(&mut waits, "receive", now);
                    self.receiving = Some(waits);
                    again?;
                    return Ok(true);
                }
                // As with a refused send, give the node a few rounds before
                // signing the receive again on the current frontier.
                None if receiving.misses + 1 < REPLACE_AFTER => {
                    self.receiving = Some(Loose {
                        misses: receiving.misses + 1,
                        ..receiving
                    });
                    return Ok(true);
                }
                None => {
                    self.notes
                        .push(format!("the node dropped receive {}", short(&hash)));
                    self.receiving = None;
                }
            }
        }
        // At the end the process stays until each receive is deep. Whoever
        // stops before leaves a payout behind if a reorganization drops its
        // receive. An earlier process may have signed that, or this one while
        // the session ran, so the account's chain says which there are.
        let settling = match done {
            true => self.unsettled_receive()?,
            false => None,
        };
        if let Some(block) = &settling
            && block.confirmation.is_none()
        {
            // Nobody but the process that knows it signs it again.
            self.receiving.get_or_insert(Loose::new(block.hash));
        }
        let (owed, own) = self.own_payouts()?;
        let owed = owed | settling.is_some();
        if self.wants_a_new_send() {
            return Ok(owed);
        }
        let address = self.keys.account().address();
        let from = match own {
            Some(hash) => hash,
            // A send follows a receive the node holds. A payout timed by
            // someone else must not be what an Unlock is built on. The
            // Unlock would drop with its receive, Alice's after her secret is
            // out. And full momentums that would take the Unlock can pass
            // over the receive, which pays less, and so over both.
            None if !done
                && !self
                    .journal
                    .prepared_sends()
                    .iter()
                    .any(|send| outbid::must_not_wait(send.intent) && send.confirmed) =>
            {
                return Ok(owed);
            }
            None => {
                // While the session runs, any payout of the contract is now
                // received, but only if it needs no proof of work, which
                // would hold up the next round. Once it is done, only one
                // that pays what a leg pays this party: someone else's
                // ProxyUnlock of our entry pays us, though it is no send of
                // ours. A stream of those costs its sender a leg each, so
                // it cannot keep a finished session from ending cheaply.
                let proceeds = self.proceeds();
                let found = first_payout(
                    |page| {
                        self.nodes
                            .nom()?
                            .unreceived_blocks(&address, page, UNRECEIVED_PAGE)
                            .map_err(RuntimeError::from)
                    },
                    |block| !done || pays(block, &proceeds),
                );
                let Some(hash) = self.listed(found, done && !owed)? else {
                    return Ok(owed);
                };
                if !done && self.receive_needs_work(hash)? {
                    return Ok(owed);
                }
                hash
            }
        };
        // After a restart, a receive of ours may already wait in the pool:
        // the node links a send to its receive only once a momentum holds
        // both. Wait for it rather than sign a second one.
        if let Some(pending) = self.receive_in_pool(&from)? {
            self.receiving = Some(Loose::new(pending));
            return Ok(true);
        }
        if !self.ready_to_prepare(None)? {
            return Ok(true);
        }
        let block = self.sign(
            |position| Template::receive(position, from),
            PlasmaQuote::with_margin,
            None,
        )?;
        debug_assert_eq!(block.template().block_type, USER_RECEIVE);
        self.nodes.nom()?.publish(&block)?;
        self.receiving = Some(Loose::new(block.hash()));
        self.notes
            .push(format!("receiving payout {}", short(&from)));
        Ok(true)
    }
}

/// The search for a receive that is not final ends at a block as deep as this.
const LOOKS_DEEP: u64 = 100;

/// How often a party reads that its node's chain is one that few pillars make.
const SLOW_AGAIN: Duration = Duration::from_secs(600);

/// How long `run` goes on at the end while its node cannot list what waits for
/// the account, or show whether the contract has paid it.
const UNLISTED_FOR: Duration = Duration::from_secs(600);

/// Whether this is Bob's message about his entry, with which Alice can take it.
fn is_invitation(body: &Body) -> bool {
    matches!(body, Body::ShortFunded { .. } | Body::NomFunded { .. })
}

/// Seconds between two deliveries of every journaled message.
pub(crate) const REDELIVER_AFTER: i64 = 60;

/// Whether to deliver every journaled message again at `now`, given when
/// this process last did. `Runtime::new` has just delivered them, so the
/// first call only starts the interval. A finished session sends nothing.
/// After a clock that was ahead and is set back, they go out at once, and not
/// only when it has caught up.
pub(crate) fn redelivery_due(delivered_at: &mut Option<i64>, now: i64, done: bool) -> bool {
    match *delivered_at {
        _ if done => false,
        None => {
            *delivered_at = Some(now);
            false
        }
        Some(at) if !(0..REDELIVER_AFTER).contains(&(now - at)) => {
            *delivered_at = Some(now);
            true
        }
        Some(_) => false,
    }
}

/// Whether the contract executed a Reclaim of ours whose entry is gone, from
/// the node's view of the Reclaim send. A Reclaim carries no funds, so the
/// contract's receive block holds a send back to `funder` exactly when the
/// contract executed the call. A Reclaim no momentum has confirmed, which
/// `getAccountBlockByHash` does not return, did not remove the entry: the
/// contract receives only confirmed sends, and it will refuse this one. `None` while the contract
/// has not received the confirmed send yet: the node links a send to its
/// receive only once a momentum holds the receive.
pub(crate) fn reclaim_verdict(block: Option<&ObservedBlock>, funder: &str) -> Option<bool> {
    let Some(block) = block else {
        return Some(false);
    };
    if block.confirmation.is_none() {
        return Some(false);
    }
    let sent = json(block)?;
    let received = &sent["pairedAccountBlock"];
    if received.is_null() {
        return None;
    }
    Some(
        received["descendantBlocks"]
            .as_array()
            .is_some_and(|returned| {
                returned.iter().any(|payout| {
                    payout["toAddress"].as_str() == Some(funder)
                        && payout["amount"]
                            .as_str()
                            .is_some_and(|amount| amount != "0")
                })
            }),
    )
}

/// How far the PTLC contract's receives are read for one entry's unlocks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ContractScan {
    entry: Hash,
    /// The next contract height to read.
    next: u64,
    /// Whether the receive that created the entry was seen deep enough to
    /// stay. Until then, the scan starts no higher than that receive.
    created_deep: bool,
}

/// The transaction in `block` that spends `funding`.
pub(crate) fn spender_in_block(
    block: &bitcoin::Block,
    funding: bitcoin::OutPoint,
) -> Option<bitcoin::Txid> {
    block
        .txdata
        .iter()
        .find(|transaction| {
            transaction
                .input
                .iter()
                .any(|input| input.previous_output == funding)
        })
        .map(bitcoin::Transaction::compute_txid)
}

/// What a search for the spender of a Bitcoin output found.
#[derive(Debug, Eq, PartialEq)]
struct SpendSearch {
    /// The spender and its depth, one for the tip.
    spender: Option<(bitcoin::Txid, u32)>,
    /// The block `required` deep, once the search got that far.
    at_required: Option<bitcoin::BlockHash>,
}

/// Search the `required` blocks from `tip` down for the spender of
/// `funding`. `read` fetches a block that `scanned` does not hold yet. A
/// block does not change, so the next search, from a tip a few blocks
/// higher, reads only the new ones: `scanned` keeps the blocks this one
/// went through, and no others.
fn search_spend(
    scanned: &mut HashMap<(bitcoin::OutPoint, bitcoin::BlockHash), ScannedBlock>,
    funding: bitcoin::OutPoint,
    tip: bitcoin::BlockHash,
    required: u32,
    mut read: impl FnMut(&bitcoin::BlockHash) -> Result<bitcoin::Block, RuntimeError>,
) -> Result<SpendSearch, RuntimeError> {
    use bitcoin::hashes::Hash as _;
    let mut hash = tip;
    let mut search = SpendSearch {
        spender: None,
        at_required: None,
    };
    let mut went = Vec::new();
    for depth in 1..=required {
        if depth == required {
            search.at_required = Some(hash);
        }
        let block = match scanned.get(&(funding, hash)) {
            Some(block) => *block,
            None => {
                let block = read(&hash)?;
                let previous = block.header.prev_blockhash;
                let found = ScannedBlock {
                    spender: spender_in_block(&block, funding),
                    previous: (previous != bitcoin::BlockHash::all_zeros()).then_some(previous),
                };
                scanned.insert((funding, hash), found);
                found
            }
        };
        went.push((funding, hash));
        if let Some(spender) = block.spender {
            search.spender = Some((spender, depth));
            break;
        }
        let Some(previous) = block.previous else {
            break;
        };
        hash = previous;
    }
    scanned.retain(|key, _| went.contains(key));
    Ok(search)
}

/// What the spend search found in a Bitcoin block: the funding output's
/// spender, if any, and the block's parent, unless it is the first.
#[derive(Clone, Copy, Debug)]
struct ScannedBlock {
    spender: Option<bitcoin::Txid>,
    previous: Option<bitcoin::BlockHash>,
}

/// A Bitcoin transaction's block once it was the required depth.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeepBlock {
    #[serde(with = "crate::session::wire::hex")]
    txid: Hash,
    block: String,
}

/// The momentum that confirmed a NoM block, such as an entry's Create or
/// one of the role's own sends, once the block had the required
/// confirmations.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeepMomentum {
    #[serde(with = "crate::session::wire::hex")]
    id: Hash,
    #[serde(with = "crate::session::wire::hex")]
    momentum: Hash,
    /// The momentum's height; zero in a note written before heights were
    /// kept.
    #[serde(default)]
    height: u64,
}

/// What a runtime watches for a deeper reorganization, kept in
/// `chain-watch-v1.json` beside the journal so a restart neither forgets a
/// block nor releases the sends it holds.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChainWatch {
    blocks: Vec<DeepBlock>,
    momentums: Vec<DeepMomentum>,
    /// A Bitcoin block at or above the one that holds the funding spend,
    /// once the spend was `bitcoin.confirmations` deep.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    spend: Option<String>,
    reorganized: Option<String>,
}

const CHAIN_WATCH: &str = "chain-watch-v1.json";

/// What the nodes say now about noted blocks and momentums.
pub(crate) trait Placement {
    /// The hash of the NoM momentum at `height`, or `None` when the node has
    /// none there yet.
    fn momentum_at(&self, height: u64) -> Result<Option<Hash>, RuntimeError>;
    /// The momentum that confirms NoM account block `hash`, if one does. Only
    /// for notes without a height.
    fn momentum_of(&self, hash: &Hash) -> Result<Option<Hash>, RuntimeError>;
    /// Whether Bitcoin block `hash` is in the node's active chain, or `None`
    /// without a Bitcoin node or when the node does not know the block.
    fn block_active(&self, hash: &str) -> Result<Option<bool>, RuntimeError>;
}

impl Placement for (&NomClient, Option<&BitcoinClient>) {
    fn momentum_at(&self, height: u64) -> Result<Option<Hash>, RuntimeError> {
        Ok(self.0.momentum_hash_at(height)?)
    }

    fn momentum_of(&self, hash: &Hash) -> Result<Option<Hash>, RuntimeError> {
        Ok(self
            .0
            .account_block(hash)?
            .and_then(|block| block.confirmation)
            .map(|confirmation| confirmation.momentum_hash))
    }

    fn block_active(&self, hash: &str) -> Result<Option<bool>, RuntimeError> {
        match self.1 {
            Some(node) => Ok(node.block_in_active_chain(hash)?),
            None => Ok(None),
        }
    }
}

/// Where a noted block or momentum stands.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Standing {
    /// Still in the chain.
    Holds,
    /// Gone from the chain: a reorganization deeper than the agreement's
    /// confirmations.
    Moved(String),
    /// The node cannot tell, for instance because it is behind.
    Unknown(String),
}

/// What a look at the chains found for the blocks and momentums a
/// session's runtime noted.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct Recheck {
    /// How many noted blocks and momentums are still in the chains.
    pub held: usize,
    /// One line for each that is not.
    pub lost: Vec<String>,
    /// One line for each the nodes could not answer for: a node that is
    /// behind, one that does not know the block, or no Bitcoin node.
    pub unknown: Vec<String>,
    /// The deeper reorganization the runtime itself saw, if it saw one.
    pub reorganized: Option<String>,
}

impl Recheck {
    /// Whether everything noted was checked and is still in the chains.
    pub fn holds(&self) -> bool {
        self.lost.is_empty() && self.unknown.is_empty() && self.reorganized.is_none()
    }
}

/// Compare what the runtime of the session in `directory` noted with the
/// chains as the nodes see them now, after the same node checks as a
/// runtime. A runtime stops watching once its session ends; this shows a
/// reorganization deeper than the agreement's confirmations that came
/// after. It opens the journal, so the session's runtime must have
/// stopped.
pub fn recheck(
    directory: &Path,
    nom: &NomClient,
    bitcoin: Option<&BitcoinClient>,
) -> Result<Recheck, RuntimeError> {
    let journal = SessionJournal::open(directory)?;
    // The checks read block headers, not the transaction index.
    check_nodes(&journal.session().terms(), nom, bitcoin, false)?;
    ChainWatch::load(directory)?.recheck(&(nom, bitcoin))
}

/// What a runtime does with a send it would hold after a reorganization,
/// once it has checked every note.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum BeforeHeldSend {
    /// Every note is still in the chains.
    Proceed,
    /// A note is gone: hold the send, and every such send after it, for
    /// this reason.
    Hold(String),
    /// A node cannot tell, or the check failed: try again next round.
    Wait(String),
}

pub(crate) fn before_held_send(report: Result<Recheck, RuntimeError>) -> BeforeHeldSend {
    match report {
        Ok(report) => match (report.lost.first(), report.unknown.first()) {
            (Some(line), _) => BeforeHeldSend::Hold(deeper(line)),
            (None, Some(line)) => BeforeHeldSend::Wait(line.clone()),
            (None, None) => BeforeHeldSend::Proceed,
        },
        Err(error) => BeforeHeldSend::Wait(format!("the noted blocks cannot be checked: {error}")),
    }
}

/// The reason a runtime gives for holding sends after `line`.
fn deeper(line: &str) -> String {
    format!(
        "{line}: a reorganization deeper than the agreement's confirmations; sends that commit \
         funds or reveal t are held"
    )
}

const MAX_CHAIN_WATCH: u64 = 64 * 1024;

/// How the noted spend block relates to the funding spend.
const SPEND_RELATION: &str = "at or above the funding spend";

impl ChainWatch {
    /// A watch in place of a file that could not be read. What it held is
    /// unknown, so sends that commit funds or reveal `t` are held.
    fn unreadable() -> Self {
        Self {
            reorganized: Some(format!(
                "{CHAIN_WATCH} could not be read, so what it noted is unknown; sends that \
                 commit funds or reveal t are held"
            )),
            ..Self::default()
        }
    }

    fn block(&self, txid: &Hash) -> Option<&str> {
        self.blocks
            .iter()
            .find(|deep| deep.txid == *txid)
            .map(|deep| deep.block.as_str())
    }

    fn momentum(&self, id: &Hash) -> Option<&DeepMomentum> {
        self.momentums.iter().find(|deep| deep.id == *id)
    }

    /// Where the noted momentum `deep` stands.
    fn momentum_standing(
        deep: &DeepMomentum,
        chains: &impl Placement,
    ) -> Result<Standing, RuntimeError> {
        let noted = format!(
            "momentum {} at height {}, which confirmed NoM block {},",
            short(&deep.momentum),
            deep.height,
            short(&deep.id),
        );
        if deep.height == 0 {
            return Ok(match chains.momentum_of(&deep.id)? {
                Some(momentum) if momentum == deep.momentum => Standing::Holds,
                Some(momentum) => Standing::Moved(format!(
                    "NoM block {} is no longer confirmed by momentum {}: momentum {} confirms it",
                    short(&deep.id),
                    short(&deep.momentum),
                    short(&momentum),
                )),
                // A node that is behind does not have the block yet.
                None => Standing::Unknown(format!(
                    "NoM block {} cannot be checked: the NoM node has no confirmed block by \
                     that hash",
                    short(&deep.id),
                )),
            });
        }
        Ok(match chains.momentum_at(deep.height)? {
            Some(momentum) if momentum == deep.momentum => Standing::Holds,
            Some(momentum) => Standing::Moved(format!(
                "{noted} is no longer in the chain: momentum {} is at that height",
                short(&momentum),
            )),
            None => Standing::Unknown(format!(
                "{noted} cannot be checked: the NoM node has no momentum at that height"
            )),
        })
    }

    /// Where noted Bitcoin `block` stands. `relation` says what it held,
    /// such as "which held transaction ...".
    fn block_standing(
        relation: &str,
        block: &str,
        chains: &impl Placement,
    ) -> Result<Standing, RuntimeError> {
        let label = &block[..block.len().min(16)];
        Ok(match chains.block_active(block)? {
            Some(true) => Standing::Holds,
            Some(false) => Standing::Moved(format!(
                "Bitcoin block {label}, {relation}, is no longer in the active chain"
            )),
            None => Standing::Unknown(format!(
                "Bitcoin block {label}, {relation}, cannot be checked: the Bitcoin node does not \
                 know it or has not reached its height, or there is none"
            )),
        })
    }

    /// See [`recheck`].
    pub(crate) fn recheck(&self, chains: &impl Placement) -> Result<Recheck, RuntimeError> {
        let mut report = Recheck {
            reorganized: self.reorganized.clone(),
            ..Recheck::default()
        };
        let momentums = self
            .momentums
            .iter()
            .map(|deep| Self::momentum_standing(deep, chains));
        let blocks = self.blocks.iter().map(|deep| {
            let relation = format!(
                "which held transaction {}",
                &crate::btc::txid_text(&deep.txid)[..12]
            );
            Self::block_standing(&relation, &deep.block, chains)
        });
        let spend = self
            .spend
            .iter()
            .map(|block| Self::block_standing(SPEND_RELATION, block, chains));
        for standing in momentums.chain(blocks).chain(spend) {
            match standing? {
                Standing::Holds => report.held += 1,
                Standing::Moved(line) => report.lost.push(line),
                Standing::Unknown(line) => report.unknown.push(line),
            }
        }
        Ok(report)
    }

    /// The file in `directory`, or an empty watch when there is none. A
    /// file that is not private, too large or malformed is refused.
    pub(crate) fn load(directory: &Path) -> Result<Self, RuntimeError> {
        let path = directory.join(CHAIN_WATCH);
        let file = match crate::files::private_file_options().open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            // A symbolic link, for one, cannot be opened.
            Err(_) => return Err(RuntimeError::ChainWatch),
        };
        let info = file.metadata().map_err(|_| RuntimeError::ChainWatch)?;
        if !crate::files::private_regular(&info) || info.len() > MAX_CHAIN_WATCH {
            return Err(RuntimeError::ChainWatch);
        }
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut std::io::Read::take(file, MAX_CHAIN_WATCH), &mut bytes)
            .map_err(|_| RuntimeError::ChainWatch)?;
        serde_json::from_slice(&bytes).map_err(|_| RuntimeError::ChainWatch)
    }

    /// Replace the file in `directory`: write a private temporary file,
    /// sync it, rename it over the old one and sync the directory.
    pub(crate) fn save(&self, directory: &Path) -> Result<(), RuntimeError> {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        let bytes = serde_json::to_vec(self).map_err(|_| RuntimeError::ChainWatch)?;
        let temporary = directory.join(format!(".{CHAIN_WATCH}.tmp"));
        let _ = std::fs::remove_file(&temporary);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temporary)
            .map_err(RuntimeError::ChainWatchFile)?;
        #[cfg(test)]
        if crate::simulated::written_of(&bytes).is_some() {
            let full = std::io::ErrorKind::StorageFull;
            return Err(RuntimeError::ChainWatchFile(full.into()));
        }
        file.write_all(&bytes)
            .map_err(RuntimeError::ChainWatchFile)?;
        file.sync_all().map_err(RuntimeError::ChainWatchFile)?;
        std::fs::rename(&temporary, directory.join(CHAIN_WATCH))
            .map_err(RuntimeError::ChainWatchFile)?;
        crate::files::open_directory(directory)
            .and_then(|directory| directory.sync_all())
            .map_err(RuntimeError::ChainWatchFile)
    }
}

/// The funding transaction `role` broadcasts again when its node has lost
/// transaction `txid`: Alice's own prepared funding with that txid. Bob
/// never broadcasts Alice's funding.
pub(crate) fn funding_to_restore<'a>(
    role: Role,
    prepared: &'a [crate::session::journal::PreparedSend],
    txid: &Hash,
) -> Option<&'a crate::session::journal::PreparedSend> {
    if role != Role::Alice {
        return None;
    }
    prepared
        .iter()
        .find(|send| send.intent == Intent::FundBitcoin && send.hash == *txid)
}

/// What bounds the fee of a prepared Bitcoin send. Only a claim or refund,
/// whose fee the agreement fixes, goes out without the RPC's fee-rate
/// ceiling; any other send, Alice's wallet-built funding among them, keeps
/// it.
pub(crate) fn fee_limit(intent: Intent) -> FeeLimit {
    match intent {
        Intent::ClaimBitcoin | Intent::RefundBitcoin => FeeLimit::Engine,
        _ => FeeLimit::Node,
    }
}

/// The sends a runtime holds once it has seen such a reorganization: those
/// that commit funds or reveal `t`, which assume the chain is final. Claims,
/// refunds and Reclaims still protect the party.
pub(crate) fn holds_after_reorganization(publish: Publish, role: Role) -> bool {
    match publish {
        Publish::Create { .. } | Publish::FundBitcoin => true,
        Publish::Unlock { .. } => role == Role::Alice,
        Publish::Reclaim { .. } | Publish::ClaimBitcoin { .. } | Publish::RefundBitcoin => false,
    }
}

/// Whether `block` is confirmed by at least `required` momentums.
pub(crate) fn deep_enough(block: Option<&ObservedBlock>, required: u64) -> bool {
    block
        .and_then(|block| block.confirmation.as_ref())
        .is_some_and(|confirmation| confirmation.confirmations >= required)
}

/// The lowest height of the unconfirmed blocks at the top of an account
/// chain whose frontier block is at `frontier`. When the chain has none, the
/// height after the frontier. Momentums confirm an account's blocks in height
/// order, so its unconfirmed blocks are always the top of its chain.
/// `read(start, count)` returns the blocks from `start` on. It is called from
/// the frontier down, one page at a time, until a page holds a confirmed
/// block.
pub(crate) fn unconfirmed_tail<E>(
    frontier: Option<u64>,
    read: impl FnMut(u64, u64) -> Result<Vec<ObservedBlock>, E>,
) -> Result<u64, E> {
    let is_confirmed = |block: &ObservedBlock| block.confirmation.is_some();
    seek::height_above(frontier, read, is_confirmed, usize::MAX)
}

/// The first unreceived send from the PTLC contract, reading every page that
/// `page` returns. Sends from other accounts, such as dust, may come first and
/// must not hide a payout.
pub(crate) fn first_payout(
    mut page: impl FnMut(u32) -> Result<Vec<ObservedBlock>, RuntimeError>,
    accept: impl Fn(&ObservedBlock) -> bool,
) -> Result<Option<Hash>, RuntimeError> {
    for index in 0..UNRECEIVED_PAGES {
        let blocks = page(index)?;
        let full = blocks.len() >= UNRECEIVED_PAGE as usize;
        if let Some(payout) = blocks
            .into_iter()
            .find(|block| sender(block) == Some(PTLC_CONTRACT) && accept(block))
        {
            return Ok(Some(payout.hash));
        }
        if !full {
            break;
        }
    }
    Ok(None)
}

/// The round's time `now` advanced by the whole seconds since `started`, the
/// moment the round began: everything the round did before a block was
/// ready, its node reads and its proof of work included.
fn later(now: i64, started: Instant) -> i64 {
    now.saturating_add(i64::try_from(since(started).as_secs()).unwrap_or(i64::MAX))
}

/// The monotonic clock, or that of a test's simulated world.
pub(crate) fn clock() -> Instant {
    #[cfg(test)]
    return crate::simulated::now();
    #[cfg(not(test))]
    Instant::now()
}

pub(crate) fn since(started: Instant) -> Duration {
    clock().saturating_duration_since(started)
}

/// [`pow::solve`] on every core, for at most `limit`.
fn solve(data: &Hash, difficulty: u64, start: u64, limit: Duration) -> pow::Work {
    #[cfg(test)]
    if let Some(found) = crate::simulated::solve(data, difficulty, start, limit) {
        return found;
    }
    let threads = thread::available_parallelism().map_or(1, NonZeroUsize::get);
    pow::solve(data, difficulty, start, threads, Instant::now() + limit)
}

fn json(block: &ObservedBlock) -> Option<Value> {
    serde_json::from_str(block.json.get()).ok()
}

/// Whether the send `block` pays one of `proceeds`, a token and an amount.
pub(crate) fn pays(block: &ObservedBlock, proceeds: &[(crate::nom::TokenStandard, u128)]) -> bool {
    json(block).is_some_and(|json| pays_one_of(&json, proceeds))
}

/// Whether `block` receives a send of the PTLC contract that pays one of
/// `proceeds`. The node shows the send that a receive is paired with.
fn receives_a_leg(block: &ObservedBlock, proceeds: &[(crate::nom::TokenStandard, u128)]) -> bool {
    json(block).is_some_and(|json| {
        let send = &json["pairedAccountBlock"];
        json["blockType"].as_u64() == Some(USER_RECEIVE)
            && send["address"].as_str() == Some(&crate::nom::encode::address(&PTLC_CONTRACT))
            && pays_one_of(send, proceeds)
    })
}

fn pays_one_of(json: &Value, proceeds: &[(crate::nom::TokenStandard, u128)]) -> bool {
    let token = json["tokenStandard"]
        .as_str()
        .and_then(|token| as_bech32::<10>(token, "zts").ok());
    let amount = json["amount"]
        .as_str()
        .and_then(|amount| amount.parse::<u128>().ok());
    match (token, amount) {
        (Some(token), Some(amount)) => proceeds.contains(&(token, amount)),
        _ => false,
    }
}

fn sender(block: &ObservedBlock) -> Option<Address> {
    as_bech32(json(block)?["address"].as_str()?, "z").ok()
}

/// An Unlock or ProxyUnlock of entry `id` in `block`, from any sender. The
/// session decides whether it reveals the secret and whom it would pay. It
/// counts as confirmed under `required` momentums.
fn unlock_event(leg: LegId, id: &Hash, block: &ObservedBlock, required: u64) -> Option<Event> {
    let json = json(block)?;
    if json["blockType"].as_u64()? != USER_SEND
        || as_bech32::<20>(json["toAddress"].as_str()?, "z").ok()? != PTLC_CONTRACT
    {
        return None;
    }
    let sender = as_bech32::<20>(json["address"].as_str()?, "z").ok()?;
    let data = match json["data"].as_str() {
        Some(text) => decode64(text).ok()?,
        None => Vec::new(),
    };
    if abi::decode_unlock(&data)?.id != *id {
        return None;
    }
    Some(Event::UnlockSend {
        leg,
        hash: block.hash,
        sender,
        amount: as_amount(json["amount"].as_str()?).ok()?,
        data,
        confirmed_at: block
            .confirmation
            .as_ref()
            .filter(|confirmation| confirmation.confirmations >= required)
            .map(|confirmation| confirmation.momentum_timestamp),
    })
}

impl From<HttpError> for RuntimeError {
    fn from(error: HttpError) -> Self {
        Self::Chain(NomError::Http(error))
    }
}

#[cfg(test)]
mod tests;
