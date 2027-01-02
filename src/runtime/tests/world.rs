//! Whole swaps between two real runtimes in a simulated world.
//!
//! Alice and Bob each run a [`Runtime`] as the command does, with a journal,
//! keys and a clock of their own. Their nodes are models (`nom`), and so are
//! the messages between them, the time, the random source and the hash rate
//! (`crate::simulated`). A run follows from its seed alone, so one that fails
//! can be repeated. In some runs, one of the two is no runtime but a `rogue`.
//!
//! The world does not wait for a round. Each call of a node takes some time,
//! and meanwhile momentums come, blocks arrive, branches lose and nodes fail.
//! A process can be killed at any call, before the node carried it out or
//! after.

mod bitcoin;
mod by_hand;
mod clocks;
mod contract;
mod disk;
mod further;
mod hung;
mod margins;
mod nom;
mod offer;
mod older;
mod replayed;
mod rogue;
mod slow;
mod trial;
mod twice;
mod unlisted;
mod unseen;
mod v1a;
mod v1b;

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, HashSet},
    io,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    path::PathBuf,
    rc::Rc,
    time::{Duration, Instant},
};

use serde_json::{Value, json};

use super::super::{
    Runtime, RuntimeError,
    bump::Bump,
    keystore::{BitcoinOutput, Keystore},
    mailbox::{Check, Transport},
    spread,
};
use crate::{
    btc::{BitcoinClient, MIN_VERSION},
    http::{HttpError, Limits, Response},
    nom::{
        Address, Hash,
        abi::{self, PointType},
        block::Account,
        client::NomClient,
        encode,
    },
    peer::envelope::Envelope,
    session::{
        Action, Intent, Role, Summary,
        agreement::{BitcoinNetwork, Terms},
        journal::{JournalError, SessionJournal},
        tests::{Rng, bitcoin_swap::x_only, directory},
    },
    simulated::{self, DOMAIN},
};
use bitcoin::Bitcoin;
use contract::End;
use nom::Nom;
use rogue::Rogue;

const GENESIS: Hash = [0x47; 32];
/// When every world begins, in seconds.
const START: i64 = 1_800_000_000;
/// How long a node takes to answer, and how long a message to it is on its
/// way, in milliseconds. A slow one takes seconds.
const QUICK: (i64, i64) = (1, 40);
const NEVER: u64 = u64::MAX;

const PARTIES: [Role; 2] = [Role::Alice, Role::Bob];

/// Something that goes wrong for a while.
#[derive(Clone, Copy, Debug)]
enum Fault {
    /// The process of a party is killed after so many calls, and is away.
    Kill {
        role: Role,
        calls: u64,
        after: bool,
    },
    /// The party's node stops, and loses its pool.
    NodeStops(Role),
    /// The party's node takes every call and gives no answer. Once it is back, it
    /// carries out what it was sent, in any order. Or its Bitcoin node does.
    NodeHangs(Role),
    BitcoinHangs(Role),
    /// The party's node loses every peer.
    NodeCutOff(Role),
    /// The same, and the node is that of one of so many pillars: in its slots it
    /// goes on with a branch of its own. Then somebody puts it back on the chain.
    OwnBranch(Role, i64),
    /// The party's node loses every peer that is a pillar. It still follows the
    /// chain, but its blocks get nowhere.
    NoPillar(Role),
    /// The nodes split into two sides with a pillar each: one has the
    /// parties' nodes that are named.
    Split {
        alice: bool,
        bob: bool,
    },
    /// The same, but the connections stay: what a node sends to the other side
    /// arrives when this is over.
    Late {
        alice: bool,
        bob: bool,
    },
    /// The calls of a party take so many seconds at most.
    Slow(Role, i64),
    /// One call of a party in so many is lost, or its answer is.
    Lossy(Role, u64),
    /// No pillar makes a momentum.
    Quiet,
    /// The momentums are full of blocks that pay so many thousandths of the
    /// price.
    Full(u64),
    /// Others fill the pools of the nodes, each time within so many milliseconds.
    /// Those of go-zenon-v1 then forget what came first.
    FullPools(i64),
    /// The parties' messages are lost.
    NoMail,
    /// The party's Bitcoin node stops, or loses its peers.
    BitcoinStops(Role),
    BitcoinCutOff(Role),
    /// The disk with the party's session directory is full.
    DiskFull(Role),
}

/// When something begins to go wrong.
#[derive(Clone, Copy, Debug)]
enum When {
    /// So many milliseconds after the calm.
    Later(i64),
    /// So many milliseconds after the party's NoM node takes its next new call
    /// of the contract but `skip`, or its Bitcoin node a new funding, claim or
    /// refund. That is when it matters most. If none comes for long
    /// ([`Plan::patience`]), it begins all the same.
    Publishes { role: Role, skip: u32, after: i64 },
}

/// A time in which things go wrong, often several at once. Some calm follows.
#[derive(Clone, Debug)]
struct Trouble {
    when: When,
    /// From when until when each lasts, in milliseconds from the beginning.
    faults: Vec<(i64, i64, Fault)>,
}

/// How the node behaves that only gets the parties' blocks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum More {
    Fine,
    /// It does not answer.
    Hangs,
    /// Every answer takes this many milliseconds.
    Slow(i64),
    /// It is on another chain.
    Elsewhere,
    /// It takes no block, and says so after this many milliseconds.
    Refuses(i64),
    /// It takes none either, and says so with [`FORGED`].
    Forges,
    /// It has found no other node since the chain began.
    Alone,
    /// It adds so many bytes to each Unlock that it shows.
    Pads(usize),
    /// Each list that begins at one of these heights fails.
    Fails(u64, u64),
    /// Each list that it gives is full of false Unlocks of this entry, so many,
    /// and it says that the contract is as high as can be.
    Floods(usize, Hash),
}

/// What a node answers that wants to be taken for the party's own program.
const FORGED: &str = "no\r\n2026-01-01 00:00:00 alice: done\u{1b}[2J";

/// The time of the only momentum that a node has which found no other one.
const FIRST: i64 = 1_767_225_600;

/// The Bitcoin network of a v1b run.
struct BitcoinPlan {
    /// So many blocks are final. A branch that loses is shorter.
    depth: u32,
    /// How many seconds a block takes on average.
    spacing: i64,
    /// The least and the most that a place in a block costs, in sat/vB.
    prices: (i64, i64),
    /// One block in so many ends a branch that loses.
    branches: u64,
    /// How each party bumps its claim or refund.
    bumps: [Option<Bump>; 2],
    /// Which nodes, of Alice, Bob and the miners, are Bitcoin Core 28.0. The
    /// others are 32.1.
    old: [bool; 3],
}

/// How a run goes: everything that its seed decides beforehand.
struct Plan {
    terms: Terms,
    /// So many momentums are final. A branch that loses is shorter.
    depth: u64,
    bitcoin: Option<BitcoinPlan>,
    pillars: usize,
    /// To how many pillars each party's node is connected. Another node that
    /// is no pillar is a peer of both.
    near: [usize; 2],
    /// Whether the parties' nodes are peers of each other.
    neighbors: bool,
    /// Which parties give their blocks to the node that is no pillar too.
    further: [bool; 2],
    /// From when until when Alice's node has no pillar for a peer, or no peer at
    /// all, in milliseconds. That lasts longer than any trouble.
    lonely: Option<(i64, i64, Fault)>,
    /// Whether the parties do without trials of the way into the chain.
    no_trials: bool,
    /// One slot in so many stays without a momentum.
    missed: u64,
    /// The plasma of the QSR fused for each party.
    fused: [u64; 2],
    /// How many hashes a second each party finds.
    hashes: [u64; 2],
    /// How many seconds the parties' clocks are ahead.
    ahead: [i64; 2],
    /// When a party's clock is off by more, in milliseconds from when until when:
    /// whose, and by how many seconds.
    clocks: Vec<(i64, i64, Role, i64)>,
    /// How many seconds pass between two rounds of a party.
    poll: [i64; 2],
    troubles: Vec<Trouble>,
    /// How many milliseconds a trouble waits for a party to publish something.
    patience: i64,
    /// The times in which a party may have to be quick, in milliseconds, and
    /// how much calm follows a trouble that ends in one, or shortly before.
    careful: Vec<(i64, i64)>,
    calm: i64,
    /// When each party stops for long, and when it comes back, in
    /// milliseconds.
    away: [Option<(When, i64)>; 2],
    /// So many seconds before Bob's entry expires, someone else unlocks it with
    /// Alice's witness, as she could do herself against her own rules. So Bob
    /// learns `t` as late as he can. She sends no Unlock of her own then.
    stranger: Option<i64>,
    /// Which parties do not look after themselves: they are away when they
    /// should not be.
    careless: [bool; 2],
    /// Whether about half of the NoM nodes are go-zenon-v1, or all of them. The
    /// seed says which, and in which troubles others fill their pools.
    renewed: bool,
    /// Until when the world goes on at most, in seconds.
    end: i64,
}

/// What unwinds a process that is killed.
struct Killed;

/// When the process of a party is killed next.
#[derive(Clone, Copy)]
struct Kill {
    /// So many calls from now.
    calls: u64,
    /// Whether the node still carries out the call.
    after: bool,
}

/// One party, but for its process.
struct Party {
    folder: PathBuf,
    account: Address,
    /// Its NoM node.
    node: usize,
    kill: Option<Kill>,
    /// When it goes away for long, once nothing of it is at risk, and when it
    /// comes back.
    leaves: Option<(When, i64)>,
    /// Its process does not start before then, in milliseconds.
    back: i64,
    /// Its process is killed right when its node takes its Unlock.
    dies_unlocking: bool,
    /// The answers to what it publishes are lost.
    muted: bool,
    /// Its Unlock is out and not confirmed.
    exposed: bool,
    /// When its first Unlock went out.
    unlocked_at: Option<i64>,
    /// How many new calls of the contract its node took, and when it took the
    /// last one.
    published: u32,
    published_at: i64,
    /// How many milliseconds a call takes on its way there, and back.
    calls_take: (i64, i64),
    /// One call in so many is lost, or its answer is.
    loses: u64,
    /// Whether its NoM node hangs, and its Bitcoin node, the calls that wait
    /// there, and what came of the last one once the node was back.
    hangs: [bool; 2],
    waiting: [Vec<(String, Value)>; 2],
    late: [Option<Outcome>; 2],
    /// Calls to lock a coin that its wallet carries out only from then on, or
    /// just before it chooses coins again.
    laggards: Vec<(Option<i64>, Value)>,
    /// Whether its disk is full.
    is_full: bool,
}

/// The result of a node's call, or its error.
type Outcome = Result<Value, (i64, String)>;

struct World {
    /// When the world began by the thread's own clock.
    began: Instant,
    plan: Plan,
    nom: Nom,
    bitcoin: Option<Bitcoin>,
    parties: [Party; 2],
    /// Whose turn it is, or was last.
    acts: Role,
    /// Messages on their way, by when they arrive.
    mail: BTreeMap<(i64, u64), (Role, Envelope)>,
    posted: u64,
    /// How many milliseconds a message between the parties takes, and whether
    /// it is lost.
    mail_takes: (i64, i64),
    no_mail: bool,
    /// The node that only gets the parties' blocks, how it behaves, and how
    /// many calls it got.
    more_at: usize,
    more: More,
    asked: u32,
    /// The call at which Alice's Bitcoin node begins to hang, and for how long.
    hangs_at: Option<(&'static str, i64)>,
    /// Whose own node does not list the blocks of these accounts. It still gives
    /// one at a time.
    hides: Option<(Role, Vec<Address>)>,
    /// Whose own node cannot list what waits for an account.
    lists_nothing: Option<Role>,
    /// Whose own node lists blocks without the other half of each.
    unpaired: Option<Role>,
    /// Whether Alice's first Unlock went out less than `confirm` before the
    /// expiry.
    shown_late: bool,
    /// What someone else will unlock Bob's entry with ([`Plan::stranger`]), and
    /// whether they have.
    witness: Option<Vec<u8>>,
    unlocked_by_other: bool,
    /// The entries by which a rogue pays its peer for nothing.
    gifts: Vec<Hash>,
    /// What came to pass, each thing once.
    events: BTreeSet<String>,
    /// Blocks that a party's node has taken.
    seen: HashSet<Hash>,
    /// The next trouble, and how many blocks its party had published before
    /// that was the next.
    trouble: usize,
    calm_until: i64,
    before: u32,
    /// The faults that have begun or will begin, with their times.
    faults: Vec<(i64, i64, Fault, bool)>,
    /// From when until when each trouble so far has lasted.
    lasted: Vec<(i64, i64)>,
    /// Whether [`Plan::lonely`] has begun.
    is_lonely: bool,
    rng: Rng,
    /// What happened, for a run that is looked at.
    story: Option<Vec<String>>,
}

type Shared = Rc<RefCell<World>>;

fn milliseconds(duration: Duration) -> i64 {
    i64::try_from(duration.as_millis()).unwrap()
}

impl World {
    /// The time in milliseconds.
    fn now(&self) -> i64 {
        START * 1_000 + milliseconds(simulated::now().duration_since(self.began))
    }

    fn tell(&mut self, what: impl FnOnce() -> String) {
        let at = self.now() as f64 / 1_000.0 - START as f64;
        if let Some(story) = &mut self.story {
            story.push(format!("{at:9.2} {}", what()));
        }
    }

    fn party(&mut self, role: Role) -> &mut Party {
        &mut self.parties[role as usize]
    }

    /// Let so many milliseconds pass.
    fn pass(&mut self, takes: i64) {
        simulated::advance(Duration::from_millis(takes.max(0) as u64));
        self.catch_up();
    }

    /// Let everything happen that does until now.
    fn catch_up(&mut self) {
        let now = self.now();
        while let Some(at) = self.next_change().filter(|at| *at <= now) {
            self.nom.advance(at.max(self.nom.now));
            self.change(at);
        }
        self.nom.advance(now);
        if let Some(bitcoin) = &mut self.bitcoin {
            bitcoin.advance(now);
        }
    }

    /// When the next trouble begins, if that is known yet.
    fn trouble_at(&self) -> Option<i64> {
        let trouble = self.plan.troubles.get(self.trouble)?;
        match trouble.when {
            When::Later(after) => Some(self.calm_until + after),
            When::Publishes { role, skip, .. } => {
                let party = &self.parties[role as usize];
                Some(match party.published > self.before + skip {
                    true => self.calm_until,
                    false => self.calm_until + self.plan.patience,
                })
            }
        }
    }

    /// When a fault begins or ends next, or a trouble.
    fn next_change(&self) -> Option<i64> {
        let begins = self
            .faults
            .iter()
            .filter(|fault| !fault.3)
            .map(|fault| fault.0);
        let ends = self
            .faults
            .iter()
            .filter(|fault| fault.3)
            .map(|fault| fault.1);
        let trouble = self.faults.is_empty().then(|| self.trouble_at()).flatten();
        begins
            .chain(ends)
            .chain(trouble)
            .chain(self.lonely_at())
            .min()
    }

    /// When [`Plan::lonely`] begins, or ends if it has begun.
    fn lonely_at(&self) -> Option<i64> {
        let (from, until, _) = self.plan.lonely?;
        Some(if self.is_lonely { until } else { from })
    }

    fn change(&mut self, at: i64) {
        if self.lonely_at() == Some(at) {
            self.is_lonely = !self.is_lonely;
            if let Some((_, until, fault @ Fault::OwnBranch(..))) = self.plan.lonely {
                match self.is_lonely {
                    true => self.begin(fault, until),
                    false => self.end(fault),
                }
            }
            let exposed = self.parties[0].exposed;
            match &mut self.plan.lonely {
                // Her Unlock is out, and no trial could have told her.
                Some((_, until, _)) if self.is_lonely && exposed => {
                    *until = (*until).min(at + 60_000);
                }
                Some(_) if self.is_lonely => {}
                over => *over = None,
            }
            let lonely = self.plan.lonely;
            self.tell(|| format!("Alice's node is lonely: {lonely:?}"));
            self.happened("Alice's node was lonely");
            self.link();
            return;
        }
        if self.faults.is_empty() {
            let trouble = self.plan.troubles[self.trouble].clone();
            self.trouble += 1;
            let from = match trouble.when {
                When::Later(_) => at,
                When::Publishes { after, .. } => self.now() + after,
            };
            let faults = trouble.faults.iter();
            self.faults.extend(
                faults.map(|(begin, end, fault)| (from + begin, from + end, *fault, false)),
            );
            let until = trouble.faults.iter().map(|(_, end, _)| from + end);
            self.lasted.push((from, until.max().unwrap()));
            return;
        }
        for index in 0..self.faults.len() {
            let (begins, ends, fault, begun) = self.faults[index];
            if !begun && begins <= at {
                self.faults[index].3 = true;
                let branches = matches!(fault, Fault::Split { .. } | Fault::Late { .. });
                if branches && !self.nom.agrees() {
                    // The branches of the last one would only get longer.
                    self.faults[index].1 = at;
                    continue;
                }
                self.tell(|| format!("{fault:?} for {:.1} s", (ends - begins) as f64 / 1e3));
                self.begin(fault, ends);
            }
        }
        let over = |fault: &(i64, i64, Fault, bool)| fault.3 && fault.1 <= at;
        let ended: Vec<_> = self.faults.extract_if(.., |fault| over(fault)).collect();
        for (_, _, fault, _) in ended {
            self.tell(|| format!("the end of {fault:?}"));
            self.end(fault);
        }
        self.link();
        if self.faults.is_empty() {
            let calm = self.plan.calm;
            let careful = |(from, until): &(i64, i64)| (from - calm..*until).contains(&at);
            let careful = self.plan.careful.iter().any(careful);
            self.calm_until = if careful { at + calm } else { at };
            if let Some(next) = self.plan.troubles.get(self.trouble)
                && let When::Publishes { role, .. } = next.when
            {
                self.before = self.parties[role as usize].published;
            }
        }
    }

    fn begin(&mut self, fault: Fault, until: i64) {
        let name = format!("{fault:?}");
        let name = name.split([' ', '(']).next().unwrap();
        self.happened(&format!("a trouble: {name}"));
        match fault {
            Fault::Kill { role, calls, after } => {
                let party = self.party(role);
                party.kill = Some(Kill { calls, after });
                party.back = party.back.max(until);
            }
            Fault::NodeStops(role) => {
                let node = self.party(role).node;
                self.nom.stop(node);
            }
            Fault::Late { alice, bob } => {
                let nodes = 0..self.plan.pillars + PARTIES.len() + 1;
                self.nom.late = Some(nodes.map(|node| self.side(node, alice, bob)).collect());
            }
            Fault::NodeHangs(role) => self.party(role).hangs[0] = true,
            Fault::BitcoinHangs(role) => self.party(role).hangs[1] = true,
            Fault::NodeCutOff(_) | Fault::NoPillar(_) | Fault::Split { .. } => {}
            Fault::OwnBranch(role, every) => {
                let node = self.party(role).node;
                self.nom.alone = Some((node, every));
            }
            Fault::Slow(role, most) => self.party(role).calls_take = (1, most * 1_000),
            Fault::Lossy(role, one_in) => self.party(role).loses = one_in,
            Fault::Quiet => self.nom.missed = 1,
            Fault::Full(pays) => {
                self.nom.traffic = nom::Traffic {
                    fused: 3_000,
                    work: 3_000,
                    pays,
                };
            }
            Fault::FullPools(within) => self.nom.fill_pools(Some(within)),
            Fault::NoMail => self.no_mail = true,
            Fault::BitcoinStops(role) => self.set_bitcoin(role, false, true),
            Fault::BitcoinCutOff(role) => self.set_bitcoin(role, true, false),
            Fault::DiskFull(role) => self.fill_the_disk(role, true),
        }
    }

    fn fill_the_disk(&mut self, role: Role, is_full: bool) {
        self.party(role).is_full = is_full;
        // The party whose turn it is may be in the middle of it.
        simulated::fill_the_disk(self.parties[self.acts as usize].is_full);
    }

    fn set_bitcoin(&mut self, role: Role, up: bool, linked: bool) {
        if let Some(bitcoin) = &mut self.bitcoin {
            bitcoin.set(role as usize, up, linked);
        }
    }

    fn end(&mut self, fault: Fault) {
        match fault {
            Fault::Kill { role, .. } => self.party(role).kill = None,
            Fault::NodeStops(role) => {
                let node = self.party(role).node;
                self.nom.start(node);
            }
            Fault::Late { .. } => self.nom.catch_up(),
            Fault::NodeHangs(role) => self.comes_back(role, "nom"),
            Fault::BitcoinHangs(role) => self.comes_back(role, "btc"),
            Fault::NodeCutOff(_) | Fault::NoPillar(_) | Fault::Split { .. } => {}
            Fault::OwnBranch(role, _) => {
                let node = self.party(role).node;
                self.nom.rejoins(node);
            }
            Fault::Slow(role, _) => self.party(role).calls_take = QUICK,
            Fault::Lossy(role, _) => self.party(role).loses = NEVER,
            Fault::Quiet => self.nom.missed = self.plan.missed,
            Fault::Full(_) => self.nom.traffic = nom::Traffic::default(),
            Fault::FullPools(_) => self.nom.fill_pools(None),
            Fault::NoMail => self.no_mail = false,
            Fault::BitcoinStops(role) | Fault::BitcoinCutOff(role) => {
                self.set_bitcoin(role, true, true);
            }
            Fault::DiskFull(role) => self.fill_the_disk(role, false),
        }
    }

    /// A node that hung carries out what waited, in any order. A lock can take
    /// longer than what is sent after it: Bitcoin Core lets it wait until the
    /// wallets have followed a new block.
    fn comes_back(&mut self, role: Role, chain: &str) {
        let index = usize::from(chain == "btc");
        self.party(role).hangs[index] = false;
        let calls = std::mem::take(&mut self.party(role).waiting[index]);
        let node = self.party(role).node;
        let mut waiting: Vec<_> = (0..calls.len()).collect();
        while !waiting.is_empty() {
            let next = self.rng.range(0, waiting.len() as i64 - 1) as usize;
            let next = waiting.swap_remove(next);
            let (method, params) = &calls[next];
            let is_last = next + 1 == calls.len();
            if method == "lockunspent" && params[0] == json!(false) && !is_last {
                let from = self.now() + self.rng.range(0, 90_000);
                let from = self.rng.one_in(2).then_some(from);
                self.party(role).laggards.push((from, params.clone()));
                continue;
            }
            let outcome = self.carry_out(role, chain, node, method, params);
            if is_last {
                self.party(role).late[index] = Some(outcome);
            }
        }
    }

    /// What the node does for a call. The world takes note of what goes out.
    fn carry_out(
        &mut self,
        role: Role,
        chain: &str,
        node: usize,
        method: &str,
        params: &Value,
    ) -> Outcome {
        let outcome = match &mut self.bitcoin {
            Some(bitcoin) if chain == "btc" => bitcoin.call(role as usize, method, params),
            _ => {
                let outcome = self.nom.call(node, method, params);
                outcome.map_err(|why| (-32_000, why.to_owned()))
            }
        };
        self.takes_note(role, method, params, &outcome);
        outcome
    }

    fn takes_note(&mut self, role: Role, method: &str, params: &Value, outcome: &Outcome) {
        if outcome.is_ok() && matches!(method, "sendrawtransaction" | "submitpackage") {
            // Of a package, the first one: a bump adds a child to it.
            let sent = params[0].as_str().or(params[0][0].as_str()).unwrap();
            self.spent(role, sent);
        }
        if method == "ledger.publishRawTransaction" {
            match outcome {
                Ok(_) => self.published(role, &params[0]),
                Err((_, why)) => self.tell(|| format!("{role:?}'s node refuses a block: {why}")),
            }
        }
    }

    fn owner(&self, node: usize) -> Option<Role> {
        let mut parties = PARTIES.into_iter();
        parties.find(|role| self.parties[*role as usize].node == node)
    }

    /// On which side of a split a node is. The first pillar is alone on its
    /// side, but for the parties' nodes that are named.
    fn side(&self, node: usize, alice: bool, bob: bool) -> bool {
        match self.owner(node) {
            Some(Role::Alice) => alice,
            Some(Role::Bob) => bob,
            None => node == 0,
        }
    }

    /// Whether a fault keeps two nodes apart.
    fn apart(&self, a: usize, b: usize) -> bool {
        let of = |role| self.owner(a) == Some(role) || self.owner(b) == Some(role);
        let pillar = a.min(b) < self.plan.pillars;
        let begun = self.faults.iter().filter(|fault| fault.3);
        let lonely = self.plan.lonely.filter(|_| self.is_lonely);
        let lonely = lonely.map(|(_, _, fault)| fault);
        begun
            .map(|fault| fault.2)
            .chain(lonely)
            .any(|fault| match fault {
                Fault::NodeCutOff(role) | Fault::OwnBranch(role, _) => of(role),
                Fault::NoPillar(role) => of(role) && pillar,
                Fault::Split { alice, bob } => self.side(a, alice, bob) != self.side(b, alice, bob),
                _ => false,
            })
    }

    /// Connect the nodes that should be, and no others. The pillars all know
    /// each other, and so does the node that is none. A party's node has some
    /// of them for peers.
    fn link(&mut self) {
        let pillars = self.plan.pillars;
        let observer = pillars + PARTIES.len();
        let near = PARTIES.map(|role| self.pillars_near(role));
        let mut links = Vec::new();
        for a in 0..pillars {
            links.extend((0..a).map(|b| (a, b)));
            links.push((observer, a));
        }
        for role in PARTIES {
            let node = self.parties[role as usize].node;
            let near = near[role as usize].iter();
            links.extend(near.map(|pillar| (node, *pillar)));
            links.push((node, observer));
        }
        if self.plan.neighbors {
            links.push((self.parties[0].node, self.parties[1].node));
        }
        for (a, b) in links {
            match self.apart(a, b) {
                true => self.nom.disconnect(a, b),
                false => self.nom.connect(a, b),
            }
        }
    }

    /// Count a call of `role`'s process. Returns whether it is killed there.
    fn killed(&mut self, role: Role, after: bool) -> bool {
        let now = self.now();
        let party = self.party(role);
        let (published, published_at) = (party.published, party.published_at);
        let due = |when: When| match when {
            When::Later(after) => now >= START * 1_000 + after,
            When::Publishes { skip, after, .. } => published > skip && now >= published_at + after,
        };
        if !party.exposed
            && let Some((_, back)) = party.leaves.take_if(|(leaves, _)| due(*leaves))
        {
            party.back = party.back.max(back);
            self.happened(&format!("{role:?} was away for long"));
            self.tell(|| {
                format!(
                    "{role:?} leaves until {:.0}",
                    back as f64 / 1e3 - START as f64
                )
            });
            return true;
        }
        let Some(kill) = party.kill.as_mut().filter(|kill| kill.after == after) else {
            return false;
        };
        if kill.calls > 0 {
            kill.calls -= 1;
            return false;
        }
        party.kill = None;
        self.happened(&format!("{role:?} was killed"));
        self.tell(|| format!("{role:?} is killed"));
        true
    }

    /// A party's Bitcoin node took this transaction from it.
    fn spent(&mut self, role: Role, transaction: &str) {
        let transaction: ::bitcoin::Transaction =
            ::bitcoin::consensus::encode::deserialize_hex(transaction).unwrap();
        // A child of a claim or a refund spends an output that is no script's.
        let bump = transaction.input[0].witness.len() == 1 && transaction.output.len() == 1;
        let txid = ::bitcoin::hashes::Hash::to_byte_array(transaction.compute_txid());
        let from_wallet = transaction.input[0].previous_output.txid == v1b::coin();
        if (!bump || from_wallet) && self.seen.insert(txid) {
            let now = self.now();
            let party = self.party(role);
            party.published += 1;
            party.published_at = now;
        }
    }

    /// A party's node took this block from it.
    fn published(&mut self, role: Role, block: &Value) {
        let hash = block["hash"].as_str().unwrap();
        self.tell(|| format!("{role:?}'s node has {}", &hash[..12]));
        if !self.seen.insert(crate::rpc::as_hex(hash).unwrap()) {
            return;
        }
        // A receive or a trial says nothing of how far the swap is.
        let data = block["data"].as_str();
        let Some(data) = data.and_then(|data| crate::rpc::decode64(data).ok()) else {
            return;
        };
        let now = self.now();
        let party = self.party(role);
        party.published += 1;
        party.published_at = now;
        let unlocks = data.starts_with(&crate::nom::abi::UNLOCK);
        if unlocks && std::mem::take(&mut party.dies_unlocking) {
            let (calls, after) = (0, true);
            party.kill = Some(Kill { calls, after });
        }
        let first = unlocks && !party.exposed;
        party.exposed |= unlocks;
        if unlocks && party.unlocked_at.is_none() {
            party.unlocked_at = Some(now);
            // Hers has to be confirmed before the expiry.
            let late = now > 1_000 * (self.first_expiry() - v1a::CONFIRM);
            self.shown_late |= late && role == Role::Alice;
        }
        // A block that a momentum took in the last ten minutes vouches for this
        // one, also if it got to a pillar by luck. In the random runs, what she
        // cannot know does not last.
        let random = !self.plan.troubles.is_empty();
        let vouched = role == Role::Alice && {
            let account = self.party(role).account;
            let taken = !self.nom.longest().ledger.chain(&account).is_empty();
            taken && now - 1_000 * self.nom.confirmed_at(&account) < 700_000
        };
        if first
            && random
            && vouched
            && self.is_lonely
            && let Some((from, until, fault)) = &mut self.plan.lonely
            // A node that is cut off for longer does not follow the chain.
            && (matches!(fault, Fault::NoPillar(_)) || now - *from < 1_000 * (v1a::CONFIRM + 60))
        {
            *until = (*until).min(now + 60_000);
        }
    }
}

impl World {
    /// The pillars that are peers of a party's node, not the same ones for both.
    fn pillars_near(&self, role: Role) -> Vec<usize> {
        let index = role as usize;
        let near = (0..self.plan.near[index]).map(|near| (near + index) % self.plan.pillars);
        near.collect()
    }

    /// Something came to pass in this run. A sweep says in how many runs it did,
    /// so that nothing in a plan stays idle without a word.
    fn happened(&mut self, what: &str) {
        self.events.insert(format!("[world] {what}"));
    }

    /// When Bob's entry expires, in seconds.
    fn first_expiry(&self) -> i64 {
        match &self.plan.terms {
            Terms::V1a(agreement) => agreement.short.expiry,
            Terms::V1b(agreement) => agreement.nom.expiry,
        }
    }

    /// Whether nothing is asked of how the run ends for a party. It was away when
    /// it should not have been, and came back too late to finish, if at all. Or
    /// it is Alice, and someone else has used her witness.
    fn excused(&self, role: Role) -> bool {
        self.plan.careless[role as usize] && self.came_too_late(role)
            || role == Role::Alice && self.unlocked_by_other
    }

    /// Whether a party came back so late that it could not finish, if at all.
    fn came_too_late(&self, role: Role) -> bool {
        let back = self.plan.away[role as usize].map_or(0, |(_, back)| back);
        // A refund waits for blocks, and may have to be bumped for that.
        let needs = if self.bitcoin.is_some() {
            14_400
        } else {
            1_800
        };
        back > 1_000 * (self.plan.end - needs)
    }

    /// What a party that is done relies on although a branch that is shorter
    /// than the agreed confirmations could still take it away.
    fn not_final(&self, role: Role) -> Option<&'static str> {
        let accounts = [role, role.peer()].map(|role| self.parties[role as usize].account);
        let confirmations = self.plan.terms.confirmations() as usize;
        let deep = self.nom.below(confirmations - 1);
        let now = &self.nom.longest().ledger;
        // The peer's Reclaim is no concern of this party.
        for (of, how) in [(0, End::Unlocked), (0, End::Reclaimed), (1, End::Unlocked)] {
            let count = |ledger: &nom::Ledger| {
                let ended = ledger.contract.ended.values();
                let own = ended.filter(|(entry, _)| entry.creator == accounts[of]);
                own.filter(|(_, end)| *end == how).count()
            };
            if count(now) != count(&deep) {
                return Some("relies on an entry whose end is not final");
            }
        }
        let received = |ledger: &nom::Ledger| {
            let blocks = ledger.chain(&accounts[0]).iter();
            blocks.filter(|block| block.receives()).count()
        };
        // Nobody has to stay for a gift.
        if self.gifts.is_empty() && received(now) != received(&deep) {
            return Some("relies on the receive of a payout that is not final");
        }
        let (Terms::V1b(agreement), Some(bitcoin)) = (&self.plan.terms, &self.bitcoin) else {
            return None;
        };
        // Bob relies on his claim, and Alice on her refund.
        let output = v1b::contract_output(agreement);
        let own = bitcoin.spender(output).is_some_and(|spend| {
            let is_refund = spend.input[0].witness.len() == 3;
            is_refund == (role == Role::Alice)
        });
        let depth = bitcoin.depth_of_spend(role as usize, output);
        let shallow = depth.is_none_or(|depth| depth < agreement.bitcoin.confirmations as usize);
        (own && shallow).then_some("relies on a spend of the bitcoin that is not final")
    }

    /// How many seconds more than `confirm` it took until the party's Unlock had
    /// its confirmations, from when the first one went out. A long wait for a
    /// momentum of a pillar that gets the party's blocks is bad luck. Once someone
    /// else's copy of it has ended the entry, nothing depends on its own any more.
    fn late_unlock(&self, role: Role) -> i64 {
        let party = &self.parties[role as usize];
        let at = self.nom.called_at(&party.account, &crate::nom::abi::UNLOCK);
        let (Some(at), Some(out)) = (at, party.unlocked_at) else {
            return 0;
        };
        let own = self.nom.longest().ledger.chain(&party.account).iter();
        let id = own
            .rev()
            .find_map(|block| Some(abi::decode_unlock(&block.data)?.id));
        let ended = id.and_then(|id| self.nom.unlocked_at(&id));
        let at = ended.map_or(at, |ended| at.min(ended));
        // `confirm` leaves time for one trouble. Near a deadline there is no
        // more than one, but at other times one can follow the other.
        // As many confirmations as `confirm` is meant for, not all those that a
        // rogue may have asked for.
        let deep = self.nom.time_at(at + self.plan.depth - 1);
        let out = out / 1_000;
        let met = self.lasted.iter().filter(|(from, until)| {
            from / 1_000 <= deep.min(out + v1a::CONFIRM) && until / 1_000 >= out
        });
        if met.count() > 1 {
            return 0;
        }
        let mut pillars = self.pillars_near(role);
        pillars.retain(|pillar| *pillar > 0 || self.nom.shuns != Some(party.account));
        let wait = self.nom.longest_wait(&pillars, out, self.nom.time_at(at));
        let luck = (wait - v1a::TROUBLE).max(0);
        (deep - out - v1a::CONFIRM - luck).max(0)
    }
}

/// Answer a request of a party to one of its nodes. `more` is the NoM node that
/// only gets its blocks.
fn request(
    world: &Shared,
    host: &str,
    body: &[u8],
    limits: &Limits,
) -> Result<Response, HttpError> {
    let (party, chain) = host.trim_end_matches(DOMAIN).split_once('-').unwrap();
    let role = match party {
        "alice" => Role::Alice,
        _ => Role::Bob,
    };
    let request: Value = serde_json::from_slice(body).unwrap();
    let method = request["method"].as_str().unwrap();
    let kill = || resume_unwind(Box::new(Killed));

    let mut at = world.borrow_mut();
    if chain == "btc" {
        let now = at.now();
        let (due, later) = std::mem::take(&mut at.party(role).laggards)
            .into_iter()
            .partition(|(from, _)| match from {
                Some(from) => *from <= now,
                None => method == "fundrawtransaction",
            });
        at.party(role).laggards = later;
        let due: Vec<(Option<i64>, Value)> = due;
        for (_, params) in due {
            let node = at.party(role).node;
            let _ = at.carry_out(role, chain, node, "lockunspent", &params);
        }
    }
    let (least, most) = at.party(role).calls_take;
    // How long the client waits. The nodes of `--also-rpc` have a rule of their own.
    let waits = match chain {
        "more" => i64::MAX,
        _ => limits.io_timeout.as_millis() as i64,
    };
    let there = at.rng.range(least, most).min(waits);
    at.pass(there);
    if at.killed(role, false) {
        drop(at);
        kill();
    }
    let lost = |at: &mut World| {
        // The client gives up.
        let waits = at.rng.range(1_000, 30_000);
        at.pass(waits);
        Err(HttpError::Io(io::ErrorKind::TimedOut.into()))
    };
    if let Some((_, lasts)) = at.hangs_at.filter(|(call, _)| *call == method)
        && (chain, role) == ("btc", Role::Alice)
    {
        at.hangs_at = None;
        let now = at.now();
        let fault = Fault::BitcoinHangs(role);
        at.faults.push((now, now + lasts, fault, false));
        at.catch_up();
    }
    let index = usize::from(chain == "btc");
    if chain != "more" && at.party(role).hangs[index] {
        let call = (method.to_owned(), request["params"].clone());
        at.party(role).waiting[index].push(call);
        at.party(role).late[index] = None;
        let mut left = waits - there;
        while at.party(role).hangs[index] && left > 0 {
            let step = left.min(1_000);
            at.pass(step);
            left -= step;
        }
        if at.killed(role, true) {
            drop(at);
            kill();
        }
        // The node is back in time for the client, or it is not.
        return match at.party(role).late[index].take() {
            Some(outcome) => Ok(answer(chain, &request["id"], outcome)),
            None => Err(HttpError::Io(io::ErrorKind::WouldBlock.into())),
        };
    }
    let (own, loses) = (at.party(role).node, at.party(role).loses);
    let node = match chain {
        "more" => at.more_at,
        _ => own,
    };
    let up = match &at.bitcoin {
        Some(bitcoin) if chain == "btc" => bitcoin.is_up(role as usize),
        _ => at.nom.is_up(node),
    };
    if !up {
        return Err(HttpError::Connect(io::ErrorKind::ConnectionRefused.into()));
    }
    if chain == "more" {
        at.asked += 1;
        match at.more {
            More::Hangs => {
                at.pass(spread::LIMITS.connect_timeout.as_millis() as i64);
                return Err(HttpError::Connect(io::ErrorKind::TimedOut.into()));
            }
            More::Slow(takes) | More::Refuses(takes) => at.pass(takes),
            More::Fine
            | More::Elsewhere
            | More::Forges
            | More::Alone
            | More::Pads(_)
            | More::Fails(..)
            | More::Floods(..) => {}
        }
    }
    if at.rng.one_in(loses) {
        return lost(&mut at);
    }
    let params = &request["params"];
    let gives = chain == "more" && method == "ledger.publishRawTransaction";
    let refusal = match at.more {
        More::Fails(from, to) if chain == "more" && method == "ledger.getAccountBlocksByHeight" => {
            let begins = params[1].as_u64().unwrap();
            (from..to)
                .contains(&begins)
                .then(|| (-32_000, "no such blocks".to_owned()))
        }
        More::Refuses(_) if gives => Some((-32_601, "not here".to_owned())),
        More::Forges if gives => Some((-32_000, format!("{FORGED}{}", "x".repeat(1 << 20)))),
        More::Alone if gives => Some((-32_000, "previous block is missing".to_owned())),
        _ => None,
    };
    let lists = chain == "nom" && method == "ledger.getAccountBlocksByHeight";
    let refusal = match &at.hides {
        Some((whose, accounts)) if *whose == role && lists && params[2] != json!(1) => {
            let mut hidden = accounts.iter().map(encode::address);
            let hides = hidden.any(|account| params[0] == json!(account));
            hides.then(|| (-32_000, "no such blocks".to_owned()))
        }
        _ if at.lists_nothing == Some(role)
            && chain == "nom"
            && method == "ledger.getUnreceivedBlocksByAddress" =>
        {
            Some((-32_000, "no such list".to_owned()))
        }
        _ => refusal,
    };
    let outcome = match refusal {
        // It does not take the block and say otherwise.
        Some(refusal) => {
            let refused = Err(refusal);
            at.takes_note(role, method, params, &refused);
            refused
        }
        None => at.carry_out(role, chain, node, method, params),
    };
    let outcome = match (chain, at.more, method) {
        ("more", More::Elsewhere, "ledger.getFrontierMomentum") => outcome.map(|mut head| {
            head["chainIdentifier"] = json!(nom::CHAIN + 1);
            head
        }),
        ("more", More::Alone, "ledger.getFrontierMomentum") => outcome.map(|mut head| {
            head["timestamp"] = json!(FIRST);
            head
        }),
        ("nom", _, "ledger.getAccountBlocksByHeight") if at.unpaired == Some(role) => {
            outcome.map(|mut answer| {
                for block in answer["list"].as_array_mut().into_iter().flatten() {
                    block["pairedAccountBlock"] = Value::Null;
                }
                answer
            })
        }
        ("more", More::Pads(_) | More::Floods(..), _) => {
            outcome.map(|answer| unseen::twisted(at.more, method, answer))
        }
        _ => outcome,
    };
    if at.killed(role, true) {
        drop(at);
        kill();
    }
    let muted = method == "ledger.publishRawTransaction" && at.party(role).muted;
    if at.rng.one_in(loses) || muted {
        return lost(&mut at);
    }
    let back = at.rng.range(least, most);
    if back > waits - there {
        at.pass(waits - there);
        return Err(HttpError::Io(io::ErrorKind::WouldBlock.into()));
    }
    at.pass(back);
    Ok(answer(chain, &request["id"], outcome))
}

/// How a node writes what came of a call.
fn answer(chain: &str, id: &Value, outcome: Outcome) -> Response {
    let answer = match (outcome, chain) {
        (Ok(result), "btc") => json!({"id": id, "result": result, "error": null}),
        (Ok(result), _) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
        (Err((code, message)), _) => json!({"jsonrpc": "2.0", "id": id, "result": null,
            "error": {"code": code, "message": message}}),
    };
    Response {
        status: 200,
        body: answer.to_string().into_bytes(),
    }
}

/// The messages between the parties.
struct Post {
    world: Shared,
    role: Role,
    /// Whether the runtime has said which envelopes it waits for.
    is_told: bool,
}

impl Transport for Post {
    fn send(&mut self, envelope: &Envelope) -> io::Result<()> {
        let mut at = self.world.borrow_mut();
        if at.killed(self.role, false) {
            drop(at);
            resume_unwind(Box::new(Killed));
        }
        if at.no_mail {
            return Ok(());
        }
        let (least, most) = at.mail_takes;
        let arrives = at.now() + at.rng.range(least, most);
        at.posted += 1;
        let number = at.posted;
        let to = self.role.peer();
        at.mail.insert((arrives, number), (to, envelope.clone()));
        Ok(())
    }

    fn receive(&mut self) -> io::Result<Vec<Envelope>> {
        let mut at = self.world.borrow_mut();
        let (now, role) = (at.now(), self.role);
        let mut here = Vec::new();
        at.mail.retain(|(arrives, _), (to, envelope)| {
            let arrived = *arrives <= now && *to == role;
            if arrived {
                here.push(envelope.clone());
            }
            !arrived
        });
        // The runtime has to see for itself that one is not from the peer, as
        // with a transport that leaves out nothing.
        assert!(self.is_told);
        Ok(here)
    }

    fn only(&mut self, _check: Check) {
        self.is_told = true;
    }
}

/// The cookie of a Bitcoin node, which only its owner may read.
fn write_cookie(path: &std::path::Path) {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};

    let mut options = std::fs::OpenOptions::new();
    let mut file = options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(b"__cookie__:model").unwrap();
}

/// A party's process.
struct Process {
    runtime: Option<Runtime<Post>>,
    /// When it does something next, in milliseconds.
    next: i64,
    /// What the runtime said when it was done, and when that was.
    finished: Option<Summary>,
    finished_at: i64,
    /// Whether it said that it has lost.
    lost: bool,
    /// What it relied on then although a branch could still take it away.
    not_final: Option<&'static str>,
    /// What the last round came to.
    last: String,
    /// Every note once.
    notes: Vec<String>,
}

struct Run {
    world: Shared,
    processes: [Process; 2],
    /// Who takes the place of one of the processes.
    rogue: Option<Rogue>,
    /// The thread stays in the world until the run is dropped.
    _stay: simulated::Stay,
}

impl Run {
    /// `plan` makes the plan once the keys are there.
    fn new(seed: u64, story: bool, plan: impl FnOnce(&mut Rng, [&Keystore; 2]) -> Plan) -> Self {
        let mut rng = Rng::new(seed);
        let shared: Rc<RefCell<Option<Shared>>> = Rc::default();
        let network = Rc::clone(&shared);
        let stay = simulated::enter(
            seed,
            Rc::new(move |host, body, limits| {
                let world = network.borrow().clone().unwrap();
                request(&world, host, body, limits)
            }),
        );
        let folders = [directory(), directory()];
        let keys = PARTIES.map(|role| {
            let account = crate::runtime::keystore::random().unwrap();
            let output = Some(BitcoinOutput {
                network: BitcoinNetwork::Signet,
                key: x_only(&[0x73 + role as u8; 32]),
            });
            Keystore::generate(&folders[role as usize], role, &account, output).unwrap()
        });
        let mut plan = plan(&mut rng, [&keys[0], &keys[1]]);
        let start = START * 1_000;
        let nodes = plan.pillars + PARTIES.len() + 1;
        let mut nom = Nom::new(plan.pillars, nodes, start, Rng::new(rng.next()));
        nom.longest_loser = plan.depth as usize - 1;
        nom.missed = plan.missed;
        if plan.renewed {
            // Of its own, so that the rest of the run is as without this.
            let mut rng = Rng::new(seed ^ 0x4afd_4209);
            let all = rng.one_in(4);
            for node in 0..nodes {
                if all || rng.one_in(2) {
                    nom.renew(node);
                }
            }
            for trouble in &mut plan.troubles {
                let lasts = 1_000 * rng.range(v1a::TROUBLE / 2, v1a::TROUBLE);
                let begins = rng.range(0, 1_000 * v1a::TROUBLE - lasts);
                let within = 1_000 * rng.range(0, 30);
                if rng.one_in(3) {
                    let full = Fault::FullPools(within);
                    trouble.faults.push((begins, begins + lasts, full));
                }
            }
        }
        let parties = PARTIES.map(|role| {
            let index = role as usize;
            write_cookie(&folders[index].join(".cookie"));
            let account = keys[index].account().address();
            nom.fused.insert(account, plan.fused[index]);
            SessionJournal::create(&folders[index], role, plan.terms.clone()).unwrap();
            Party {
                folder: folders[index].clone(),
                account,
                node: plan.pillars + index,
                kill: None,
                leaves: plan.away[index],
                back: start,
                dies_unlocking: false,
                muted: false,
                exposed: false,
                unlocked_at: None,
                published: 0,
                published_at: start,
                calls_take: QUICK,
                loses: NEVER,
                hangs: [false; 2],
                waiting: Default::default(),
                late: [None, None],
                laggards: Vec::new(),
                is_full: false,
            }
        });
        let bitcoin = v1b::network(&plan, start, Rng::new(rng.next()));
        let mut world = World {
            began: simulated::now(),
            plan,
            nom,
            bitcoin,
            parties,
            acts: Role::Alice,
            mail: BTreeMap::new(),
            posted: 0,
            mail_takes: (50, 3_000),
            no_mail: false,
            more_at: nodes - 1,
            more: More::Fine,
            asked: 0,
            hangs_at: None,
            hides: None,
            lists_nothing: None,
            unpaired: None,
            shown_late: false,
            witness: None,
            unlocked_by_other: false,
            gifts: Vec::new(),
            events: BTreeSet::new(),
            seen: HashSet::new(),
            trouble: 0,
            calm_until: start,
            before: 0,
            faults: Vec::new(),
            lasted: Vec::new(),
            is_lonely: false,
            rng: Rng::new(rng.next()),
            story: story.then(Vec::new),
        };
        world.link();
        let world = Rc::new(RefCell::new(world));
        *shared.borrow_mut() = Some(Rc::clone(&world));
        Self {
            processes: [0, 1].map(|index| Process {
                runtime: None,
                next: start + 1_000 * index,
                finished: None,
                finished_at: 0,
                lost: false,
                not_final: None,
                last: String::new(),
                notes: Vec::new(),
            }),
            world,
            rogue: None,
            _stay: stay,
        }
    }

    /// Let the party's process do what it does next: start, or a round.
    fn turn(&mut self, role: Role) {
        let index = role as usize;
        let world = &self.world;
        if let Some(rogue) = self.rogue.as_mut().filter(|rogue| rogue.role == role) {
            let mut world = world.borrow_mut();
            rogue.turn(&mut world);
            self.processes[index].next = world.now() + rogue.pause(&world);
            return;
        }
        let (folder, now, poll) = {
            let mut world = world.borrow_mut();
            simulated::hash_rate(world.plan.hashes[index]);
            world.acts = role;
            simulated::fill_the_disk(world.party(role).is_full);
            let at = world.now();
            let off = |clock: &&(i64, i64, Role, i64)| {
                clock.2 == role && (clock.0..clock.1).contains(&at)
            };
            let off: i64 = world
                .plan
                .clocks
                .iter()
                .filter(off)
                .map(|clock| clock.3)
                .sum();
            let now = at.div_euclid(1_000) + world.plan.ahead[index] + off;
            let poll = world.plan.poll[index] * 1_000;
            (world.party(role).folder.clone(), now, poll)
        };
        let process = &mut self.processes[index];
        let mut runtime = process.runtime.take();
        // A process that is killed is gone with everything it had.
        let done = catch_unwind(AssertUnwindSafe(|| match &mut runtime {
            Some(runtime) => runtime.round(now).map(Some),
            None => {
                let journal = SessionJournal::open(&folder)?;
                let keys = Keystore::open(&folder).unwrap();
                let url = |chain: &str| format!("http://{role:?}-{chain}{DOMAIN}").to_lowercase();
                let nom = NomClient::new(&url("nom"), Limits::default()).unwrap();
                let bumps = world.borrow().plan.bitcoin.as_ref().map(|plan| plan.bumps);
                let bitcoin = bumps.map(|_| {
                    let cookie = folder.join(".cookie");
                    BitcoinClient::new(&url("btc"), &cookie, Some("wallet")).unwrap()
                });
                let post = Post {
                    world: Rc::clone(world),
                    role,
                    is_told: false,
                };
                let mut started = Runtime::new(journal, keys, nom, bitcoin, post, now)?;
                if let Some(policy) = bumps.and_then(|bumps| bumps[index]) {
                    started.bump_spends(policy);
                }
                started.way.assumed = world.borrow().plan.no_trials;
                started.assumes_final = false;
                if role == Role::Alice && world.borrow().plan.stranger.is_some() {
                    started.withhold(Intent::UnlockShort);
                }
                if world.borrow().plan.further[index] {
                    let more = NomClient::new(&url("more"), spread::LIMITS).unwrap();
                    started.also_send_to(vec![more])?;
                }
                runtime = Some(started);
                Ok(None)
            }
        }));
        let mut world = world.borrow_mut();
        if let Some(runtime) = &mut runtime {
            for note in runtime.take_notes() {
                if process.notes.last() != Some(&note) {
                    world.tell(|| format!("{role:?}: {note}"));
                    process.notes.push(note);
                }
            }
            let sends = runtime.journal.prepared_sends();
            let unlock = [Intent::UnlockShort, Intent::UnlockLong];
            let confirmed = sends
                .iter()
                .any(|s| unlock.contains(&s.intent) && s.confirmed);
            if confirmed || runtime.session().summary().done {
                world.party(role).exposed = false;
            }
        }
        let came_to = match &done {
            Ok(Ok(progress)) => format!("{progress:?}"),
            Ok(Err(error)) => format!("{error}"),
            Err(_) => String::new(),
        };
        if came_to != process.last {
            world.tell(|| format!("{role:?}: {came_to}"));
            process.last = came_to;
        }
        let mut wait = poll;
        match done {
            Ok(Ok(progress)) => {
                if let Some(progress) = progress.filter(|progress| progress.finished()) {
                    world.tell(|| format!("{role:?} is done: {}", progress.summary));
                    process.finished = Some(progress.summary);
                    process.finished_at = world.now();
                    process.lost = progress.loss;
                    process.not_final = world.not_final(role);
                    return;
                }
            }
            Ok(Err(error)) => {
                let of_the_disk = matches!(error, RuntimeError::Journal(JournalError::Storage(_)));
                assert!(
                    of_the_disk
                        || !matches!(error, RuntimeError::Journal(_) | RuntimeError::Fault(_)),
                    "{role:?}: {error}"
                );
                let goes_on = |runtime: &Runtime<Post>| runtime.goes_on_after(&error);
                if !runtime.as_ref().is_some_and(goes_on) {
                    // Whoever runs it starts it again.
                    world.tell(|| format!("{role:?} stops: {error}"));
                    runtime = None;
                    wait = 20_000;
                }
            }
            Err(reason) if reason.is::<Killed>() => runtime = None,
            Err(reason) => resume_unwind(reason),
        }
        process.next = world.now() + wait;
        if runtime.is_none() {
            process.next = process.next.max(world.party(role).back);
        }
        process.runtime = runtime;
    }

    /// Run the world until both parties are done, or until its end.
    fn go(&mut self) {
        assert!(!self.until(|_| false));
    }

    /// Run the world until `there` holds after somebody's turn. Returns whether
    /// it did before both parties were done, or before the end.
    fn until(&mut self, there: impl Fn(&Self) -> bool) -> bool {
        let end = self.world.borrow().plan.end * 1_000;
        let peer = self.rogue.as_ref().map(|rogue| rogue.role.peer());
        loop {
            // A rogue is never done.
            if peer.is_some_and(|peer| self.processes[peer as usize].finished.is_some()) {
                return false;
            }
            let waiting = PARTIES.into_iter().filter(|role| {
                let process = &self.processes[*role as usize];
                process.finished.is_none()
            });
            let Some(role) = waiting.min_by_key(|role| self.processes[*role as usize].next) else {
                return false;
            };
            {
                let mut world = self.world.borrow_mut();
                // One that stays away for good is not waited for.
                let next = self.processes[role as usize].next.min(end + 1);
                let wait = next - world.now();
                world.pass(wait.max(0));
                if world.now() > end {
                    return false;
                }
            }
            self.turn(role);
            self.stranger_unlocks();
            if there(self) {
                return true;
            }
        }
    }

    /// What someone else has to call the contract with to unlock Bob's entry for
    /// Alice, once she could do so herself.
    fn witness(&self) -> Option<Vec<u8>> {
        let alice = self.processes[0].runtime.as_ref()?;
        let mut actions = alice.session().actions().into_iter();
        let publish = actions.find_map(|action| match action {
            Action::Publish(publish) => {
                (publish.intent() == Intent::UnlockShort).then_some(publish)
            }
            _ => None,
        })?;
        let (_, _, data) = alice.nom_call(publish).ok()?;
        let mut world = self.world.borrow_mut();
        let point = match &world.plan.terms {
            Terms::V1a(_) => PointType::Bip340,
            Terms::V1b(_) => PointType::Secp256k1Point,
        };
        let call = abi::decode_unlock(&data).unwrap();
        let to = world.party(Role::Alice).account;
        Some(abi::proxy_unlock(&call.id, &to, point, &call.witness).unwrap())
    }

    /// Someone else gets Alice's witness as soon as she has it, and unlocks Bob's
    /// entry when the plan says so.
    fn stranger_unlocks(&mut self) {
        let (left, knows) = {
            let world = self.world.borrow();
            let left = world.first_expiry() - world.now() / 1_000;
            if world.plan.stranger.is_none() || world.unlocked_by_other || left <= 0 {
                return;
            }
            (left, world.witness.is_some())
        };
        if !knows {
            let witness = self.witness();
            self.world.borrow_mut().witness = witness;
        }
        let mut world = self.world.borrow_mut();
        if world.plan.stranger >= Some(left)
            && let Some(data) = world.witness.clone()
        {
            world.unlocked_by_other = true;
            world.nom.stranger_calls(data);
            world.tell(|| "someone else unlocks Bob's entry for Alice".into());
            world.happened("someone else unlocked Bob's entry");
        }
    }

    /// Whether the party has noted something that begins like this.
    fn noted(&self, role: Role, note: &str) -> bool {
        let mut notes = self.processes[role as usize].notes.iter();
        notes.any(|other| other.starts_with(note))
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            for party in &self.world.borrow().parties {
                let _ = std::fs::remove_dir_all(&party.folder);
            }
        }
    }
}
