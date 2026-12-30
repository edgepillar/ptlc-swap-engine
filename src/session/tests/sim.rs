//! An in-memory NoM model and two test runtimes that drive journaled sessions.
//!
//! The model applies the contract rules of the MVP plan at the timestamp of
//! the momentum that confirms each send, in publish order: a Create is
//! refused at or after its expiry, an Unlock is refused at or after the expiry
//! and needs a valid BIP340 signature over the sender's fixed-recipient
//! message, and a Reclaim is refused before the expiry or from anyone but the
//! creator.
//!
//! A send is final once it is confirmed: it then has the agreement's
//! confirmations. The peer sees it from its publication on. With
//! reorganizations on, the nodes may forget it before it is final, and its
//! sender signs another one in its place ([`Blocks`], [`Reorgs`]).

use std::{collections::BTreeMap, path::PathBuf, thread};

use bitcoin::secp256k1::{Message, Secp256k1, XOnlyPublicKey, schnorr};
use ptlc_crypto_core::nom_unlock::FixedUnlock;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{status::Told, *};
use crate::{
    nom::abi::{self, PointType},
    runtime::{chain_lets, own_confirmations},
    session::{
        Action, Draft, Event, Intent, Publish, Session, Summary, Watch, Witness,
        journal::{PreparedSend, SessionJournal},
        message::Body,
    },
};

/// Seconds between two rounds of the simulation.
pub(super) const STEP: i64 = 10;

/// A seeded xorshift64* generator for reproducible random schedules.
#[derive(Clone, Debug)]
pub(crate) struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// A value in `low..=high`.
    pub fn range(&mut self, low: i64, high: i64) -> i64 {
        let span = u64::try_from(high - low).unwrap() + 1;
        low + i64::try_from(self.next() % span).unwrap()
    }

    /// True once in `n` draws on average.
    pub fn one_in(&mut self, n: u64) -> bool {
        self.next().is_multiple_of(n)
    }
}

/// NoM reorganizations shallower than the agreement's confirmations. Each
/// takes away one block that is not final yet: go-zenon forgets the blocks of
/// a momentum it rolls back, and those in its pool that acknowledge it. One
/// in three comes back: a node that still has it gets it confirmed.
pub(super) struct Reorgs {
    pub rng: Rng,
    /// One in so many blocks is dropped.
    pub one_in: u64,
    /// How many seconds after its publication, at least and at most.
    pub after: (i64, i64),
}

impl Reorgs {
    /// When a block published at `now` is dropped, if it is, and when its
    /// call is final. That is still within `confirm` seconds of the
    /// publication, if the sender signs another block in its place at once.
    /// A sender that is down until `back` has `confirm` seconds from then. An
    /// Unlock, which has to be final before its entry's `expiry`, is dropped
    /// only if that is in time.
    fn draw(
        &mut self,
        now: i64,
        confirm: i64,
        back: Option<i64>,
        expiry: Option<i64>,
    ) -> Option<(i64, i64)> {
        let from = back.unwrap_or(now);
        if back.is_some() && expiry.is_some_and(|expiry| from + confirm >= expiry)
            || !self.rng.one_in(self.one_in)
        {
            return None;
        }
        let dropped = now + self.rng.range(self.after.0, self.after.1);
        let again = dropped.max(from) + STEP;
        Some((dropped, self.rng.range(again, from + confirm)))
    }

    /// When a block that took the place of a dropped one at `now` is dropped
    /// in turn, if it is. That leaves its sender, who stays, two rounds for
    /// another one before the call is `due` to be final.
    fn draw_again(&mut self, now: i64, due: i64) -> Option<i64> {
        let first = now + self.after.0;
        let last = (now + self.after.1).min(due - 2 * STEP);
        (first <= last && self.rng.one_in(self.one_in)).then(|| self.rng.range(first, last))
    }
}

/// A block of a party's account chain that calls the contract.
#[derive(Clone, Debug)]
pub(super) struct Block<Op> {
    pub hash: Hash,
    pub sender: Address,
    pub op: Op,
    pub data: Vec<u8>,
    /// The timestamp of the momentum that will confirm the block.
    pub due: i64,
    pub confirmed: Option<i64>,
    /// Whether the nodes hold it, in a momentum or in their pools.
    pub held: bool,
    /// When a reorganization drops it.
    drops_at: Option<i64>,
    /// When it comes back after that.
    returns_at: Option<i64>,
    /// When it was dropped.
    pub dropped: Option<i64>,
}

/// Every block the parties published.
///
/// Publishing one again does nothing. A node offers a block to a connected
/// peer once, so one that the nodes dropped would wait in its sender's node
/// alone. Its sender signs another block for the same call. Both take the
/// same place on the account's chain, so at most one of them is confirmed.
pub(super) struct Blocks<Op> {
    pub list: Vec<Block<Op>>,
    /// Seconds from a publication to the confirming momentum: drawn between
    /// a least and a most for each call.
    pub delay: (Rng, i64, i64),
    /// The agreement's bound on that time.
    confirm: i64,
    pub reorgs: Option<Reorgs>,
}

impl<Op: Clone + PartialEq> Blocks<Op> {
    pub fn new(delay: (Rng, i64, i64), confirm: u64) -> Self {
        Self {
            list: Vec::new(),
            delay,
            confirm: i64::try_from(confirm).unwrap(),
            reorgs: None,
        }
    }

    /// Take a new block of `sender` at `now`, and return it. `back`: when the
    /// sender's runtime comes back, if it is down before the block is final.
    /// `expiry`: that of the entry an Unlock names.
    pub fn publish(
        &mut self,
        (hash, sender, op, data): (Hash, Address, Op, Vec<u8>),
        now: i64,
        back: Option<i64>,
        expiry: Option<i64>,
    ) -> Option<&mut Block<Op>> {
        if self.list.iter().any(|block| block.hash == hash) {
            return None;
        }
        let own = |block: &&Block<Op>| block.sender == sender;
        let mut due = None;
        for block in self.list.iter().filter(own).filter(|b| b.op == op) {
            assert!(!block.held, "two blocks for the same call");
            due = Some(block.due);
        }
        let (drops_at, due) = if let Some(due) = due {
            // In place of a dropped block, and final when that one would
            // have been.
            let due = due.max(now + 1);
            let reorgs = self.reorgs.as_mut().filter(|_| back.is_none());
            (reorgs.and_then(|reorgs| reorgs.draw_again(now, due)), due)
        } else {
            let (rng, low, high) = &mut self.delay;
            let delay = rng.range(*low, *high);
            let reorgs = self.reorgs.as_mut();
            let drawn = reorgs.and_then(|reorgs| reorgs.draw(now, self.confirm, back, expiry));
            let due = drawn.map_or(now + delay, |(_, due)| due);
            // An account's blocks are confirmed in order. One that no
            // momentum ever takes is not in the way of the next.
            let taken = self.list.iter().filter(own).map(|block| block.due);
            let after = taken.filter(|due| *due != i64::MAX).max();
            (
                drawn.map(|(dropped, _)| dropped),
                due.max(after.unwrap_or(due)),
            )
        };
        let returns_at = drops_at.and_then(|dropped| {
            let rng = &mut self.reorgs.as_mut()?.rng;
            rng.one_in(3).then(|| rng.range(dropped + 1, due))
        });
        self.list.push(Block {
            hash,
            sender,
            op,
            data,
            due,
            confirmed: None,
            held: true,
            drops_at,
            returns_at,
            dropped: None,
        });
        self.list.last_mut()
    }

    /// The reorganizations up to `now`. Then the blocks that momentums
    /// confirm up to `now`, in their order, as the contract receives them.
    pub fn advance(&mut self, now: i64) -> Vec<Block<Op>> {
        for index in 0..self.list.len() {
            let block = &mut self.list[index];
            if block.drops_at.take_if(|at| *at <= now).is_some() {
                block.held = false;
                block.dropped = Some(now);
            }
            if block.returns_at.take_if(|at| *at <= now).is_some() {
                self.put_back(index);
            }
        }
        let mut due: Vec<usize> = (0..self.list.len())
            .filter(|index| {
                let block = &self.list[*index];
                block.confirmed.is_none() && block.held && block.due <= now
            })
            .collect();
        due.sort_by_key(|index| (self.list[*index].due, *index));
        due.into_iter()
            .map(|index| {
                let block = &mut self.list[index];
                block.confirmed = Some(block.due);
                block.clone()
            })
            .collect()
    }

    /// A dropped block comes back, and the one in its place goes for good.
    fn put_back(&mut self, index: usize) {
        let returning = self.list[index].clone();
        for (other, block) in self.list.iter_mut().enumerate() {
            if block.sender == returning.sender && block.op == returning.op {
                assert!(block.confirmed.is_none(), "two blocks for the same call");
                block.held = other == index;
                (block.drops_at, block.returns_at) = (None, None);
            }
        }
    }

    pub fn confirmed(&self, hash: &Hash) -> Option<i64> {
        self.list
            .iter()
            .find(|block| block.hash == *hash)
            .and_then(|block| block.confirmed)
    }

    /// Which block of a journaled send the nodes hold, as `Runtime::held`.
    pub fn held(&self, send: &PreparedSend) -> Option<Hash> {
        let earlier = send.earlier.iter().map(|(hash, _)| *hash);
        [send.hash]
            .into_iter()
            .chain(earlier)
            .find(|hash| self.list.iter().any(|b| b.hash == *hash && b.held))
    }
}

/// How an entry left the contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Outcome {
    Unlocked,
    Reclaimed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(super) enum Op {
    Create { leg: LegId },
    Unlock { id: Hash, signature: Vec<u8> },
    Reclaim { id: Hash },
}

pub(super) struct Chain {
    agreement: Agreement,
    pub blocks: Blocks<Op>,
    pub entries: BTreeMap<Hash, EntryView>,
    /// How each entry the contract held was removed.
    pub outcomes: BTreeMap<Hash, Outcome>,
    /// Whether the contract executed each Reclaim send it received.
    pub executed: BTreeMap<Hash, bool>,
    /// The node holds this account's Unlock sends but never confirms them,
    /// as if it dropped them after the peer saw them.
    pub drop_unlocks_by: Option<Address>,
    /// Applied to each entry the model creates: a funder that cheats.
    pub tamper: Option<fn(&mut EntryView)>,
}

fn valid_signature(
    chain_id: u64,
    id: &Hash,
    sender: &Address,
    lock: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(fixed) = FixedUnlock::new(chain_id, *id, *sender) else {
        return false;
    };
    let (Ok(key), Ok(signature)) = (
        XOnlyPublicKey::from_slice(lock),
        schnorr::Signature::from_slice(signature),
    ) else {
        return false;
    };
    Secp256k1::verification_only()
        .verify_schnorr(&signature, &Message::from_digest(*fixed.message()), &key)
        .is_ok()
}

impl Chain {
    fn new(agreement: Agreement) -> Self {
        Self {
            blocks: Blocks::new((Rng::new(0), 20, 20), agreement.timing.confirm),
            agreement,
            entries: BTreeMap::new(),
            outcomes: BTreeMap::new(),
            executed: BTreeMap::new(),
            drop_unlocks_by: None,
            tamper: None,
        }
    }

    /// Accept signed bytes. `back`: see [`Blocks::publish`].
    fn publish(&mut self, sender: Address, signed: &[u8], now: i64, back: Option<i64>) {
        let hash: Hash = Sha256::digest(signed).into();
        let (_, op, _): (Role, Op, u32) = serde_json::from_slice(signed).unwrap();
        let data = match &op {
            Op::Create { leg } => {
                let terms = self.agreement.leg(*leg);
                let destination = match leg {
                    LegId::Long => self.agreement.bob.account,
                    LegId::Short => self.agreement.alice.account,
                };
                abi::create(
                    terms.expiry,
                    PointType::Bip340,
                    &lock(&self.agreement, *leg).unwrap(),
                    &destination,
                )
                .unwrap()
            }
            Op::Unlock { id, signature } => abi::unlock(id, PointType::Bip340, signature).unwrap(),
            Op::Reclaim { id } => abi::reclaim(id),
        };
        let (unlocks, expiry) = match &op {
            Op::Unlock { id, .. } => (
                true,
                self.entries.get(id).map(|entry| entry.expiration_time),
            ),
            _ => (false, None),
        };
        let block = self
            .blocks
            .publish((hash, sender, op, data), now, back, expiry);
        if let Some(block) = block
            && unlocks
            && self.drop_unlocks_by == Some(sender)
        {
            block.due = i64::MAX;
        }
    }

    /// Confirm every send whose momentum is due and execute them.
    pub fn advance(&mut self, now: i64) {
        for block in self.blocks.advance(now) {
            self.execute(&block, block.due);
        }
    }

    fn execute(&mut self, send: &Block<Op>, timestamp: i64) {
        match &send.op {
            Op::Create { leg } => {
                let mut entry = entry(*leg, send.hash);
                entry.creator = send.sender;
                if timestamp < entry.expiration_time {
                    if let Some(tamper) = self.tamper {
                        tamper(&mut entry);
                    }
                    self.entries.insert(send.hash, entry);
                }
            }
            Op::Unlock { id, signature } => {
                let Some(entry) = self.entries.get(id) else {
                    return;
                };
                if timestamp < entry.expiration_time
                    && entry.destination == send.sender
                    && valid_signature(
                        self.agreement.chain_id,
                        id,
                        &send.sender,
                        &entry.point_lock,
                        signature,
                    )
                {
                    self.entries.remove(id);
                    self.outcomes.insert(*id, Outcome::Unlocked);
                }
            }
            Op::Reclaim { id } => {
                let executed = self.entries.get(id).is_some_and(|entry| {
                    timestamp >= entry.expiration_time && entry.creator == send.sender
                });
                if executed {
                    self.entries.remove(id);
                    self.outcomes.insert(*id, Outcome::Reclaimed);
                }
                self.executed.insert(send.hash, executed);
            }
        }
    }

    /// Whether a reorganization dropped an Unlock from `time` on.
    pub fn dropped_past(&self, time: i64) -> bool {
        self.blocks.list.iter().any(|block| {
            matches!(block.op, Op::Unlock { .. }) && block.dropped.is_some_and(|at| at >= time)
        })
    }

    /// Sends to the contract that name this entry in an Unlock.
    pub fn unlocks(&self, id: &Hash) -> Vec<Block<Op>> {
        self.blocks
            .list
            .iter()
            .filter(|block| block.held)
            .filter(|block| matches!(&block.op, Op::Unlock { id: target, .. } if target == id))
            .cloned()
            .collect()
    }
}

/// When a runtime does nothing: given its requested actions and the time.
pub(super) type Offline = fn(&[Action], i64) -> bool;

pub(super) struct Runtime {
    pub directory: PathBuf,
    pub journal: Option<SessionJournal>,
    pub started: bool,
    pub inbox: Vec<(i64, Body)>,
    /// Journaled records since the session started.
    pub records: usize,
    /// Crash right after this many records, before acting on the last one.
    pub crash_at: Option<usize>,
    /// Crash once the node took Alice's Unlock, before that is journaled.
    pub crash_unrecorded: bool,
    pub crashed_state: Option<Session>,
    pub restarts: usize,
    pub offline: Offline,
    /// The runtime does nothing from the first time until the second.
    pub pause: Option<(i64, i64)>,
    /// Extra delivery delay for messages to this runtime, by body kind.
    pub hold: fn(&Body) -> i64,
    /// What this party could read about its session so far.
    pub told: Told,
}

impl Runtime {
    pub fn new() -> Self {
        Self {
            directory: directory(),
            journal: None,
            started: false,
            inbox: Vec::new(),
            records: 0,
            crash_at: None,
            crash_unrecorded: false,
            crashed_state: None,
            restarts: 0,
            offline: |_, _| false,
            pause: None,
            hold: |_| 0,
            told: Told::default(),
        }
    }

    pub fn session(&self) -> &Session {
        self.journal.as_ref().unwrap().session()
    }

    /// The party reads its status.
    pub fn read(&mut self, now: i64) {
        if let Some(journal) = &self.journal {
            self.told.check(journal, &Event::Tick, now);
        }
    }
}

/// A run leaves no journal behind, unless it fails: thousands of runs would
/// fill a small disk.
impl Drop for Runtime {
    fn drop(&mut self) {
        if !thread::panicking() {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }
}

/// The journaled send for `intent`.
pub(super) fn prepared(journal: &SessionJournal, intent: Intent) -> Option<PreparedSend> {
    let mut sends = journal.prepared_sends().iter();
    sends.find(|send| send.intent == intent).cloned()
}

/// `signed` is the block for `intent`, in place of that of `send` if there
/// is one.
pub(super) fn signed_event(
    intent: Intent,
    send: Option<PreparedSend>,
    hash: Hash,
    signed: &[u8],
) -> Event {
    let signed = signed.to_vec();
    match send {
        None => Event::Prepared {
            intent,
            hash,
            signed,
        },
        Some(send) => Event::Replaced {
            intent,
            old: send.hash,
            hash,
            signed,
        },
    }
}

pub(super) struct Sim {
    pub now: i64,
    pub agreement: Agreement,
    terms: Terms,
    pub chain: Chain,
    pub alice: Runtime,
    pub bob: Runtime,
    pub message_delay: i64,
    /// When set, each message waits up to this much longer, at random.
    pub random_message_delay: Option<(Rng, i64)>,
}

impl Sim {
    pub fn new(now: i64) -> Self {
        let agreement = agreement();
        let mut alice = Runtime::new();
        alice.journal = Some(
            SessionJournal::create(&alice.directory, Role::Alice, Terms::V1a(agreement.clone()))
                .unwrap(),
        );
        alice.started = true;
        Self {
            now,
            chain: Chain::new(agreement.clone()),
            terms: Terms::V1a(agreement.clone()),
            agreement,
            alice,
            bob: Runtime::new(),
            message_delay: 5,
            random_message_delay: None,
        }
    }

    pub fn runtime(&mut self, role: Role) -> &mut Runtime {
        match role {
            Role::Alice => &mut self.alice,
            Role::Bob => &mut self.bob,
        }
    }

    pub fn summary(&self, role: Role) -> Summary {
        match role {
            Role::Alice => self.alice.session().summary(),
            Role::Bob => self.bob.session().summary(),
        }
    }

    pub fn done(&self) -> bool {
        [&self.alice, &self.bob].iter().all(|runtime| {
            runtime.started && runtime.journal.is_some() && runtime.session().summary().done
        })
    }

    fn deliver(&mut self, to: Role, body: Body) {
        let jitter = match &mut self.random_message_delay {
            Some((rng, most)) => rng.range(0, *most),
            None => 0,
        };
        let at = self.now + self.message_delay + jitter + (self.runtime(to).hold)(&body);
        let runtime = self.runtime(to);
        // A started session already holds its agreement.
        if runtime.started && matches!(body, Body::Offer { .. }) {
            return;
        }
        if !runtime.inbox.iter().any(|(_, queued)| *queued == body) {
            runtime.inbox.push((at, body));
        }
    }

    /// Journal and apply one event. Returns whether the session changed and
    /// whether the runtime is still running.
    fn feed(&mut self, role: Role, event: Event) -> (bool, bool) {
        let now = self.now;
        let runtime = self.runtime(role);
        let journal = runtime.journal.as_mut().unwrap();
        runtime.told.check(journal, &event, now);
        if event == Event::Revealed && std::mem::take(&mut runtime.crash_unrecorded) {
            runtime.crashed_state = Some(journal.session().clone());
            runtime.journal = None;
            return (true, false);
        }
        let changed = journal
            .record(&event, now)
            .unwrap_or_else(|error| panic!("{role:?} refused {event:?}: {error:?}"));
        if changed {
            runtime.records += 1;
            if runtime.crash_at == Some(runtime.records) {
                runtime.crashed_state = Some(journal.session().clone());
                runtime.journal = None;
                return (true, false);
            }
        }
        (changed, true)
    }

    /// A process that starts delivers its messages again, and publishes
    /// nothing before its first round.
    fn restart(&mut self, role: Role) {
        let runtime = self.runtime(role);
        let journal = SessionJournal::open(&runtime.directory).unwrap();
        assert_eq!(journal.discarded_bytes(), 0);
        assert_eq!(
            Some(journal.session()),
            runtime.crashed_state.as_ref(),
            "{role:?} replayed a different state"
        );
        runtime.restarts += 1;
        let sent = journal.sent().to_vec();
        runtime.journal = Some(journal);
        for body in sent {
            self.deliver(role.peer(), body);
        }
    }

    /// The node holds the send: with Alice's Unlock, that is journaled.
    /// Returns the same as [`Sim::feed`].
    fn taken(&mut self, role: Role, intent: Intent) -> (bool, bool) {
        match intent {
            Intent::UnlockShort => self.feed(role, Event::Revealed),
            _ => (false, true),
        }
    }

    fn publish(&mut self, role: Role, signed: &[u8]) {
        let now = self.now;
        let sender = self.agreement.party(role).account;
        let last = now + i64::try_from(self.agreement.timing.confirm).unwrap() + STEP;
        let pause = self.runtime(role).pause;
        let back = pause.filter(|(from, to)| *from <= last && now < *to);
        self.chain
            .publish(sender, signed, now, back.map(|(_, to)| to));
    }

    fn drive(&mut self, role: Role) {
        let runtime = self.runtime(role);
        if !runtime.started {
            return;
        }
        if runtime.journal.is_none() {
            self.restart(role);
        }
        let now = self.now;
        let runtime = self.runtime(role);
        if runtime
            .pause
            .is_some_and(|(from, to)| (from..to).contains(&now))
            || (runtime.offline)(&runtime.session().actions(), now)
        {
            return;
        }
        if !self.feed(role, Event::Tick).1 {
            return;
        }
        for _ in 0..64 {
            let runtime = self.runtime(role);
            let actions = runtime.session().actions();
            if (runtime.offline)(&actions, self.now) {
                return;
            }
            let mut progressed = false;
            for action in actions {
                let (changed, running) = self.execute(role, action);
                if !running {
                    return;
                }
                progressed |= changed;
                if changed {
                    break;
                }
            }
            if !progressed {
                return;
            }
        }
        panic!("{role:?} did not settle within one round");
    }

    fn build(&self, role: Role, draft: Draft) -> Body {
        match draft {
            Draft::Offer => Body::Offer {
                agreement: Box::new(Terms::V1a(self.agreement.clone())),
            },
            Draft::Accept => Body::Accept {},
            Draft::LongFunded { entry_id } => Body::LongFunded {
                entry_id,
                pre_signature: v1a::pre_sign(
                    &self.agreement,
                    LegId::Long,
                    &entry_id,
                    &lock_secret(role),
                    &[0xaa; 32],
                )
                .unwrap(),
            },
            Draft::ShortFunded { entry_id } => Body::ShortFunded {
                entry_id,
                pre_signature: v1a::pre_sign(
                    &self.agreement,
                    LegId::Short,
                    &entry_id,
                    &lock_secret(role),
                    &[0xbb; 32],
                )
                .unwrap(),
            },
            Draft::Abort { reason } => Body::Abort { reason },
            Draft::BtcFunded | Draft::NomFunded { .. } => unreachable!("v1a only"),
        }
    }

    /// Bytes for `publish`, unlike those signed for it after fewer
    /// replacements.
    fn sign(&self, role: Role, publish: Publish, replaced: u32) -> Vec<u8> {
        let op = match publish {
            Publish::Create { leg } => Op::Create { leg },
            Publish::Unlock {
                leg,
                entry_id,
                witness,
            } => {
                let signature = match witness {
                    Witness::Signature(signature) => signature,
                    Witness::CompleteWithSecret { pre_signature } => {
                        v1a::complete(&self.agreement, leg, &entry_id, &pre_signature, &secret())
                            .unwrap()
                    }
                    Witness::Scalar => unreachable!("v1a only"),
                };
                Op::Unlock {
                    id: entry_id,
                    signature: signature.to_vec(),
                }
            }
            Publish::Reclaim { entry_id, .. } => Op::Reclaim { id: entry_id },
            _ => unreachable!("v1a only"),
        };
        serde_json::to_vec(&(role, op, replaced)).unwrap()
    }

    fn execute(&mut self, role: Role, action: Action) -> (bool, bool) {
        let now = self.now;
        match action {
            Action::Send(draft) => {
                let body = self.build(role, draft);
                let (changed, running) = self.feed(role, Event::Sent { body: body.clone() });
                if running {
                    self.deliver(role.peer(), body);
                }
                (changed, running)
            }
            Action::Publish(publish) => {
                let intent = publish.intent();
                let journal = self.runtime(role).journal.as_ref().unwrap();
                let revealed = journal.session().revealed();
                let send = prepared(journal, intent);
                if !chain_lets(&self.terms, role, revealed, publish, now) {
                    return (false, true);
                }
                let replaced = match &send {
                    None => 0,
                    Some(send) => match self.chain.blocks.held(send) {
                        Some(hash) if hash == send.hash => return self.taken(role, intent),
                        Some(hash) => return self.feed(role, Event::Restored { intent, hash }),
                        None => send.earlier.len() as u32 + 1,
                    },
                };
                let signed = self.sign(role, publish, replaced);
                let event = signed_event(intent, send, Sha256::digest(&signed).into(), &signed);
                let (changed, running) = self.feed(role, event);
                if !running {
                    return (changed, false);
                }
                self.publish(role, &signed);
                (true, self.taken(role, intent).1)
            }
            Action::Watch(Watch::Peer) => {
                let runtime = self.runtime(role);
                let (due, waiting): (Vec<_>, Vec<_>) =
                    runtime.inbox.drain(..).partition(|(at, _)| *at <= now);
                runtime.inbox = waiting;
                let mut changed = false;
                for (index, (_, body)) in due.iter().enumerate() {
                    let (applied, running) =
                        self.feed(role, Event::Received { body: body.clone() });
                    changed |= applied;
                    if !running {
                        // Messages not yet journaled are lost with the crash
                        // and arrive again from the peer's journal.
                        let rest = due[index + 1..].to_vec();
                        self.runtime(role).inbox.extend(rest);
                        return (true, false);
                    }
                }
                (changed, true)
            }
            Action::Watch(Watch::Entry { leg, id }) => {
                let entry = self.chain.entries.get(&id).cloned();
                // As the runtime does, look at one's own sends before the
                // entry counts as gone.
                if entry.is_none() {
                    let actions = self.runtime(role).session().actions();
                    for own in own_confirmations(&actions, leg) {
                        let (changed, running) = self.execute(role, own);
                        if changed || !running {
                            return (changed, running);
                        }
                    }
                }
                self.feed(role, Event::Entry { leg, id, entry })
            }
            Action::Watch(Watch::Confirmation { intent, hash }) => {
                let send = prepared(self.runtime(role).journal.as_ref().unwrap(), intent).unwrap();
                match (
                    self.chain.blocks.confirmed(&hash),
                    self.chain.blocks.held(&send),
                ) {
                    (Some(momentum_timestamp), _) => self.feed(
                        role,
                        Event::Confirmed {
                            intent,
                            momentum_timestamp,
                        },
                    ),
                    (None, Some(held)) if held == hash => self.taken(role, intent),
                    (None, Some(hash)) => self.feed(role, Event::Restored { intent, hash }),
                    (None, None) => (false, true),
                }
            }
            // The contract receives a send when it is confirmed. One that is
            // unconfirmed once its entry is gone can only be refused.
            Action::Watch(Watch::Verdict { intent, hash }) => {
                let executed = self.chain.executed.get(&hash).copied().unwrap_or(false);
                self.feed(role, Event::Verdict { intent, executed })
            }
            // As the runtime does: judge by a momentum that is final, look at
            // one's own sends after it, and then at the entry.
            Action::Watch(Watch::Lapse { leg, id, from }) => {
                let confirm = i64::try_from(self.agreement.timing.confirm).unwrap();
                if now < from + confirm {
                    return (false, true);
                }
                let actions = self.runtime(role).session().actions();
                for own in own_confirmations(&actions, leg) {
                    let (changed, running) = self.execute(role, own);
                    if changed || !running {
                        return (changed, running);
                    }
                }
                if !self.chain.entries.contains_key(&id) {
                    return (false, true);
                }
                let momentum_timestamp = now - confirm;
                self.feed(
                    role,
                    Event::Lapsed {
                        leg,
                        momentum_timestamp,
                    },
                )
            }
            Action::Watch(Watch::Unlocks { leg, id }) => {
                let mut changed = false;
                for send in self.chain.unlocks(&id) {
                    let (applied, running) = self.feed(
                        role,
                        Event::UnlockSend {
                            leg,
                            hash: send.hash,
                            sender: send.sender,
                            amount: [0; 32],
                            data: send.data.clone(),
                            confirmed_at: send.confirmed,
                        },
                    );
                    changed |= applied;
                    if !running {
                        return (true, false);
                    }
                }
                (changed, true)
            }
            Action::Watch(_) => unreachable!("v1a only"),
        }
    }

    /// Start Bob's session when Alice's Offer reaches him.
    pub fn start_bob_on_offer(&mut self) {
        if self.bob.started {
            return;
        }
        let offer = self
            .bob
            .inbox
            .iter()
            .position(|(at, body)| *at <= self.now && matches!(body, Body::Offer { .. }));
        if let Some(index) = offer {
            let (_, body) = self.bob.inbox.remove(index);
            let Body::Offer { agreement } = body else {
                unreachable!()
            };
            self.bob.journal =
                Some(SessionJournal::create(&self.bob.directory, Role::Bob, *agreement).unwrap());
            self.bob.started = true;
        }
    }

    /// Run rounds, starting Bob from Alice's Offer, until both sessions are
    /// done or `until` passes.
    pub fn run(&mut self, until: i64) {
        while self.now <= until && !self.done() {
            self.chain.advance(self.now);
            self.drive(Role::Alice);
            self.start_bob_on_offer();
            self.drive(Role::Bob);
            self.now += STEP;
        }
        self.alice.read(self.now);
        self.bob.read(self.now);
    }
}
