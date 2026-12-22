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
//! reorganizations on, the node may forget it before it is final ([`Reorgs`]).

use std::{collections::BTreeMap, path::PathBuf};

use bitcoin::secp256k1::{Message, Secp256k1, XOnlyPublicKey, schnorr};
use ptlc_crypto_core::nom_unlock::FixedUnlock;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::*;
use crate::{
    nom::abi::{self, PointType},
    session::{
        Action, Draft, Event, Intent, Publish, Session, Summary, Watch, Witness,
        journal::SessionJournal, message::Body,
    },
};

/// Seconds between two rounds of the simulation.
pub(super) const STEP: i64 = 10;

/// A seeded xorshift64* generator for reproducible random schedules.
#[derive(Clone, Debug)]
pub(super) struct Rng(u64);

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
/// takes away one send that is not final yet: go-zenon forgets the blocks of
/// a momentum it rolls back, and those in its pool that acknowledge it. The
/// sender has to publish the send again.
pub(super) struct Reorgs {
    pub rng: Rng,
    /// One in so many sends is dropped, once.
    pub one_in: u64,
    /// How many seconds after its publication, at least and at most.
    pub after: (i64, i64),
}

impl Reorgs {
    /// When a send published at `now` is dropped, if it is, and when it is
    /// final. That is still within `confirm` seconds of its publication, if
    /// its sender goes on publishing it. A sender that is down until `back`
    /// has `confirm` seconds from then. An Unlock, which has to be final
    /// before its entry's `expiry`, is dropped only if that is in time.
    pub fn draw(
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
}

/// How an entry left the contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Outcome {
    Unlocked,
    Reclaimed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum Op {
    Create { leg: LegId },
    Unlock { id: Hash, signature: Vec<u8> },
    Reclaim { id: Hash },
}

#[derive(Clone, Debug)]
pub(super) struct ChainSend {
    pub hash: Hash,
    pub sender: Address,
    op: Op,
    pub data: Vec<u8>,
    /// The timestamp of the momentum that will confirm the send.
    due: i64,
    pub confirmed: Option<i64>,
    /// When a reorganization drops the send.
    dropped_at: Option<i64>,
    /// The node no longer holds the send.
    forgotten: bool,
}

pub(super) struct Chain {
    agreement: Agreement,
    /// Seconds from publication to the confirming momentum.
    pub delay: i64,
    /// When set, each send waits a random delay in `low..=high` instead.
    pub random_delay: Option<(Rng, i64, i64)>,
    pub reorgs: Option<Reorgs>,
    /// When a reorganization dropped an Unlock.
    dropped_unlocks: Vec<i64>,
    pub sends: Vec<ChainSend>,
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
            agreement,
            delay: 20,
            random_delay: None,
            reorgs: None,
            dropped_unlocks: Vec::new(),
            sends: Vec::new(),
            entries: BTreeMap::new(),
            outcomes: BTreeMap::new(),
            executed: BTreeMap::new(),
            drop_unlocks_by: None,
            tamper: None,
        }
    }

    /// Accept signed bytes once; a repeat is a no-op, as on a node, unless
    /// the node forgot the send. `back`: when the sender's runtime comes
    /// back, if it is down before the send is final.
    pub fn publish(&mut self, sender: Address, signed: &[u8], now: i64, back: Option<i64>) {
        let hash: Hash = Sha256::digest(signed).into();
        if let Some(send) = self.sends.iter_mut().find(|send| send.hash == hash) {
            if send.forgotten {
                send.forgotten = false;
                send.due = send.due.max(now + 1);
            }
            return;
        }
        let (_, op): (Role, Op) = serde_json::from_slice(signed).unwrap();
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
                    &terms.lock_key,
                    &destination,
                )
                .unwrap()
            }
            Op::Unlock { id, signature } => abi::unlock(id, PointType::Bip340, signature).unwrap(),
            Op::Reclaim { id } => abi::reclaim(id),
        };
        let delay = match &mut self.random_delay {
            Some((rng, low, high)) => rng.range(*low, *high),
            None => self.delay,
        };
        // An account's blocks are confirmed in order.
        let after = self
            .sends
            .iter()
            .filter(|send| send.sender == sender)
            .map(|send| send.due)
            .max()
            .unwrap_or(i64::MIN);
        let confirm = i64::try_from(self.agreement.timing.confirm).unwrap();
        let expiry = match &op {
            Op::Unlock { id, .. } => self.entries.get(id).map(|entry| entry.expiration_time),
            _ => None,
        };
        let drawn = match &mut self.reorgs {
            Some(reorgs) => reorgs.draw(now, confirm, back, expiry),
            None => None,
        };
        let (dropped_at, due) = match drawn {
            Some((dropped, due)) => (Some(dropped), due),
            None => (None, now + delay),
        };
        self.sends.push(ChainSend {
            hash,
            sender,
            op,
            data,
            due: due.max(after),
            confirmed: None,
            dropped_at,
            forgotten: false,
        });
    }

    /// Confirm every send whose momentum is due and execute them in the order
    /// momentums confirmed them, as the contract receives them.
    pub fn advance(&mut self, now: i64) {
        for send in &mut self.sends {
            if send.dropped_at.is_some_and(|dropped| dropped <= now) {
                send.dropped_at = None;
                send.forgotten = true;
                if matches!(send.op, Op::Unlock { .. }) {
                    self.dropped_unlocks.push(now);
                }
            }
        }
        let mut due: Vec<usize> = (0..self.sends.len())
            .filter(|index| {
                let send = &self.sends[*index];
                let dropped = self.drop_unlocks_by == Some(send.sender)
                    && matches!(send.op, Op::Unlock { .. });
                let held = !send.forgotten && send.dropped_at.is_none();
                send.confirmed.is_none() && held && send.due <= now && !dropped
            })
            .collect();
        due.sort_by_key(|index| (self.sends[*index].due, *index));
        for index in due {
            let timestamp = self.sends[index].due;
            self.sends[index].confirmed = Some(timestamp);
            let send = self.sends[index].clone();
            self.execute(&send, timestamp);
        }
    }

    fn execute(&mut self, send: &ChainSend, timestamp: i64) {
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

    pub fn confirmed(&self, hash: &Hash) -> Option<i64> {
        self.sends
            .iter()
            .find(|send| send.hash == *hash)
            .and_then(|send| send.confirmed)
    }

    /// Whether a reorganization dropped an Unlock from `time` on.
    pub fn dropped_past(&self, time: i64) -> bool {
        self.dropped_unlocks.iter().any(|dropped| *dropped >= time)
    }

    /// Whether the node holds the send, in a momentum or in its pool.
    pub fn holds(&self, hash: &Hash) -> bool {
        self.sends
            .iter()
            .any(|send| send.hash == *hash && !send.forgotten)
    }

    /// Sends to the contract that name this entry in an Unlock.
    pub fn unlocks(&self, id: &Hash) -> Vec<ChainSend> {
        self.sends
            .iter()
            .filter(|send| !send.forgotten)
            .filter(|send| matches!(&send.op, Op::Unlock { id: target, .. } if target == id))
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
        }
    }

    pub fn session(&self) -> &Session {
        self.journal.as_ref().unwrap().session()
    }
}

pub(super) struct Sim {
    pub now: i64,
    pub agreement: Agreement,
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

    fn restart(&mut self, role: Role) {
        let now = self.now;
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
        let republish: Vec<Vec<u8>> = journal
            .session()
            .actions()
            .into_iter()
            .filter_map(|action| match action {
                Action::Publish(publish) => journal.prepared(publish.intent()).map(<[u8]>::to_vec),
                _ => None,
            })
            .collect();
        runtime.journal = Some(journal);
        for body in sent {
            self.deliver(role.peer(), body);
        }
        for signed in republish {
            self.publish(role, &signed, now);
        }
    }

    /// Publish journaled bytes, and journal that the node took Alice's
    /// Unlock. Returns the same as [`Sim::feed`].
    fn broadcast(&mut self, role: Role, intent: Intent, signed: &[u8]) -> (bool, bool) {
        self.publish(role, signed, self.now);
        match intent {
            Intent::UnlockShort => self.feed(role, Event::Revealed),
            _ => (false, true),
        }
    }

    fn publish(&mut self, role: Role, signed: &[u8], now: i64) {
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
            Draft::Accept => Body::Accept,
            Draft::LongFunded { entry_id } => Body::LongFunded {
                entry_id,
                pre_signature: v1a::pre_sign(
                    &self.agreement,
                    LegId::Long,
                    &entry_id,
                    &lock_key(role),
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
                    &lock_key(role),
                    &[0xbb; 32],
                )
                .unwrap(),
            },
            Draft::Abort { reason } => Body::Abort { reason },
            Draft::BtcFunded | Draft::NomFunded { .. } => unreachable!("v1a only"),
        }
    }

    fn sign(&self, role: Role, publish: Publish) -> Vec<u8> {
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
        serde_json::to_vec(&(role, op)).unwrap()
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
                if let Some(signed) = journal.prepared(intent) {
                    let signed = signed.to_vec();
                    return self.broadcast(role, intent, &signed);
                }
                let signed = self.sign(role, publish);
                let hash = Sha256::digest(&signed).into();
                let (changed, running) = self.feed(
                    role,
                    Event::Prepared {
                        intent,
                        hash,
                        signed: signed.clone(),
                    },
                );
                if !running {
                    return (changed, false);
                }
                (true, self.broadcast(role, intent, &signed).1)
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
                self.feed(role, Event::Entry { leg, id, entry })
            }
            Action::Watch(Watch::Confirmation { intent, hash }) => {
                match self.chain.confirmed(&hash) {
                    Some(momentum_timestamp) => self.feed(
                        role,
                        Event::Confirmed {
                            intent,
                            momentum_timestamp,
                        },
                    ),
                    None if intent == Intent::UnlockShort && self.chain.holds(&hash) => {
                        self.feed(role, Event::Revealed)
                    }
                    None => (false, true),
                }
            }
            // The contract receives a send when it is confirmed. One that is
            // unconfirmed once its entry is gone can only be refused.
            Action::Watch(Watch::Verdict { intent, hash }) => {
                let executed = self.chain.executed.get(&hash).copied().unwrap_or(false);
                self.feed(role, Event::Verdict { intent, executed })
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
    }
}
