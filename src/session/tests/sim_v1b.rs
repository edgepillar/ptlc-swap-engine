//! A v1b model: Bob's NoM entry in an in-memory PTLC contract, Alice's
//! output on an in-memory Bitcoin chain, and both journaled sessions driven
//! through random schedules.
//!
//! The NoM side applies the contract rules at the timestamp of each send's
//! confirming momentum, in account order: a Create is refused at or after
//! `E`, an Unlock needs `t` and a momentum before `E`, and a Reclaim needs one
//! at or after `E` and the creator as sender. With reorganizations on, the
//! nodes may forget a send before it is final (`Blocks`, `Reorgs`).
//!
//! The Bitcoin side mines a block at random intervals. A transaction enters
//! the first block after its own random delay, if it is still valid then. At
//! most one spend of the funding output is in the chain. A refund needs a
//! median time past above `L`. On signet, block timestamps may run ahead of
//! the clock, as nodes accept. A spend that conflicts with one already held
//! or mined is refused, and the node forgets it.
//!
//! With reorganizations on, a block that holds a spend may be replaced
//! before the next block. The spend loses its block, and the node either
//! forgets it or keeps it in the mempool until a later block. Such a
//! reorganization is one block deep. A run draws `bitcoin.confirmations`
//! from one to three, and reorganizations happen only with two or more.
//!
//! The Funding watch reports the spend as the runtime finds it: whether it
//! is the watching role's own claim or refund, and its depth.

use std::collections::BTreeMap;

use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
    absolute::LockTime,
    consensus::{deserialize, serialize},
    hashes::Hash as _,
    transaction::Version,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    bitcoin_swap::{
        ALICE_BTC, BOB_BTC, E, L, SECRET_T, T0, alice_bitcoin, bitcoin_agreement, signet_agreement,
    },
    scenarios::{Then, alice_away, dropped_unlock_runs, unlocks},
    sim::{Block, Blocks, Offline, Outcome, Reorgs, Rng, Runtime, STEP, prepared, signed_event},
    *,
};
use crate::{
    nom::abi::{self, PointType},
    runtime::{chain_lets, own_confirmations},
    session::{
        Action, Draft, Event, Intent, LegEnd, OutputSpend, Publish, Session, Summary, Watch,
        agreement::{BitcoinAgreement, BitcoinNetwork},
        journal::SessionJournal,
        message::Body,
        status::{self, Bound},
        v1b,
    },
};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
enum NomOp {
    Create,
    Unlock { id: Hash, scalar: [u8; 32] },
    Reclaim { id: Hash },
}

struct Nom {
    agreement: BitcoinAgreement,
    blocks: Blocks<NomOp>,
    entry: Option<EntryView>,
    outcome: Option<Outcome>,
    verdicts: BTreeMap<Hash, bool>,
}

impl Nom {
    /// `back`: see [`Blocks::publish`].
    fn publish(&mut self, sender: Address, signed: &[u8], now: i64, back: Option<i64>) {
        let hash: Hash = Sha256::digest(signed).into();
        let (_, op, _): (Role, NomOp, u32) = serde_json::from_slice(signed).unwrap();
        let data = match &op {
            NomOp::Create => abi::create(
                self.agreement.nom.expiry,
                PointType::Secp256k1Point,
                &self.agreement.adaptor,
                &self.agreement.alice.account,
            )
            .unwrap(),
            NomOp::Unlock { id, scalar } => {
                abi::unlock(id, PointType::Secp256k1Point, scalar).unwrap()
            }
            NomOp::Reclaim { id } => abi::reclaim(id),
        };
        let expiry = matches!(op, NomOp::Unlock { .. }).then_some(self.agreement.nom.expiry);
        self.blocks
            .publish((hash, sender, op, data), now, back, expiry);
    }

    fn advance(&mut self, now: i64) {
        for block in self.blocks.advance(now) {
            self.execute(&block, block.due);
        }
    }

    fn execute(&mut self, send: &Block<NomOp>, timestamp: i64) {
        let expiry = self.agreement.nom.expiry;
        match &send.op {
            NomOp::Create => {
                if timestamp < expiry && self.entry.is_none() && self.outcome.is_none() {
                    self.entry = Some(EntryView {
                        id: send.hash,
                        creator: send.sender,
                        token: self.agreement.nom.token,
                        amount: crate::nom::amount_from_u128(self.agreement.nom.amount),
                        expiration_time: expiry,
                        point_type: 2,
                        point_lock: self.agreement.adaptor.to_vec(),
                        destination: self.agreement.alice.account,
                    });
                }
            }
            NomOp::Unlock { id, scalar } => {
                let valid = self.entry.as_ref().is_some_and(|entry| {
                    entry.id == *id
                        && timestamp < expiry
                        && entry.destination == send.sender
                        && *scalar == SECRET_T
                });
                if valid {
                    self.entry = None;
                    self.outcome = Some(Outcome::Unlocked);
                }
            }
            NomOp::Reclaim { id } => {
                let executed = self.entry.as_ref().is_some_and(|entry| {
                    entry.id == *id && timestamp >= expiry && entry.creator == send.sender
                });
                if executed {
                    self.entry = None;
                    self.outcome = Some(Outcome::Reclaimed);
                }
                self.verdicts.insert(send.hash, executed);
            }
        }
    }

    /// Whether a reorganization dropped an Unlock from `time` on.
    fn dropped_past(&self, time: i64) -> bool {
        self.blocks.list.iter().any(|block| {
            matches!(block.op, NomOp::Unlock { .. }) && block.dropped.is_some_and(|at| at >= time)
        })
    }
}

/// Which transaction a Bitcoin intent publishes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Kind {
    Funding,
    Claim,
    Refund,
}

struct BtcTx {
    txid: Hash,
    kind: Kind,
    ready: i64,
    height: Option<u64>,
}

pub(super) struct Btc {
    /// Block timestamps; a block's height is its index plus one.
    blocks: Vec<i64>,
    next: i64,
    interval: (i64, i64),
    delay: (i64, i64),
    rng: Rng,
    txs: Vec<BtcTx>,
    spender: Option<Kind>,
    locktime: i64,
    /// How far every block's timestamp runs ahead of the clock.
    pub lead: i64,
    /// Replace blocks that hold a spend, at random, at most this many times.
    pub reorgs: u32,
    pending_reorg: bool,
}

impl Btc {
    fn new(start: i64, rng: Rng, interval: (i64, i64), delay: (i64, i64), locktime: i64) -> Self {
        // Eleven earlier blocks give the median time past from the start.
        let blocks = (0..11)
            .map(|index| start - (11 - index) * interval.1)
            .collect();
        Self {
            blocks,
            next: start,
            interval,
            delay,
            rng,
            txs: Vec::new(),
            spender: None,
            locktime,
            lead: 0,
            reorgs: 0,
            pending_reorg: false,
        }
    }

    /// Take the tip block away. The node forgets its spend, or keeps it in
    /// the mempool for a block after the replacement, so the spend reappears
    /// one block higher.
    fn reorganize(&mut self) {
        let tip = self.tip();
        self.blocks.pop();
        let forget = self.rng.one_in(2);
        let later = self.next + 1;
        for tx in &mut self.txs {
            if tx.height == Some(tip) {
                tx.height = None;
                if Self::spends(tx.kind) {
                    self.spender = None;
                    tx.ready = tx.ready.max(later);
                }
            }
        }
        if forget {
            self.txs
                .retain(|tx| !(Self::spends(tx.kind) && tx.height.is_none()));
        }
    }

    /// The spend of the funding output in the chain, and its depth.
    fn spend(&self) -> Option<(Kind, u32)> {
        self.txs.iter().find_map(|tx| {
            let height = tx.height.filter(|_| Self::spends(tx.kind))?;
            Some((tx.kind, u32::try_from(self.tip() - height + 1).unwrap()))
        })
    }

    fn tip(&self) -> u64 {
        self.blocks.len() as u64
    }

    fn median_time(&self) -> i64 {
        let mut last = self.blocks[self.blocks.len() - 11..].to_vec();
        last.sort_unstable();
        last[5]
    }

    fn spends(kind: Kind) -> bool {
        kind != Kind::Funding
    }

    /// The node accepts a transaction it does not hold unless it spends the
    /// output that a held or mined transaction already spends, or is a
    /// refund that is not final yet. A refused transaction is forgotten.
    fn publish(&mut self, kind: Kind, txid: Hash, now: i64) {
        if self.txs.iter().any(|tx| tx.txid == txid) {
            return;
        }
        let funded = self.txs.iter().any(|tx| tx.kind == Kind::Funding);
        let conflict = self.txs.iter().any(|tx| Self::spends(tx.kind));
        if Self::spends(kind)
            && (!funded
                || conflict
                || (kind == Kind::Refund && self.median_time() <= self.locktime))
        {
            return;
        }
        let delay = self.rng.range(self.delay.0, self.delay.1);
        self.txs.push(BtcTx {
            txid,
            kind,
            ready: now + delay,
            height: None,
        });
    }

    fn advance(&mut self, now: i64) {
        while self.next <= now {
            if self.pending_reorg {
                self.pending_reorg = false;
                self.reorganize();
            }
            let time = self.next;
            let previous_median = self.median_time();
            let height = self.tip() + 1;
            let funding_mined = self
                .txs
                .iter()
                .any(|tx| tx.kind == Kind::Funding && tx.height.is_some());
            for tx in &mut self.txs {
                if tx.height.is_none() && tx.ready <= time {
                    let valid = match tx.kind {
                        Kind::Funding => true,
                        Kind::Claim => funding_mined,
                        Kind::Refund => funding_mined && previous_median > self.locktime,
                    };
                    if valid && (!Self::spends(tx.kind) || self.spender.is_none()) {
                        tx.height = Some(height);
                        if Self::spends(tx.kind) {
                            self.spender = Some(tx.kind);
                            if self.reorgs > 0 && self.rng.one_in(2) {
                                self.reorgs -= 1;
                                self.pending_reorg = true;
                            }
                        }
                    }
                }
            }
            self.blocks.push(time + self.lead);
            self.next = time + self.rng.range(self.interval.0, self.interval.1);
        }
    }

    /// `Some(0)` in the mempool, `None` when the node does not know it.
    fn depth(&self, txid: &Hash) -> Option<u32> {
        let tx = self.txs.iter().find(|tx| tx.txid == *txid)?;
        Some(match tx.height {
            Some(height) => u32::try_from(self.tip() - height + 1).unwrap(),
            None => 0,
        })
    }
}

fn txid(signed: &[u8]) -> Hash {
    deserialize::<Transaction>(signed)
        .unwrap()
        .compute_txid()
        .to_byte_array()
}

/// A wallet's funding transaction: its first output pays the contract.
fn funding_transaction(agreement: &BitcoinAgreement, tag: u8) -> Vec<u8> {
    serialize(&Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([tag; 32]), 1),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&[[0x01; 64]]),
        }],
        output: vec![
            TxOut {
                value: Amount::from_sat(agreement.bitcoin.amount_sat),
                script_pubkey: ScriptBuf::from_bytes(
                    agreement.contract().commitment().script_pubkey().to_vec(),
                ),
            },
            TxOut {
                value: Amount::from_sat(7_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51, 0x20, tag, 2]),
            },
        ],
    })
}

pub(super) struct V1bSim {
    pub now: i64,
    agreement: BitcoinAgreement,
    terms: Terms,
    nom: Nom,
    pub btc: Btc,
    pub alice: Runtime,
    pub bob: Runtime,
    message_delay: (Rng, i64),
    tag: u8,
}

impl V1bSim {
    pub fn new(
        now: i64,
        seed: u64,
        bitcoin: ((i64, i64), (i64, i64)),
        most: i64,
        required: u32,
    ) -> Self {
        Self::of(bitcoin_agreement(), now, seed, bitcoin, most, required)
    }

    /// As [`V1bSim::new`], for the swap that `agreement` describes.
    fn of(
        mut agreement: BitcoinAgreement,
        now: i64,
        seed: u64,
        bitcoin: ((i64, i64), (i64, i64)),
        most: i64,
        required: u32,
    ) -> Self {
        agreement.bitcoin.confirmations = required;
        let mut alice = Runtime::new();
        alice.journal = Some(
            SessionJournal::create(&alice.directory, Role::Alice, Terms::V1b(agreement.clone()))
                .unwrap(),
        );
        alice.started = true;
        let confirm = i64::try_from(agreement.timing.confirm).unwrap();
        let (interval, delay) = bitcoin;
        Self {
            now,
            nom: Nom {
                agreement: agreement.clone(),
                blocks: Blocks::new(
                    (Rng::new(seed ^ 0x0a0a), 1, confirm),
                    agreement.timing.confirm,
                ),
                entry: None,
                outcome: None,
                verdicts: BTreeMap::new(),
            },
            btc: Btc::new(
                now,
                Rng::new(seed ^ 0xb7c0),
                interval,
                delay,
                i64::from(agreement.bitcoin.locktime),
            ),
            terms: Terms::V1b(agreement.clone()),
            agreement,
            alice,
            bob: Runtime::new(),
            message_delay: (Rng::new(seed ^ 0xde1a), most),
            tag: u8::try_from(seed % 251).unwrap(),
        }
    }

    pub fn runtime(&mut self, role: Role) -> &mut Runtime {
        match role {
            Role::Alice => &mut self.alice,
            Role::Bob => &mut self.bob,
        }
    }

    pub fn done(&self) -> bool {
        [&self.alice, &self.bob].iter().all(|runtime| {
            runtime.started && runtime.journal.is_some() && runtime.session().summary().done
        })
    }

    fn deliver(&mut self, to: Role, body: Body) {
        let (rng, most) = &mut self.message_delay;
        let at = self.now + 5 + rng.range(0, *most);
        let runtime = self.runtime(to);
        if runtime.started && matches!(body, Body::Offer { .. }) {
            return;
        }
        if !runtime.inbox.iter().any(|(_, queued)| *queued == body) {
            runtime.inbox.push((at, body));
        }
    }

    fn feed(&mut self, role: Role, event: Event) -> (bool, bool) {
        let now = self.now;
        if let Event::Prepared {
            intent: Intent::RefundBitcoin,
            ..
        } = event
        {
            self.bob.told.refunded(now);
        }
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

    /// The node holds the send: with Alice's Unlock, that is journaled.
    /// Returns the same as [`V1bSim::feed`].
    fn taken(&mut self, role: Role, intent: Intent) -> (bool, bool) {
        match intent {
            Intent::UnlockShort => self.feed(role, Event::Revealed),
            _ => (false, true),
        }
    }

    fn publish(&mut self, role: Role, intent: Intent, signed: &[u8]) {
        let now = self.now;
        let kind = match intent {
            Intent::FundBitcoin => Some(Kind::Funding),
            Intent::ClaimBitcoin => Some(Kind::Claim),
            Intent::RefundBitcoin => Some(Kind::Refund),
            _ => None,
        };
        match kind {
            Some(kind) => self.btc.publish(kind, txid(signed), now),
            None => {
                let sender = self.agreement.party(role).account;
                let last = now + i64::try_from(self.agreement.timing.confirm).unwrap() + STEP;
                let pause = self.runtime_ref(role).pause;
                let back = pause.filter(|(from, to)| *from <= last && now < *to);
                self.nom
                    .publish(sender, signed, now, back.map(|(_, to)| to));
            }
        }
    }

    /// As in v1a, a process that starts publishes nothing before its first
    /// round.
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
                agreement: Box::new(Terms::V1b(self.agreement.clone())),
            },
            Draft::Accept => Body::Accept {},
            Draft::BtcFunded => {
                let funding = self
                    .alice
                    .journal
                    .as_ref()
                    .unwrap()
                    .prepared(Intent::FundBitcoin)
                    .unwrap()
                    .to_vec();
                let (vout, template, pre_signature) =
                    v1b::pre_sign_claim(&self.agreement, &funding, &alice_bitcoin(), &[0x55; 32])
                        .unwrap();
                Body::BtcFunded {
                    funding,
                    vout,
                    template,
                    pre_signature,
                }
            }
            Draft::NomFunded { entry_id } => Body::NomFunded { entry_id },
            Draft::Abort { reason } => Body::Abort { reason },
            draft => unreachable!("{role:?} drafted {draft:?} in v1b"),
        }
    }

    /// Bytes for `publish`: for a NoM send, unlike those signed for it after
    /// fewer replacements.
    fn sign(&self, role: Role, publish: Publish, replaced: u32) -> Vec<u8> {
        let nom = |op: NomOp| serde_json::to_vec(&(role, op, replaced)).unwrap();
        let session = self.runtime_ref(role).session();
        match publish {
            Publish::Create { .. } => nom(NomOp::Create),
            Publish::Unlock { entry_id, .. } => nom(NomOp::Unlock {
                id: entry_id,
                scalar: SECRET_T,
            }),
            Publish::Reclaim { entry_id, .. } => nom(NomOp::Reclaim { id: entry_id }),
            Publish::FundBitcoin => funding_transaction(&self.agreement, self.tag),
            Publish::ClaimBitcoin { alice_signature } => {
                let parts = session.bitcoin_claim().unwrap();
                v1b::sign_claim(
                    &self.agreement,
                    parts.funding,
                    parts.template,
                    &alice_signature,
                    &BOB_BTC,
                    &[0x33; 32],
                )
                .unwrap()
            }
            Publish::RefundBitcoin => v1b::sign_refund(
                &self.agreement,
                session.bitcoin_funding().unwrap(),
                &ALICE_BTC,
                &[0x44; 32],
            )
            .unwrap(),
        }
    }

    fn runtime_ref(&self, role: Role) -> &Runtime {
        match role {
            Role::Alice => &self.alice,
            Role::Bob => &self.bob,
        }
    }

    fn execute(&mut self, role: Role, action: Action) -> (bool, bool) {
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
                let on_bitcoin = matches!(
                    intent,
                    Intent::FundBitcoin | Intent::ClaimBitcoin | Intent::RefundBitcoin
                );
                let journal = self.runtime(role).journal.as_ref().unwrap();
                let revealed = journal.session().revealed();
                let send = prepared(journal, intent);
                if !chain_lets(&self.terms, role, revealed, publish, self.now) {
                    return (false, true);
                }
                let replaced = match &send {
                    None => 0,
                    Some(send) if on_bitcoin => {
                        self.publish(role, intent, &send.signed);
                        return (false, true);
                    }
                    Some(send) => match self.nom.blocks.held(send) {
                        Some(hash) if hash == send.hash => return self.taken(role, intent),
                        Some(hash) => return self.feed(role, Event::Restored { intent, hash }),
                        None => send.earlier.len() as u32 + 1,
                    },
                };
                let signed = self.sign(role, publish, replaced);
                let hash = if on_bitcoin {
                    txid(&signed)
                } else {
                    Sha256::digest(&signed).into()
                };
                let (changed, running) = self.feed(role, signed_event(intent, send, hash, &signed));
                if !running {
                    return (changed, false);
                }
                self.publish(role, intent, &signed);
                (true, self.taken(role, intent).1)
            }
            Action::Watch(Watch::Peer) => {
                let now = self.now;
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
                        let rest = due[index + 1..].to_vec();
                        self.runtime(role).inbox.extend(rest);
                        return (true, false);
                    }
                }
                (changed, true)
            }
            Action::Watch(Watch::Entry { leg, id }) => {
                let entry = self.nom.entry.clone().filter(|entry| entry.id == id);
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
                    self.nom.blocks.confirmed(&hash),
                    self.nom.blocks.held(&send),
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
            // As in the v1a model.
            Action::Watch(Watch::Lapse { leg, id, from }) => {
                let confirm = i64::try_from(self.agreement.timing.confirm).unwrap();
                if self.now < from + confirm {
                    return (false, true);
                }
                let actions = self.runtime(role).session().actions();
                for own in own_confirmations(&actions, leg) {
                    let (changed, running) = self.execute(role, own);
                    if changed || !running {
                        return (changed, running);
                    }
                }
                if !self.nom.entry.as_ref().is_some_and(|entry| entry.id == id) {
                    return (false, true);
                }
                let momentum_timestamp = self.now - confirm;
                self.feed(
                    role,
                    Event::Lapsed {
                        leg,
                        momentum_timestamp,
                    },
                )
            }
            Action::Watch(Watch::Unlocks { leg, id }) => {
                let unlocks: Vec<Block<NomOp>> = self
                    .nom
                    .blocks
                    .list
                    .iter()
                    .filter(|send| send.held)
                    .filter(|send| matches!(&send.op, NomOp::Unlock { id: target, .. } if *target == id))
                    .cloned()
                    .collect();
                let mut changed = false;
                for send in unlocks {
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
            Action::Watch(Watch::Verdict { intent, hash }) => {
                let executed = self.nom.verdicts.get(&hash).copied().unwrap_or(false);
                self.feed(role, Event::Verdict { intent, executed })
            }
            Action::Watch(Watch::BitcoinTx { intent, txid }) => {
                let confirmations = self.btc.depth(&txid);
                self.feed(
                    role,
                    Event::BitcoinTx {
                        intent,
                        confirmations,
                    },
                )
            }
            // As the runtime does, report the output only once the node
            // knows its transaction, and a spend only from a block, with
            // whose it is and its depth up to the required one.
            Action::Watch(Watch::Funding { txid, vout }) => match self.btc.depth(&txid) {
                Some(confirmations) => {
                    let own = match role {
                        Role::Alice => Kind::Refund,
                        Role::Bob => Kind::Claim,
                    };
                    let required = self.agreement.bitcoin.confirmations;
                    let spend =
                        self.btc
                            .spend()
                            .filter(|_| confirmations > 0)
                            .map(|(kind, depth)| OutputSpend {
                                own: kind == own,
                                depth: depth.min(required),
                            });
                    self.feed(
                        role,
                        Event::Funding {
                            txid,
                            vout,
                            confirmations,
                            spent: spend.is_some(),
                            spend,
                        },
                    )
                }
                None => (false, true),
            },
            Action::Watch(Watch::BitcoinTip) => {
                let median_time = u32::try_from(self.btc.median_time()).unwrap();
                self.feed(role, Event::BitcoinTip { median_time })
            }
        }
    }

    fn start_bob_on_offer(&mut self) {
        if self.bob.started {
            return;
        }
        let now = self.now;
        let offer = self
            .bob
            .inbox
            .iter()
            .position(|(at, body)| *at <= now && matches!(body, Body::Offer { .. }));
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

    /// Run rounds until both sessions are done or `until` passes. The
    /// chains then go on without the parties for another twenty minutes,
    /// so that a reorganization pending at the end still happens.
    pub fn run(&mut self, until: i64) {
        while self.now <= until && !self.done() {
            self.nom.advance(self.now);
            self.btc.advance(self.now);
            self.drive(Role::Alice);
            self.start_bob_on_offer();
            self.drive(Role::Bob);
            self.now += STEP;
        }
        self.alice.read(self.now);
        self.bob.read(self.now);
        self.nom.advance(self.now + 1_200);
        self.btc.advance(self.now + 1_200);
    }

    pub fn summary(&self, role: Role) -> Summary {
        self.runtime_ref(role).session().summary()
    }
}

/// Random v1b schedules within the agreement's assumptions. Each run draws:
/// - a start time, sometimes too late for Alice to fund;
/// - a block interval range, and a delay for every Bitcoin transaction of at
///   most `btc_confirm` less one interval;
/// - a confirmation delay for every NoM send, up to `confirm`;
/// - a delay for every message, up to a bound drawn from 5 s to 3,000 s;
/// - a pause for Alice anywhere, and for Bob one that ends by Alice's unlock
///   deadline, since Bob must be online from her last possible Unlock until
///   his claim is confirmed;
/// - for each party, possibly a crash after one of its first journal writes;
/// - in half of the runs, reorganizations of the NoM chain, and in half of
///   those an Alice who waits with her Unlock, as in v1a.
///
/// Every run must finish with nothing left locked. Bob's NoM entry must be
/// unlocked exactly when his claim spends Alice's output: neither party may
/// pay without being paid. `PTLC_SIM_RUNS` sets the number of runs.
#[test]
fn random_v1b_schedules_keep_the_swap_atomic() {
    random_v1b_schedules(bitcoin_agreement());
}

/// The same on signet, where in each run every block's timestamp also runs
/// ahead of the clock by a lead of up to two hours, the most that nodes
/// accept.
#[test]
fn random_signet_schedules_keep_the_swap_atomic() {
    random_v1b_schedules(signet_agreement());
}

fn random_v1b_schedules(agreement: BitcoinAgreement) {
    let runs: u64 = std::env::var("PTLC_SIM_RUNS")
        .ok()
        .and_then(|runs| runs.parse().ok())
        .unwrap_or(40);
    let btc_confirm = i64::try_from(agreement.timing.btc_confirm).unwrap();
    let unlock_deadline = agreement.alice_unlock_deadline();
    let locktime = i64::from(agreement.bitcoin.locktime);
    // Stated here, not taken from the code under test.
    let most_lead = match agreement.bitcoin.network {
        BitcoinNetwork::Regtest => 0,
        BitcoinNetwork::Signet => 7_200,
    };
    let mut seen: BTreeMap<String, u64> = BTreeMap::new();
    let mut dropped = 0;
    let mut announced = 0;
    for seed in 1..=runs {
        let mut rng = Rng::new(seed);
        let start = rng.range(T0 - 2_000, agreement.alice_fund_deadline() + 200);
        let fastest = rng.range(30, 120);
        let interval = (fastest, fastest + rng.range(0, 120));
        let delay = (0, btc_confirm - interval.1);
        let most = [5, 60, 600, 3_000][usize::try_from(rng.range(0, 3)).unwrap()];
        let required = u32::try_from(rng.range(1, 3)).unwrap();
        let bitcoin = (interval, delay);
        let mut sim = V1bSim::of(agreement.clone(), start, seed, bitcoin, most, required);
        if most_lead > 0 {
            // Half the runs have the whole lead.
            sim.btc.lead = rng.range(0, 2 * most_lead).min(most_lead);
        }
        // A one-block reorganization is final only below two confirmations.
        if required >= 2 && rng.one_in(2) {
            sim.btc.reorgs = 2;
        }
        if rng.one_in(2) {
            let from = rng.range(start, locktime);
            sim.alice.pause = Some((from, from + rng.range(0, 3_000)));
        }
        if rng.one_in(2) {
            let to = rng.range(start, unlock_deadline);
            sim.bob.pause = Some((rng.range(start, to), to));
        }
        for role in [Role::Alice, Role::Bob] {
            if rng.one_in(3) {
                sim.runtime(role).crash_at = Some(usize::try_from(rng.range(1, 40)).unwrap());
            }
        }
        if rng.one_in(2) {
            sim.nom.blocks.reorgs = Some(Reorgs {
                rng: Rng::new(seed ^ 0x4e0f),
                one_in: 2,
                after: (1, 30),
            });
            if rng.one_in(2) {
                sim.alice.offline = LATE_UNLOCKS[usize::try_from(rng.range(0, 2)).unwrap()];
            }
        }
        sim.run(locktime + 10_000);

        let context = format!(
            "seed {seed}: start {start}, blocks {interval:?} ahead by {}, delays {delay:?}, \
             messages up to {most} s, {required} confirmations, reorganizations left {}, on NoM {}, \
             pauses {:?} {:?}, crashes {:?} {:?}",
            sim.btc.lead,
            sim.btc.reorgs,
            sim.nom.blocks.reorgs.is_some(),
            sim.alice.pause,
            sim.bob.pause,
            sim.alice.crash_at,
            sim.bob.crash_at
        );
        let never_offered = !sim.bob.started
            && sim.alice.journal.is_some()
            && sim.alice.session().summary().long == LegEnd::NotFunded;
        if !sim.done() && !never_offered {
            let state = |runtime: &Runtime| match &runtime.journal {
                Some(journal) => format!(
                    "{:?} actions {:?}",
                    journal.session().summary(),
                    journal.session().actions()
                ),
                None => format!(
                    "not running, crashed in {:?}",
                    runtime.crashed_state.as_ref().map(Session::summary)
                ),
            };
            panic!(
                "{context}: unfinished at {}\nalice: {}\nbob: {}\nentry {:?}, nom {:?}, bitcoin {:?}",
                sim.now,
                state(&sim.alice),
                state(&sim.bob),
                sim.nom.entry.as_ref().map(|entry| entry.id[0]),
                sim.nom.outcome,
                sim.btc.spender,
            );
        }
        let funded = sim
            .btc
            .txs
            .iter()
            .any(|tx| tx.kind == Kind::Funding && tx.height.is_some());
        assert!(sim.nom.entry.is_none(), "{context}: NoM funds left locked");
        assert!(
            !funded || sim.btc.spender.is_some(),
            "{context}: bitcoin left locked"
        );
        let nom = sim.nom.outcome;
        let bitcoin = sim.btc.spender;
        assert_eq!(
            nom == Some(Outcome::Unlocked),
            bitcoin == Some(Kind::Claim),
            "{context}: nom {nom:?}, bitcoin {bitcoin:?}"
        );
        if sim.bob.started {
            // Each finished session reports the Bitcoin leg as the chain
            // settled it.
            let expected = match bitcoin {
                Some(Kind::Claim) => LegEnd::Redeemed,
                Some(Kind::Refund) => LegEnd::Reclaimed,
                _ => LegEnd::NotFunded,
            };
            if funded {
                assert_eq!(sim.summary(Role::Alice).long, expected, "{context}");
            }
            // Bob watches the output once he knows `t`, which he learns
            // whenever Alice unlocked.
            if nom == Some(Outcome::Unlocked) {
                assert_eq!(sim.summary(Role::Bob).long, expected, "{context}");
            }
        }
        *seen.entry(format!("{nom:?}/{bitcoin:?}")).or_default() += 1;
        dropped += usize::from(sim.nom.dropped_past(unlock_deadline));
        announced += sim.alice.told.announced + sim.bob.told.announced;
    }
    eprintln!("random v1b outcomes (nom/bitcoin): {seen:?}, {dropped} Unlocks dropped late");
    let settled = seen.get("Some(Unlocked)/Some(Claim)").copied().unwrap_or(0);
    let refunded: u64 = seen
        .iter()
        .filter(|(ends, _)| ends.contains("Refund"))
        .map(|(_, count)| count)
        .sum();
    assert!(settled > 0 && refunded > 0, "outcomes {seen:?}");
    assert!(dropped > 0, "no Unlock was dropped past the deadline");
    assert!(
        announced > 0,
        "no status told when a refund or a Reclaim would come"
    );
}

/// A short smoke run: a prompt schedule settles both legs.
#[test]
fn a_prompt_v1b_schedule_settles() {
    let mut sim = V1bSim::new(T0, 7, ((60, 60), (0, 0)), 0, 2);
    sim.run(i64::from(L) + 10_000);
    assert!(sim.done(), "unfinished at {}", sim.now);
    assert_eq!(sim.nom.outcome, Some(Outcome::Unlocked));
    assert_eq!(sim.btc.spender, Some(Kind::Claim));
    let settled = Summary {
        long: LegEnd::Redeemed,
        short: LegEnd::Redeemed,
        done: true,
    };
    assert_eq!(sim.summary(Role::Alice), settled);
    assert_eq!(sim.summary(Role::Bob), settled);
    assert!(sim.now < E, "settled at {}", sim.now);
}

/// On signet, Alice's refund can become valid two hours before its locktime. The status
/// tells Bob that time for his claim, and no other, whenever he looks.
#[test]
fn a_signet_status_tells_when_the_refund_may_come() {
    let agreement = signet_agreement();
    let refund = i64::from(agreement.bitcoin.locktime) - 7_200;
    let mut told: Vec<i64> = Vec::new();
    for minutes in 0..60 {
        let mut sim = V1bSim::of(agreement.clone(), T0, 7, ((60, 60), (0, 0)), 0, 2);
        sim.run(T0 + 60 * minutes);
        if let Some(journal) = &sim.bob.journal {
            let times = status::times(journal.session(), journal.prepared_sends());
            let claims = times
                .iter()
                .filter(|time| time.bound == Bound::BeforeRefund);
            told.extend(claims.map(|time| time.at));
        }
    }
    assert!(!told.is_empty());
    assert!(told.iter().all(|at| *at == refund), "{told:?}");
}

/// A prompt schedule with `configure` applied.
fn prompt_schedule(configure: fn(&mut V1bSim)) -> V1bSim {
    let mut sim = V1bSim::new(T0, 7, ((60, 60), (0, 0)), 0, 2);
    configure(&mut sim);
    sim
}

/// Alice's unlock deadline in the fixture agreements, computed once.
fn alice_unlock_deadline() -> i64 {
    static DEADLINE: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    *DEADLINE.get_or_init(|| bitcoin_agreement().alice_unlock_deadline())
}

/// As in v1a (`scenarios.rs`).
const LATE_UNLOCKS: [Offline; 3] = [
    |actions, now| unlocks(actions) && now < alice_unlock_deadline() - 30,
    |actions, now| unlocks(actions) && now < alice_unlock_deadline() - 20,
    |actions, now| unlocks(actions) && now < alice_unlock_deadline() - 10,
];

/// As the v1a test of the same name in `scenarios.rs`.
#[test]
fn a_dropped_v1b_unlock_goes_out_again_past_alice_s_deadline() {
    let timing = bitcoin_agreement().timing;
    let away = alice_away(E, timing.confirm, timing.skew);
    let mut dropped = 0;
    for (offline, then, seed) in dropped_unlock_runs(LATE_UNLOCKS) {
        let crash = then == Then::Crashes;
        let mut sim = V1bSim::new(T0, seed, ((60, 60), (0, 0)), 0, 2);
        sim.alice.offline = offline;
        sim.alice.crash_unrecorded = crash;
        sim.alice.pause = (then == Then::Leaves).then_some(away);
        sim.nom.blocks.reorgs = Some(Reorgs {
            rng: Rng::new(seed),
            one_in: 1,
            after: (1, 30),
        });
        sim.run(i64::from(L) + 10_000);
        let context = format!("seed {seed}, then {then:?}");
        assert!(sim.done(), "{context}: unfinished at {}", sim.now);
        assert_eq!(
            (sim.nom.outcome, sim.btc.spender),
            (Some(Outcome::Unlocked), Some(Kind::Claim)),
            "{context}: nom and bitcoin"
        );
        let settled = Summary {
            long: LegEnd::Redeemed,
            short: LegEnd::Redeemed,
            done: true,
        };
        assert_eq!(sim.summary(Role::Alice), settled, "{context}");
        assert_eq!(sim.summary(Role::Bob), settled, "{context}");
        assert_eq!(sim.alice.restarts, usize::from(crash), "{context}");
        dropped += usize::from(sim.nom.dropped_past(alice_unlock_deadline()));
    }
    assert!(
        dropped >= 18,
        "{dropped} reorganizations after the deadline"
    );
}

/// Crash each runtime right after each of its journaled events, before it
/// acts on it, and restart it in the next round. Every run must replay the
/// journal to the state it crashed in, which `restart` checks, and end on
/// both chains and in both sessions as the uninterrupted run did.
fn v1b_crash_everywhere(configure: fn(&mut V1bSim)) {
    let until = i64::from(L) + 10_000;
    let mut baseline = prompt_schedule(configure);
    baseline.run(until);
    assert!(baseline.done(), "unfinished at {}", baseline.now);
    let ends = |sim: &V1bSim| {
        (
            sim.summary(Role::Alice),
            sim.summary(Role::Bob),
            sim.nom.outcome,
            sim.btc.spender,
        )
    };
    let expected = ends(&baseline);
    for role in [Role::Alice, Role::Bob] {
        let records = baseline.runtime(role).records;
        assert!(records > 5, "{role:?} journaled {records} events");
        for crash_at in 1..=records {
            let mut sim = prompt_schedule(configure);
            sim.runtime(role).crash_at = Some(crash_at);
            sim.run(until);
            let context = format!("{role:?} crash after event {crash_at}");
            assert_eq!(sim.runtime(role).restarts, 1, "{context}");
            assert!(sim.done(), "{context}: unfinished at {}", sim.now);
            assert_eq!(ends(&sim), expected, "{context}");
        }
    }
}

#[test]
fn every_v1b_crash_point_still_settles() {
    v1b_crash_everywhere(|_| {});
    let mut sim = prompt_schedule(|_| {});
    sim.run(i64::from(L) + 10_000);
    assert_eq!(sim.nom.outcome, Some(Outcome::Unlocked));
    assert_eq!(sim.btc.spender, Some(Kind::Claim));
}

/// Bob's runtime stops whenever it would fund, until his deadline passed.
fn bob_never_funds(sim: &mut V1bSim) {
    fn deadline() -> i64 {
        static DEADLINE: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
        *DEADLINE.get_or_init(|| bitcoin_agreement().bob_fund_deadline())
    }
    sim.bob.offline = |actions, now| {
        now < deadline()
            && actions
                .iter()
                .any(|action| matches!(action, Action::Publish(Publish::Create { .. })))
    };
}

/// Bob never funds: Alice refunds her Bitcoin output, through a crash at
/// each write.
#[test]
fn every_v1b_crash_point_still_refunds_when_bob_never_funds() {
    v1b_crash_everywhere(bob_never_funds);
    let mut sim = prompt_schedule(bob_never_funds);
    sim.run(i64::from(L) + 10_000);
    assert_eq!(sim.nom.outcome, None);
    assert!(sim.nom.blocks.list.is_empty());
    assert_eq!(sim.btc.spender, Some(Kind::Refund));
    let ended = |long, short| Summary {
        long,
        short,
        done: true,
    };
    assert_eq!(
        sim.summary(Role::Alice),
        ended(LegEnd::Reclaimed, LegEnd::NotFunded)
    );
    assert_eq!(
        sim.summary(Role::Bob),
        ended(LegEnd::LeftOpen, LegEnd::NotFunded)
    );
}

/// Alice never unlocks: Bob reclaims his NoM entry and Alice refunds her
/// Bitcoin output, through a crash at each write.
#[test]
fn every_v1b_crash_point_still_refunds() {
    let refunds = |sim: &mut V1bSim| {
        sim.alice.offline = |actions, now| {
            now < E
                && actions
                    .iter()
                    .any(|action| matches!(action, Action::Publish(Publish::Unlock { .. })))
        };
    };
    v1b_crash_everywhere(refunds);
    let mut sim = prompt_schedule(refunds);
    sim.run(i64::from(L) + 10_000);
    assert_eq!(sim.nom.outcome, Some(Outcome::Reclaimed));
    assert_eq!(sim.btc.spender, Some(Kind::Refund));
    // Each party reports the peer's leg as left open: it does not watch it.
    let ended = |long, short| Summary {
        long,
        short,
        done: true,
    };
    assert_eq!(
        sim.summary(Role::Alice),
        ended(LegEnd::Reclaimed, LegEnd::LeftOpen)
    );
    assert_eq!(
        sim.summary(Role::Bob),
        ended(LegEnd::LeftOpen, LegEnd::Reclaimed)
    );
}
