//! Swap sessions: the agreement, peer message bodies, the per-role state
//! machines and the write-ahead session journal.
//!
//! The state machines are pure. They perform no I/O, hold no secret keys and
//! read no clock. A runtime feeds them [`Event`]s with the current time and
//! carries out the [`Action`]s they request:
//!
//! - `Send` asks the runtime to build, sign and journal one peer message, then
//!   report it back as [`Event::Sent`] and deliver it.
//! - `Publish` asks the runtime to build and sign one chain send, journal its
//!   bytes, report its hash as [`Event::Prepared`] and publish it. Once a send
//!   is prepared, the runtime republishes the same bytes while the request
//!   stands. It signs a different send for the same [`Intent`] only as an
//!   [`Event::Replaced`] of one that the node does not hold, or that waits
//!   in its pool and pays too little.
//! - `Watch` asks the runtime to keep observing the chain or the peer and to
//!   report what it sees.
//!
//! Actions follow from the state alone. Every time-dependent decision is a
//! latch that an event sets with its time, so replaying the journaled events
//! with their recorded times rebuilds the same state and the same actions.
//! The runtime may prepare only what the machine requests at that moment: a
//! [`Event::Prepared`] or [`Event::Sent`] that is no longer requested, for
//! example because a deadline passed meanwhile, is refused with
//! [`Fault::Unrequested`], and the runtime discards those bytes unpublished.

pub mod agreement;
pub mod expectation;
pub mod journal;
pub mod lock;
pub mod message;
pub mod status;
pub mod v1a;
pub mod v1b;
pub(crate) mod wire;

use serde::{Deserialize, Serialize};

use crate::nom::{Address, Hash, TokenStandard, client::PtlcEntry};
use agreement::{Agreement, AgreementError, BitcoinAgreement, Terms};
use message::{AbortReason, Body};
use wire::hex;

/// The two parties. Alice knows `t`; Bob learns it from her Unlock.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Alice,
    Bob,
}

impl Role {
    pub fn peer(self) -> Self {
        match self {
            Self::Alice => Self::Bob,
            Self::Bob => Self::Alice,
        }
    }

    pub(crate) fn code(self) -> u8 {
        match self {
            Self::Alice => 1,
            Self::Bob => 2,
        }
    }
}

/// The two NoM legs of a v1a swap. In v1b, `Short` names the NoM leg that
/// Bob funds to Alice.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LegId {
    /// Funded by Alice to Bob, with the later expiry.
    Long,
    /// Funded by Bob to Alice, with the earlier expiry.
    Short,
}

/// One chain send a role may publish at most once.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Intent {
    CreateLong,
    CreateShort,
    UnlockLong,
    UnlockShort,
    ReclaimLong,
    ReclaimShort,
    /// v1b: Alice's funding transaction for the Bitcoin output.
    FundBitcoin,
    /// v1b: Bob's claim through the claim leaf.
    ClaimBitcoin,
    /// v1b: Alice's refund through the refund leaf.
    RefundBitcoin,
}

/// A PTLC entry as the contract reports it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntryView {
    #[serde(with = "hex")]
    pub id: Hash,
    #[serde(with = "hex")]
    pub creator: Address,
    #[serde(with = "hex")]
    pub token: TokenStandard,
    #[serde(with = "hex")]
    pub amount: [u8; 32],
    pub expiration_time: i64,
    pub point_type: u8,
    #[serde(with = "hex")]
    pub point_lock: Vec<u8>,
    #[serde(with = "hex")]
    pub destination: Address,
}

impl From<&PtlcEntry> for EntryView {
    fn from(entry: &PtlcEntry) -> Self {
        Self {
            id: entry.id,
            creator: entry.creator,
            token: entry.token,
            amount: entry.amount,
            expiration_time: entry.expiration_time,
            point_type: entry.point_type,
            point_lock: entry.point_lock.clone(),
            destination: entry.destination,
        }
    }
}

/// Something the runtime observed or did.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
pub enum Event {
    /// Only time passed.
    Tick,
    /// A message from the peer, after its envelope was verified.
    Received { body: Body },
    /// A message of ours, built and journaled for a `Send` request.
    Sent { body: Body },
    /// A chain send of ours, signed and journaled for a `Publish` request.
    /// `signed` holds the exact bytes the runtime publishes; the session
    /// keeps only the hash, and the journal keeps the bytes for republishing.
    Prepared {
        intent: Intent,
        #[serde(with = "hex")]
        hash: Hash,
        #[serde(with = "hex")]
        signed: Vec<u8>,
    },
    /// A prepared NoM send replaced by a new block for the same intent. The
    /// node does not hold the old one, because it refused it or a
    /// reorganization dropped it, or it waits there and pays too little. The
    /// new block is not built on the old one, and an account height holds one
    /// block, so at most one of the two can ever execute. The session accepts
    /// it only while it still requests the send, before the send is confirmed
    /// and, for a Create, before its entry appears.
    Replaced {
        intent: Intent,
        #[serde(with = "hex")]
        old: Hash,
        #[serde(with = "hex")]
        hash: Hash,
        #[serde(with = "hex")]
        signed: Vec<u8>,
    },
    /// Our node holds a block of ours that was replaced, in a momentum or in
    /// its pool: another node still had it. It is the send again, and its
    /// replacement can no longer execute. The session accepts it before the
    /// send is confirmed and, for a Create, before its entry appears.
    Restored {
        intent: Intent,
        #[serde(with = "hex")]
        hash: Hash,
    },
    /// A Create of Bob's that another copy of this session made, and that the
    /// chain holds. This copy is from before it, and there is no newer one. He
    /// takes it as his own, in place of one of his that is in no momentum. The
    /// runtime has seen that it is the call that the agreement asks for.
    Adopted {
        intent: Intent,
        #[serde(with = "hex")]
        hash: Hash,
        #[serde(with = "hex")]
        signed: Vec<u8>,
    },
    /// A send of ours reached the required confirmations in a momentum with
    /// this timestamp.
    Confirmed {
        intent: Intent,
        momentum_timestamp: i64,
    },
    /// Our node took Alice's Unlock, so `t` is out: the node sends the block
    /// to its peers by itself. A reorganization can still drop the Unlock
    /// until it is confirmed.
    Revealed,
    /// Whether the contract executed a Reclaim of ours: `false` once it
    /// refused it, or once the entry is gone while the Reclaim is still
    /// unconfirmed, so that the contract can only refuse it.
    Verdict { intent: Intent, executed: bool },
    /// Our Unlock of this entry can no longer take effect: a momentum with
    /// this timestamp, from [`Watch::Lapse`]'s time or later, has the
    /// agreement's confirmations, no momentum up to it holds the Unlock, and
    /// the entry is still there. The contract refuses an Unlock that a later
    /// momentum confirms.
    ///
    /// For the leg this role funded: our Create can no longer take effect, in the same
    /// way, and there is no entry. It was confirmed only in a branch that the node has
    /// given up. This answers [`Watch::Entry`].
    Lapsed { leg: LegId, momentum_timestamp: i64 },
    /// The contract's current view of one entry; `None` when it does not exist.
    Entry {
        leg: LegId,
        #[serde(with = "hex")]
        id: Hash,
        entry: Option<EntryView>,
    },
    /// A send to the PTLC contract that may unlock the given entry, with the
    /// timestamp of its confirming momentum once it has the agreement's
    /// confirmations. Until then a reorganization can drop it, so it only
    /// tells Bob `t`.
    UnlockSend {
        leg: LegId,
        #[serde(with = "hex")]
        hash: Hash,
        #[serde(with = "hex")]
        sender: Address,
        #[serde(with = "hex")]
        amount: [u8; 32],
        #[serde(with = "hex")]
        data: Vec<u8>,
        confirmed_at: Option<i64>,
    },
    /// v1b: the depth of a Bitcoin transaction of ours, zero while it waits
    /// in the mempool.
    BitcoinTx {
        intent: Intent,
        /// `None` when the node knows the transaction neither in a block nor
        /// in its mempool, for example after a conflicting spend won.
        confirmations: Option<u32>,
    },
    /// v1b: the funding output as the node sees it: the depth of its
    /// transaction, whether a transaction in a block spends it, and which
    /// one. A journal written before `spend` existed reads it as unknown.
    Funding {
        #[serde(with = "hex")]
        txid: Hash,
        vout: u32,
        confirmations: u32,
        spent: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        spend: Option<OutputSpend>,
    },
    /// v1b: the median time past of the Bitcoin tip, which BIP65 compares
    /// with the refund locktime.
    BitcoinTip { median_time: u32 },
}

/// v1b: the transaction that spends the funding output in the node's best
/// chain, as the runtime found it in one view of that chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputSpend {
    /// The spend is this role's own claim (Bob) or refund (Alice).
    pub own: bool,
    /// Its depth. The runtime reports at most the agreement's
    /// `bitcoin.confirmations`, which means at least that deep.
    pub depth: u32,
}

/// A peer message the runtime should build, sign and deliver.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Draft {
    Offer,
    Accept,
    /// Pre-sign Bob's Unlock message for this long entry with Alice's lock key.
    LongFunded {
        entry_id: Hash,
    },
    /// Pre-sign Alice's Unlock message for this short entry with Bob's lock key.
    ShortFunded {
        entry_id: Hash,
    },
    Abort {
        reason: AbortReason,
    },
    /// v1b: build the claim template on the journaled funding output and
    /// pre-sign its claim-leaf digest with Alice's Bitcoin key.
    BtcFunded,
    /// v1b: announce the NoM entry locked to `T`.
    NomFunded {
        entry_id: Hash,
    },
}

/// The Unlock witness, or how the runtime obtains it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Witness {
    /// Complete this verified pre-signature with the secret `t` in the keystore.
    CompleteWithSecret { pre_signature: [u8; 65] },
    /// A signature completed from the `t` that the peer's Unlock revealed.
    Signature([u8; 64]),
    /// v1b: the secret `t` itself from the keystore, which a
    /// `PointTypeSecp256k1Point` entry takes as its witness.
    Scalar,
}

/// A chain send the runtime should prepare once and publish.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Publish {
    /// A Create for this leg, with every parameter taken from the agreement.
    Create {
        leg: LegId,
    },
    Unlock {
        leg: LegId,
        entry_id: Hash,
        witness: Witness,
    },
    Reclaim {
        leg: LegId,
        entry_id: Hash,
    },
    /// v1b: fund the Bitcoin output from Alice's wallet.
    FundBitcoin,
    /// v1b: claim the Bitcoin output with Alice's completed signature and
    /// Bob's own.
    ClaimBitcoin {
        alice_signature: [u8; 64],
    },
    /// v1b: refund the Bitcoin output to Alice.
    RefundBitcoin,
}

impl Publish {
    pub fn intent(&self) -> Intent {
        match self {
            Self::Create { leg: LegId::Long } => Intent::CreateLong,
            Self::Create { leg: LegId::Short } => Intent::CreateShort,
            Self::Unlock {
                leg: LegId::Long, ..
            } => Intent::UnlockLong,
            Self::Unlock {
                leg: LegId::Short, ..
            } => Intent::UnlockShort,
            Self::Reclaim {
                leg: LegId::Long, ..
            } => Intent::ReclaimLong,
            Self::Reclaim {
                leg: LegId::Short, ..
            } => Intent::ReclaimShort,
            Self::FundBitcoin => Intent::FundBitcoin,
            Self::ClaimBitcoin { .. } => Intent::ClaimBitcoin,
            Self::RefundBitcoin => Intent::RefundBitcoin,
        }
    }
}

/// Something the runtime should keep observing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Watch {
    /// Messages from the peer.
    Peer,
    /// The contract's view of an entry: report [`Event::Entry`].
    Entry { leg: LegId, id: Hash },
    /// Confirmation of a prepared send: report [`Event::Confirmed`].
    Confirmation { intent: Intent, hash: Hash },
    /// Whether the contract executed this Reclaim of ours once its entry is
    /// gone: report [`Event::Verdict`].
    Verdict { intent: Intent, hash: Hash },
    /// Whether our Unlock of the peer's entry is too late for good, judged
    /// by a momentum from this time or later: report [`Event::Lapsed`].
    Lapse { leg: LegId, id: Hash, from: i64 },
    /// The funder's counterparty sends to the contract that may unlock this
    /// entry: report each as [`Event::UnlockSend`].
    Unlocks { leg: LegId, id: Hash },
    /// v1b: the depth of a prepared Bitcoin transaction: report
    /// [`Event::BitcoinTx`].
    BitcoinTx { intent: Intent, txid: Hash },
    /// v1b: the funding output: report [`Event::Funding`].
    Funding { txid: Hash, vout: u32 },
    /// v1b: the median time past of the tip: report [`Event::BitcoinTip`].
    BitcoinTip,
}

/// A request from a state machine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Send(Draft),
    Publish(Publish),
    Watch(Watch),
}

/// How a leg ended, as far as this role knows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LegEnd {
    /// The leg was never funded, or its Create was refused.
    NotFunded,
    /// The entry exists and the session still acts on or waits for it.
    Open,
    /// The entry exists, but this role has nothing left to do for it.
    LeftOpen,
    /// The recipient unlocked it.
    Redeemed,
    /// The funder reclaimed it.
    Reclaimed,
}

/// An Unlock that Bob waits for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Awaited {
    /// His entry is gone, and he did not take it back: the Unlock is out.
    pub gone: bool,
    /// Until when he can answer it. In v1a, his own Unlock has to be confirmed
    /// before this. In v1b, Alice can take the bitcoin back from then on, and he
    /// can still win it for as long as she has not.
    pub until: i64,
}

/// The state of both legs from one role's point of view. In v1b, `long`
/// describes the Bitcoin leg and `short` the NoM leg.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Summary {
    pub long: LegEnd,
    pub short: LegEnd,
    /// `true` once the session requests nothing more.
    pub done: bool,
}

impl Summary {
    /// Whether the session is over, the peer took what `role` had locked, and
    /// `role` did not take the peer's leg. Someone else may have unlocked that
    /// one for `role`, and the payout then shows in its account alone.
    pub fn is_loss(&self, role: Role) -> bool {
        let (paid, got) = match role {
            Role::Alice => (self.long, self.short),
            Role::Bob => (self.short, self.long),
        };
        self.done && paid == LegEnd::Redeemed && got != LegEnd::Redeemed
    }
}

/// A runtime contract violation. The event is refused and changes nothing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fault {
    /// This role never receives or produces this event.
    Unexpected,
    /// The event names a send, message or entry the session did not request
    /// or does not know.
    Unrequested,
    /// The event contradicts an earlier one for the same step.
    Conflict,
}

/// One role's session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Session {
    Alice(v1a::Alice),
    Bob(v1a::Bob),
    BitcoinAlice(v1b::Alice),
    BitcoinBob(v1b::Bob),
}

impl Session {
    /// Start a session from validated terms. Bob's runtime checks the offer
    /// against its own keys and policy before it starts his session.
    pub fn new(role: Role, terms: Terms) -> Result<Self, AgreementError> {
        terms.validate()?;
        Ok(match (terms, role) {
            (Terms::V1a(agreement), Role::Alice) => Self::Alice(v1a::Alice::new(agreement)),
            (Terms::V1a(agreement), Role::Bob) => Self::Bob(v1a::Bob::new(agreement)),
            (Terms::V1b(agreement), Role::Alice) => Self::BitcoinAlice(v1b::Alice::new(agreement)),
            (Terms::V1b(agreement), Role::Bob) => Self::BitcoinBob(v1b::Bob::new(agreement)),
        })
    }

    pub fn role(&self) -> Role {
        match self {
            Self::Alice(_) | Self::BitcoinAlice(_) => Role::Alice,
            Self::Bob(_) | Self::BitcoinBob(_) => Role::Bob,
        }
    }

    /// The terms this session runs.
    pub fn terms(&self) -> Terms {
        match self {
            Self::Alice(alice) => Terms::V1a(alice.agreement().clone()),
            Self::Bob(bob) => Terms::V1a(bob.agreement().clone()),
            Self::BitcoinAlice(alice) => Terms::V1b(alice.agreement().clone()),
            Self::BitcoinBob(bob) => Terms::V1b(bob.agreement().clone()),
        }
    }

    /// The v1a agreement, if this is a v1a session.
    pub fn nom_pair(&self) -> Option<&Agreement> {
        match self {
            Self::Alice(alice) => Some(alice.agreement()),
            Self::Bob(bob) => Some(bob.agreement()),
            _ => None,
        }
    }

    /// The v1b agreement, if this is a v1b session.
    pub fn bitcoin_pair(&self) -> Option<&BitcoinAgreement> {
        match self {
            Self::BitcoinAlice(alice) => Some(alice.agreement()),
            Self::BitcoinBob(bob) => Some(bob.agreement()),
            _ => None,
        }
    }

    /// v1b: Alice's prepared funding transaction.
    pub fn bitcoin_funding(&self) -> Option<&[u8]> {
        match self {
            Self::BitcoinAlice(alice) => alice.funding(),
            _ => None,
        }
    }

    /// v1b: the funding transaction and claim template Bob verified.
    pub fn bitcoin_claim(&self) -> Option<v1b::ClaimParts<'_>> {
        match self {
            Self::BitcoinBob(bob) => bob.claim_parts(),
            _ => None,
        }
    }

    /// Whether Alice's `t` is known to be out: our node took her Unlock, or
    /// Bob used `t`. Never for Bob, whose own Unlock reveals nothing.
    pub fn revealed(&self) -> bool {
        match self {
            Self::Alice(alice) => alice.revealed(),
            Self::BitcoinAlice(alice) => alice.revealed(),
            Self::Bob(_) | Self::BitcoinBob(_) => false,
        }
    }

    /// Bob: what he waits for while Alice may unlock his entry, or may have
    /// done so, and he does not know `t`. In v1b, she can unlock an entry before
    /// he ever saw it live, so the runtime says whether the contract has made it
    /// and it `is_missing` now.
    pub fn awaits_unlock(&self, is_missing: bool) -> Option<Awaited> {
        match self {
            Self::Bob(bob) => bob.awaits_unlock(),
            Self::BitcoinBob(bob) => bob.awaits_unlock(is_missing),
            Self::Alice(_) | Self::BitcoinAlice(_) => None,
        }
    }

    /// The entry that this role funded.
    pub fn own_entry(&self) -> Option<Hash> {
        match self {
            Self::Alice(alice) => alice.own_entry(),
            Self::Bob(bob) => bob.own_entry(),
            Self::BitcoinAlice(_) => None,
            Self::BitcoinBob(bob) => bob.own_entry(),
        }
    }

    /// The entry that the peer funded for this role.
    pub fn peers_entry(&self) -> Option<Hash> {
        match self {
            Self::Alice(alice) => alice.peers_entry(),
            Self::Bob(bob) => bob.peers_entry(),
            Self::BitcoinAlice(alice) => alice.peers_entry(),
            Self::BitcoinBob(_) => None,
        }
    }

    /// The digest of the terms, which binds every message and journal.
    pub fn digest(&self) -> Hash {
        self.terms().digest()
    }

    /// Apply one event at time `now`. A refused event leaves the state as it
    /// was. Returns whether the state changed, which tells the runtime whether
    /// the event must be journaled.
    pub fn apply(&mut self, event: &Event, now: i64) -> Result<bool, Fault> {
        let mut next = self.clone();
        match &mut next {
            Self::Alice(alice) => alice.apply(event, now)?,
            Self::Bob(bob) => bob.apply(event, now)?,
            Self::BitcoinAlice(alice) => alice.apply(event, now)?,
            Self::BitcoinBob(bob) => bob.apply(event, now)?,
        }
        let changed = next != *self;
        *self = next;
        Ok(changed)
    }

    /// What the runtime should do now.
    pub fn actions(&self) -> Vec<Action> {
        match self {
            Self::Alice(alice) => alice.actions(),
            Self::Bob(bob) => bob.actions(),
            Self::BitcoinAlice(alice) => alice.actions(),
            Self::BitcoinBob(bob) => bob.actions(),
        }
    }

    pub fn summary(&self) -> Summary {
        match self {
            Self::Alice(alice) => alice.summary(),
            Self::Bob(bob) => bob.summary(),
            Self::BitcoinAlice(alice) => alice.summary(),
            Self::BitcoinBob(bob) => bob.summary(),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
