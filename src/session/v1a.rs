//! v1a NoM to NoM state machines.
//!
//! Alice funds the long leg to Bob; Bob verifies it and funds the short leg to
//! Alice. Each funder pre-signs the recipient's fixed-recipient Unlock message
//! with its lock key, adapted with `T`. Alice completes Bob's pre-signature
//! with `t` and unlocks the short leg; her Unlock reveals `t`, which Bob uses
//! to complete Alice's pre-signature and unlock the long leg.
//!
//! The timing rules are those of the MVP plan: Bob funds only while
//! `now < E_short - confirm - alice_window`, Alice reveals `t` only while
//! `now < E_short - confirm - skew`, and a funder reclaims only from
//! `expiry + skew` on. Once `t` is out, Alice publishes a dropped Unlock
//! again until `E_short + skew`. Bob does not reclaim the short leg once an
//! Unlock send for it was confirmed before `E_short`, unless the entry is
//! still there at `E_short + skew + confirm`. A funder reports a leg as
//! reclaimed only when the contract executed its Reclaim. A recipient whose
//! Unlock no momentum took in time waits for the funder's Reclaim only until
//! the chain rules the Unlock out ([`Watch::Lapse`]).

use ptlc_crypto_core::{
    AdaptorPoint, CompletionSecret, PreSignature, VerificationKey,
    nom_unlock::{FixedUnlock, PTLC_CONTRACT, UnlockCall},
};

use super::{
    Action, Awaited, Draft, EntryView, Event, Fault, Intent, LegEnd, LegId, Publish, Summary,
    Watch, Witness,
    agreement::{Agreement, Terms},
    lock::{lock, signer},
    message::{AbortReason, Body},
};
use crate::nom::{
    Address, Hash,
    abi::{self, PointType},
    amount_from_u128,
};

const BIP340_POINT_TYPE: u8 = 1;
/// Valid Unlock sends of his entry that Bob keeps in mind.
const MAX_UNLOCKS: usize = 8;

/// Why a pre-signature or completion could not be produced.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignError {
    /// The key is not the lock key the agreement names for this leg.
    Key,
    /// The pre-signature does not verify for this leg and entry.
    PreSignature,
    /// The secret does not complete the pre-signature.
    Completion,
}

fn recipient(agreement: &Agreement, leg: LegId) -> Address {
    match leg {
        LegId::Long => agreement.bob.account,
        LegId::Short => agreement.alice.account,
    }
}

fn funder(agreement: &Agreement, leg: LegId) -> Address {
    match leg {
        LegId::Long => agreement.alice.account,
        LegId::Short => agreement.bob.account,
    }
}

struct LegContext {
    unlock: FixedUnlock,
    key: VerificationKey,
    adaptor: AdaptorPoint,
}

impl LegContext {
    fn new(agreement: &Agreement, leg: LegId, entry_id: Hash) -> Option<Self> {
        Some(Self {
            unlock: FixedUnlock::new(agreement.chain_id, entry_id, recipient(agreement, leg))
                .ok()?,
            key: VerificationKey::from_bytes(lock(agreement, leg)?).ok()?,
            adaptor: AdaptorPoint::from_bytes(agreement.adaptor).ok()?,
        })
    }
}

fn parse_pre_signature(bytes: &[u8; 65]) -> Option<PreSignature> {
    let pre = PreSignature::from_bytes(bytes).ok()?;
    (pre.to_bytes() == *bytes).then_some(pre)
}

/// Whether a canonical pre-signature verifies for the recipient's Unlock
/// message of this leg's entry, under the funder's lock key and `T`.
pub fn verify_pre_signature(
    agreement: &Agreement,
    leg: LegId,
    entry_id: &Hash,
    pre_signature: &[u8; 65],
) -> bool {
    let (Some(context), Some(pre)) = (
        LegContext::new(agreement, leg, *entry_id),
        parse_pre_signature(pre_signature),
    ) else {
        return false;
    };
    pre.verify(&context.key, &context.adaptor, context.unlock.message())
        .is_ok()
}

/// Pre-sign the recipient's Unlock message of this leg's entry with the key of
/// its lock, adapted with `T`. `secret` is that of the funder's key in the
/// agreement. The runtime journals the result before it sends it.
pub fn pre_sign(
    agreement: &Agreement,
    leg: LegId,
    entry_id: &Hash,
    secret: &[u8; 32],
    auxiliary: &[u8; 32],
) -> Result<[u8; 65], SignError> {
    let context = LegContext::new(agreement, leg, *entry_id).ok_or(SignError::Key)?;
    let signer = signer(agreement, leg, secret).ok_or(SignError::Key)?;
    let pre = signer
        .pre_sign(&context.adaptor, context.unlock.message(), auxiliary)
        .map_err(|_| SignError::PreSignature)?;
    Ok(pre.to_bytes())
}

/// Complete a pre-signature for this leg's entry with the secret `t`.
pub fn complete(
    agreement: &Agreement,
    leg: LegId,
    entry_id: &Hash,
    pre_signature: &[u8; 65],
    secret: &CompletionSecret,
) -> Result<[u8; 64], SignError> {
    let context = LegContext::new(agreement, leg, *entry_id).ok_or(SignError::Key)?;
    let pre = parse_pre_signature(pre_signature).ok_or(SignError::PreSignature)?;
    let verified = pre
        .verify(&context.key, &context.adaptor, context.unlock.message())
        .map_err(|_| SignError::PreSignature)?;
    verified.complete(secret).map_err(|_| SignError::Completion)
}

fn extract(
    agreement: &Agreement,
    leg: LegId,
    entry_id: &Hash,
    pre_signature: &[u8; 65],
    call: &UnlockCall<'_>,
) -> Option<CompletionSecret> {
    let context = LegContext::new(agreement, leg, *entry_id)?;
    let pre = parse_pre_signature(pre_signature)?;
    context
        .unlock
        .extract_from_call(&context.key, &context.adaptor, &pre, call)
        .ok()
}

/// Whether the contract's entry is exactly the one the agreement describes.
pub fn entry_matches(agreement: &Agreement, leg: LegId, id: &Hash, entry: &EntryView) -> bool {
    let terms = agreement.leg(leg);
    entry.id == *id
        && entry.creator == funder(agreement, leg)
        && entry.destination == recipient(agreement, leg)
        && entry.token == terms.token
        && entry.amount == amount_from_u128(terms.amount)
        && entry.expiration_time == terms.expiry
        && entry.point_type == BIP340_POINT_TYPE
        && lock(agreement, leg).is_some_and(|lock| entry.point_lock == lock)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum Presence {
    #[default]
    Unseen,
    Live,
    Gone,
}

/// A chain send of this role: its hash once prepared and the timestamp of its
/// confirming momentum once confirmed.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct ChainSend {
    pub(super) hash: Option<Hash>,
    pub(super) confirmed: Option<i64>,
    /// The blocks that `hash` replaced. One of them can still be confirmed
    /// in its place.
    earlier: Vec<Hash>,
    /// An Unlock or a Create that no momentum took before the entry's expiry,
    /// so that the contract refuses it from now on.
    lapsed: bool,
}

impl ChainSend {
    pub(super) fn prepare(&mut self, hash: Hash) -> Result<(), Fault> {
        match self.hash {
            None => self.hash = Some(hash),
            Some(prepared) if prepared == hash => {}
            Some(_) => return Err(Fault::Conflict),
        }
        Ok(())
    }

    /// Swap an unconfirmed block for its replacement.
    pub(super) fn replace(&mut self, old: Hash, hash: Hash) -> Result<(), Fault> {
        if self.hash != Some(old) {
            return Err(Fault::Unrequested);
        }
        if self.confirmed.is_some() || hash == old || self.earlier.contains(&hash) {
            return Err(Fault::Conflict);
        }
        self.hash = Some(hash);
        self.earlier.push(old);
        Ok(())
    }

    /// Take a replaced block back as the send, in place of its replacement.
    pub(super) fn restore(&mut self, hash: Hash) -> Result<(), Fault> {
        let (Some(current), Some(earlier)) = (
            &mut self.hash,
            self.earlier.iter_mut().find(|earlier| **earlier == hash),
        ) else {
            return Err(Fault::Unrequested);
        };
        if self.confirmed.is_some() {
            return Err(Fault::Conflict);
        }
        std::mem::swap(current, earlier);
        Ok(())
    }

    pub(super) fn confirm(&mut self, timestamp: i64) -> Result<(), Fault> {
        if self.hash.is_none() {
            return Err(Fault::Unrequested);
        }
        match self.confirmed {
            None => self.confirmed = Some(timestamp),
            Some(confirmed) if confirmed == timestamp => {}
            Some(_) => return Err(Fault::Conflict),
        }
        Ok(())
    }

    /// Note that no momentum up to one at `timestamp` took this Unlock or
    /// Create. That rules it out if the momentum is not from before `from`.
    fn lapse(&mut self, timestamp: i64, from: i64) -> Result<(), Fault> {
        if timestamp < from {
            return Err(Fault::Conflict);
        }
        self.lapsed = true;
        Ok(())
    }

    /// Whether an Unlock waits for a confirmation that can still come.
    pub(super) fn waits(&self) -> bool {
        self.confirmed.is_none() && !self.lapsed
    }

    pub(super) fn confirmed_before(&self, expiry: i64) -> bool {
        self.confirmed.is_some_and(|timestamp| timestamp < expiry)
    }

    pub(super) fn confirmed_from(&self, expiry: i64) -> bool {
        self.confirmed.is_some_and(|timestamp| timestamp >= expiry)
    }
}

/// The leg this role funds.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct Funded {
    pub(super) create: ChainSend,
    pub(super) presence: Presence,
    pub(super) reclaim: ChainSend,
    /// Whether the contract executed the Reclaim, learned after the entry is
    /// gone. The peer's Unlock may have been received first.
    pub(super) reclaim_executed: Option<bool>,
    /// The contract's entry differs from the agreement: a runtime defect.
    /// The session still reclaims it, but never offers it to the peer.
    pub(super) fault: bool,
}

impl Funded {
    pub(super) fn observe(&mut self, entry: Option<&EntryView>, matches: bool) {
        match (self.presence, entry) {
            (Presence::Unseen, Some(_)) => {
                self.fault |= !matches;
                self.presence = Presence::Live;
            }
            (Presence::Live, None) => self.presence = Presence::Gone,
            _ => {}
        }
    }

    /// Take a replaced Create back. The entry's id is the Create's hash. So if the
    /// later one has counted, in a branch that the node has given up, nothing holds any
    /// more that was known of its entry, and a Reclaim of that one takes back nothing.
    pub(super) fn restore_create(&mut self, hash: Hash) -> Result<(), Fault> {
        let mut create = ChainSend {
            confirmed: None,
            lapsed: false,
            ..self.create.clone()
        };
        create.restore(hash)?;
        *self = Self {
            create,
            ..Self::default()
        };
        Ok(())
    }

    /// Take a Create of another copy of this session for ours.
    pub(super) fn adopt(&mut self, hash: Hash) -> Result<(), Fault> {
        if self.presence != Presence::Unseen || self.create.confirmed.is_some() {
            return Err(Fault::Conflict);
        }
        match self.create.hash {
            None => self.create.prepare(hash),
            Some(old) => self.create.replace(old, hash),
        }
    }

    /// The contract refuses a Create confirmed at or after its expiry, and so one
    /// that is in no momentum by then.
    pub(super) fn refused(&self, expiry: i64) -> bool {
        self.presence == Presence::Unseen
            && (self.create.confirmed_from(expiry) || self.create.lapsed)
    }

    /// The Create was confirmed, or its entry was there, in a branch that the node has
    /// given up. The chain never took it, and it is too late now: see
    /// [`Event::Lapsed`].
    pub(super) fn never_made(&mut self, timestamp: i64, from: i64) -> Result<(), Fault> {
        // Otherwise the Create still goes out.
        let counted = self.create.confirmed.is_some() || self.presence == Presence::Live;
        if !counted || self.presence == Presence::Gone {
            return Err(Fault::Unrequested);
        }
        self.create.lapse(timestamp, from)?;
        self.presence = Presence::Unseen;
        Ok(())
    }

    /// Whether the entry is gone, and no Reclaim of this role took it, or may
    /// have.
    pub(super) fn taken(&self) -> bool {
        self.presence == Presence::Gone
            && (self.reclaim.hash.is_none() || self.reclaim_executed == Some(false))
    }

    /// Whether the peer may take the entry, or may have: from the Create on, since
    /// a node that stops can leave its confirmation unknown.
    pub(super) fn may_be_taken(&self, expiry: i64) -> bool {
        self.create.hash.is_some() && !self.refused(expiry) && self.reclaim_executed != Some(true)
    }

    /// Republish the Create until confirmed, then watch for its entry.
    pub(super) fn create_actions(&self, leg: LegId, expiry: i64, id: Hash, out: &mut Vec<Action>) {
        if self.refused(expiry) {
            return;
        }
        if self.create.confirmed.is_none() {
            out.push(Action::Publish(Publish::Create { leg }));
            out.push(Action::Watch(Watch::Confirmation {
                intent: Publish::Create { leg }.intent(),
                hash: id,
            }));
        }
        out.push(Action::Watch(Watch::Entry { leg, id }));
    }

    /// Reclaim a live entry: publish until confirmed, then watch it disappear.
    pub(super) fn reclaim_actions(&self, leg: LegId, id: Hash, out: &mut Vec<Action>) {
        let publish = Publish::Reclaim { leg, entry_id: id };
        if self.reclaim.confirmed.is_none() {
            out.push(Action::Publish(publish));
            if let Some(hash) = self.reclaim.hash {
                out.push(Action::Watch(Watch::Confirmation {
                    intent: publish.intent(),
                    hash,
                }));
            }
        }
    }

    /// Once the entry is gone, learn whether a Reclaim of ours removed it.
    pub(super) fn verdict_actions(&self, leg: LegId, out: &mut Vec<Action>) {
        if self.presence == Presence::Gone
            && self.reclaim_executed.is_none()
            && let Some(hash) = self.reclaim.hash
        {
            let intent = match leg {
                LegId::Long => Intent::ReclaimLong,
                LegId::Short => Intent::ReclaimShort,
            };
            out.push(Action::Watch(Watch::Verdict { intent, hash }));
        }
    }

    pub(super) fn record_verdict(&mut self, executed: bool) -> Result<(), Fault> {
        if self.presence != Presence::Gone || self.reclaim.hash.is_none() {
            return Err(Fault::Unrequested);
        }
        match self.reclaim_executed {
            None => self.reclaim_executed = Some(executed),
            Some(known) if known == executed => {}
            Some(_) => return Err(Fault::Conflict),
        }
        Ok(())
    }

    pub(super) fn end(&self, expiry: i64, acting: bool) -> LegEnd {
        match (self.create.hash, self.presence) {
            (None, _) => LegEnd::NotFunded,
            (Some(_), Presence::Unseen) if self.refused(expiry) => LegEnd::NotFunded,
            (Some(_), Presence::Unseen | Presence::Live) if acting => LegEnd::Open,
            (Some(_), Presence::Unseen | Presence::Live) => LegEnd::LeftOpen,
            (Some(_), Presence::Gone) => match (self.reclaim.hash, self.reclaim_executed) {
                (_, Some(true)) => LegEnd::Reclaimed,
                (Some(_), None) => LegEnd::Open,
                (None, _) | (_, Some(false)) => LegEnd::Redeemed,
            },
        }
    }
}

/// The leg the peer funds to this role.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct Received {
    entry_id: Option<Hash>,
    pre_signature: Option<[u8; 65]>,
    presence: Presence,
    unlock: ChainSend,
    /// Why this role will never act on the peer's leg.
    fault: Option<AbortReason>,
}

impl Received {
    /// Keep the first valid funding message. A later different one changes
    /// nothing: the first one's pre-signature stays valid for its entry.
    fn funded(&mut self, agreement: &Agreement, leg: LegId, entry_id: &Hash, pre: &[u8; 65]) {
        if self.entry_id.is_some() || self.fault.is_some() {
            return;
        }
        if verify_pre_signature(agreement, leg, entry_id, pre) {
            self.entry_id = Some(*entry_id);
            self.pre_signature = Some(*pre);
        } else {
            self.fault = Some(AbortReason::InvalidPreSignature);
        }
    }

    pub(super) fn observe(&mut self, entry: Option<&EntryView>, matches: bool) {
        match (self.presence, entry) {
            (Presence::Unseen, Some(_)) if !matches => {
                self.fault.get_or_insert(AbortReason::InvalidEntry);
            }
            (Presence::Unseen, Some(_)) => self.presence = Presence::Live,
            (Presence::Live, None) => self.presence = Presence::Gone,
            _ => {}
        }
    }

    /// Publish the Unlock while `open`, watch its confirmation, then watch
    /// the entry until the contract executes it. From `late` on, also ask
    /// whether it is too late for good, and if it is, leave the entry.
    fn unlock_actions(
        &self,
        leg: LegId,
        expiry: i64,
        witness: Witness,
        open: bool,
        late: Option<i64>,
    ) -> Vec<Action> {
        let (Some(id), Presence::Live) = (self.entry_id, self.presence) else {
            return Vec::new();
        };
        let publish = Publish::Unlock {
            leg,
            entry_id: id,
            witness,
        };
        let mut out = Vec::new();
        match (self.unlock.hash, self.unlock.confirmed) {
            (_, Some(timestamp)) if timestamp < expiry => {
                out.push(Action::Watch(Watch::Entry { leg, id }));
            }
            (_, Some(_)) => {}
            (_, None) if !self.unlock.waits() => {}
            (prepared, None) => {
                if open {
                    out.push(Action::Publish(publish));
                }
                if let Some(hash) = prepared {
                    out.push(Action::Watch(Watch::Confirmation {
                        intent: publish.intent(),
                        hash,
                    }));
                }
                if open || prepared.is_some() {
                    out.push(Action::Watch(Watch::Entry { leg, id }));
                }
                if prepared.is_some()
                    && let Some(from) = late
                {
                    out.push(Action::Watch(Watch::Lapse { leg, id, from }));
                }
            }
        }
        out
    }

    pub(super) fn end(&self, expiry: i64, acting: bool) -> LegEnd {
        match (self.entry_id, self.presence) {
            (None, _) | (Some(_), Presence::Unseen) if acting => LegEnd::Open,
            (None, _) | (Some(_), Presence::Unseen) => LegEnd::NotFunded,
            (Some(_), Presence::Live) if acting => LegEnd::Open,
            (Some(_), Presence::Live) => LegEnd::LeftOpen,
            (Some(_), Presence::Gone) if self.unlock.confirmed_before(expiry) => LegEnd::Redeemed,
            (Some(_), Presence::Gone) => LegEnd::Reclaimed,
        }
    }
}

fn requests(actions: &[Action], wanted: impl Fn(&Action) -> bool) -> Result<(), Fault> {
    if actions.iter().any(wanted) {
        Ok(())
    } else {
        Err(Fault::Unrequested)
    }
}

pub(super) fn requests_publish(actions: &[Action], intent: Intent) -> Result<(), Fault> {
    requests(
        actions,
        |action| matches!(action, Action::Publish(publish) if publish.intent() == intent),
    )
}

pub(super) fn requests_send(actions: &[Action], draft: Draft) -> Result<(), Fault> {
    requests(actions, |action| *action == Action::Send(draft))
}

/// Take a [`Event::Lapsed`] for `leg` if `actions` ask for it. One that is
/// already known changes nothing.
pub(super) fn lapse(
    unlock: &mut ChainSend,
    actions: &[Action],
    leg: LegId,
    timestamp: i64,
) -> Result<(), Fault> {
    let asked = actions.iter().find_map(|action| match action {
        Action::Watch(Watch::Lapse { leg: l, from, .. }) if *l == leg => Some(*from),
        _ => None,
    });
    match asked {
        Some(from) => unlock.lapse(timestamp, from),
        None if unlock.lapsed => Ok(()),
        None => Err(Fault::Unrequested),
    }
}

pub(super) fn touches(actions: &[Action], leg: LegId) -> bool {
    actions.iter().any(|action| match action {
        Action::Publish(Publish::Create { leg: l })
        | Action::Publish(Publish::Unlock { leg: l, .. })
        | Action::Publish(Publish::Reclaim { leg: l, .. })
        | Action::Watch(Watch::Entry { leg: l, .. })
        | Action::Watch(Watch::Lapse { leg: l, .. })
        | Action::Watch(Watch::Unlocks { leg: l, .. }) => *l == leg,
        Action::Watch(Watch::Confirmation { intent, .. } | Watch::Verdict { intent, .. }) => {
            match intent {
                Intent::CreateLong
                | Intent::UnlockLong
                | Intent::ReclaimLong
                | Intent::FundBitcoin
                | Intent::ClaimBitcoin
                | Intent::RefundBitcoin => leg == LegId::Long,
                Intent::CreateShort | Intent::UnlockShort | Intent::ReclaimShort => {
                    leg == LegId::Short
                }
            }
        }
        // In v1b the Bitcoin leg is reported as the long leg.
        Action::Publish(
            Publish::FundBitcoin | Publish::ClaimBitcoin { .. } | Publish::RefundBitcoin,
        )
        | Action::Watch(Watch::BitcoinTx { .. } | Watch::Funding { .. } | Watch::BitcoinTip)
        | Action::Send(Draft::LongFunded { .. } | Draft::BtcFunded) => leg == LegId::Long,
        Action::Send(Draft::ShortFunded { .. } | Draft::NomFunded { .. }) => leg == LegId::Short,
        Action::Send(_) | Action::Watch(Watch::Peer) => false,
    })
}

/// Alice: knows `t`, funds the long leg, unlocks the short leg.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Alice {
    agreement: Agreement,
    offer_sent: bool,
    accepted: bool,
    abort_sent: bool,
    peer_abort: Option<AbortReason>,
    /// `now >= alice_fund_deadline`.
    fund_closed: bool,
    /// `now >= alice_unlock_deadline`.
    unlock_closed: bool,
    /// Our node took the short Unlock: `t` is out.
    revealed: bool,
    /// `now >= E_short + skew`: the contract refuses an Unlock.
    unlock_over: bool,
    /// `now >= E_long + skew`.
    reclaim_open: bool,
    long: Funded,
    long_funded_sent: bool,
    short: Received,
}

impl Alice {
    pub(super) fn new(agreement: Agreement) -> Self {
        Self {
            agreement,
            offer_sent: false,
            accepted: false,
            abort_sent: false,
            peer_abort: None,
            fund_closed: false,
            unlock_closed: false,
            revealed: false,
            unlock_over: false,
            reclaim_open: false,
            long: Funded::default(),
            long_funded_sent: false,
            short: Received::default(),
        }
    }

    pub fn agreement(&self) -> &Agreement {
        &self.agreement
    }

    /// Whether `t` is out: our node took the short Unlock, or Bob used `t`,
    /// which alone removes the long entry before we may reclaim it. The
    /// second tells it to a process that stopped before it journaled the
    /// first.
    pub(super) fn revealed(&self) -> bool {
        self.revealed || self.long.presence == Presence::Gone
    }

    pub(super) fn own_entry(&self) -> Option<Hash> {
        self.long.create.hash
    }

    pub(super) fn peers_entry(&self) -> Option<Hash> {
        self.short.entry_id
    }

    fn latch(&mut self, now: i64) {
        let agreement = &self.agreement;
        self.fund_closed |= now >= agreement.alice_fund_deadline();
        self.unlock_closed |= now >= agreement.alice_unlock_deadline();
        self.unlock_over |= now >= agreement.reclaim_from(LegId::Short);
        self.reclaim_open |= now >= agreement.reclaim_from(LegId::Long);
    }

    /// Whether the short Unlock may go out. It reveals `t`, so it does only
    /// before the deadline. Once `t` is out, silence protects nothing: if a
    /// reorganization drops the Unlock, it goes out again until the contract
    /// refuses it.
    fn may_unlock(&self) -> bool {
        !self.unlock_closed || (self.revealed() && !self.unlock_over)
    }

    pub(super) fn apply(&mut self, event: &Event, now: i64) -> Result<(), Fault> {
        self.latch(now);
        match event {
            Event::Tick => Ok(()),
            Event::Sent { body } => self.sent(body),
            Event::Received { body } => self.received(body),
            Event::Prepared { intent, hash, .. } => {
                requests_publish(&self.actions(), *intent)?;
                match intent {
                    Intent::CreateLong => self.long.create.prepare(*hash),
                    Intent::UnlockShort => self.short.unlock.prepare(*hash),
                    Intent::ReclaimLong => self.long.reclaim.prepare(*hash),
                    _ => Err(Fault::Unexpected),
                }
            }
            Event::Replaced {
                intent, old, hash, ..
            } => {
                requests_publish(&self.actions(), *intent)?;
                match intent {
                    Intent::CreateLong if self.long.presence != Presence::Unseen => {
                        Err(Fault::Conflict)
                    }
                    Intent::CreateLong => self.long.create.replace(*old, *hash),
                    Intent::UnlockShort => self.short.unlock.replace(*old, *hash),
                    Intent::ReclaimLong => self.long.reclaim.replace(*old, *hash),
                    _ => Err(Fault::Unexpected),
                }
            }
            Event::Restored { intent, hash } => match intent {
                Intent::CreateLong => self.long.restore_create(*hash),
                Intent::UnlockShort => self.short.unlock.restore(*hash),
                Intent::ReclaimLong => self.long.reclaim.restore(*hash),
                _ => Err(Fault::Unexpected),
            },
            Event::Confirmed {
                intent,
                momentum_timestamp,
            } => match intent {
                Intent::CreateLong => self.long.create.confirm(*momentum_timestamp),
                Intent::UnlockShort => self.short.unlock.confirm(*momentum_timestamp),
                Intent::ReclaimLong => self.long.reclaim.confirm(*momentum_timestamp),
                _ => Err(Fault::Unexpected),
            },
            Event::Revealed if self.short.unlock.hash.is_none() => Err(Fault::Unrequested),
            Event::Revealed => {
                self.revealed = true;
                Ok(())
            }
            Event::Verdict {
                intent: Intent::ReclaimLong,
                executed,
            } => self.long.record_verdict(*executed),
            Event::Verdict { .. } => Err(Fault::Unexpected),
            Event::Lapsed {
                leg: LegId::Short,
                momentum_timestamp,
            } => {
                let actions = self.actions();
                lapse(
                    &mut self.short.unlock,
                    &actions,
                    LegId::Short,
                    *momentum_timestamp,
                )
            }
            Event::Lapsed {
                leg: LegId::Long,
                momentum_timestamp,
            } => {
                let from = self.agreement.reclaim_from(LegId::Long);
                self.long.never_made(*momentum_timestamp, from)
            }
            Event::Entry { leg, id, entry } => {
                let matches = entry
                    .as_ref()
                    .is_none_or(|entry| entry_matches(&self.agreement, *leg, id, entry));
                match leg {
                    LegId::Long if self.long.create.hash == Some(*id) => {
                        self.long.observe(entry.as_ref(), matches);
                        Ok(())
                    }
                    LegId::Short if self.short.entry_id == Some(*id) => {
                        self.short.observe(entry.as_ref(), matches);
                        Ok(())
                    }
                    _ => Err(Fault::Unrequested),
                }
            }
            Event::Adopted { .. }
            | Event::UnlockSend { .. }
            | Event::BitcoinTx { .. }
            | Event::Funding { .. }
            | Event::BitcoinTip { .. } => Err(Fault::Unexpected),
        }
    }

    fn sent(&mut self, body: &Body) -> Result<(), Fault> {
        let actions = self.actions();
        match body {
            Body::Offer { agreement } => {
                requests_send(&actions, Draft::Offer)?;
                if **agreement != Terms::V1a(self.agreement.clone()) {
                    return Err(Fault::Conflict);
                }
                self.offer_sent = true;
            }
            Body::LongFunded {
                entry_id,
                pre_signature,
            } => {
                requests_send(
                    &actions,
                    Draft::LongFunded {
                        entry_id: *entry_id,
                    },
                )?;
                if !verify_pre_signature(&self.agreement, LegId::Long, entry_id, pre_signature) {
                    return Err(Fault::Conflict);
                }
                self.long_funded_sent = true;
            }
            Body::Abort { reason } => {
                requests_send(&actions, Draft::Abort { reason: *reason })?;
                self.abort_sent = true;
            }
            Body::Accept {}
            | Body::ShortFunded { .. }
            | Body::BtcFunded { .. }
            | Body::NomFunded { .. } => return Err(Fault::Unexpected),
        }
        Ok(())
    }

    fn received(&mut self, body: &Body) -> Result<(), Fault> {
        match body {
            Body::Accept {} => self.accepted = true,
            Body::ShortFunded {
                entry_id,
                pre_signature,
            } => self
                .short
                .funded(&self.agreement, LegId::Short, entry_id, pre_signature),
            Body::Abort { reason } => {
                self.peer_abort.get_or_insert(*reason);
            }
            Body::Offer { .. }
            | Body::LongFunded { .. }
            | Body::BtcFunded { .. }
            | Body::NomFunded { .. } => return Err(Fault::Unexpected),
        }
        Ok(())
    }

    /// Alice stops before funding once her deadline passes or Bob aborts.
    fn abandoned(&self) -> bool {
        self.long.create.hash.is_none() && (self.fund_closed || self.peer_abort.is_some())
    }

    pub(super) fn actions(&self) -> Vec<Action> {
        let mut out = Vec::new();
        let Some(long_id) = self.long.create.hash else {
            if self.abandoned() {
                if self.offer_sent && self.peer_abort.is_none() && !self.abort_sent {
                    out.push(Action::Send(Draft::Abort {
                        reason: AbortReason::Timing,
                    }));
                }
            } else if !self.offer_sent {
                out.push(Action::Send(Draft::Offer));
            } else if self.accepted {
                out.push(Action::Publish(Publish::Create { leg: LegId::Long }));
            } else {
                out.push(Action::Watch(Watch::Peer));
            }
            return out;
        };

        let long_expiry = self.agreement.long.expiry;
        match self.long.presence {
            Presence::Unseen => {
                self.long
                    .create_actions(LegId::Long, long_expiry, long_id, &mut out);
            }
            Presence::Live => {
                if !self.long_funded_sent && !self.long.fault && self.peer_abort.is_none() {
                    out.push(Action::Send(Draft::LongFunded { entry_id: long_id }));
                }
                if self.reclaim_open {
                    self.long.reclaim_actions(LegId::Long, long_id, &mut out);
                }
                out.push(Action::Watch(Watch::Entry {
                    leg: LegId::Long,
                    id: long_id,
                }));
            }
            Presence::Gone => self.long.verdict_actions(LegId::Long, &mut out),
        }

        if self.short.fault.is_some() {
            return out;
        }
        match (self.short.entry_id, self.short.pre_signature) {
            (Some(id), Some(pre_signature)) => {
                if self.short.presence == Presence::Unseen && !self.unlock_closed {
                    out.push(Action::Watch(Watch::Entry {
                        leg: LegId::Short,
                        id,
                    }));
                }
                let bob_reclaims = self.agreement.reclaim_from(LegId::Short);
                out.extend(self.short.unlock_actions(
                    LegId::Short,
                    self.agreement.short.expiry,
                    Witness::CompleteWithSecret { pre_signature },
                    self.may_unlock(),
                    self.unlock_over.then_some(bob_reclaims),
                ));
            }
            _ => {
                if !self.unlock_closed
                    && self.peer_abort.is_none()
                    && self.long.presence != Presence::Gone
                    && !self.long.refused(long_expiry)
                {
                    out.push(Action::Watch(Watch::Peer));
                }
            }
        }
        out
    }

    pub(super) fn summary(&self) -> Summary {
        let actions = self.actions();
        Summary {
            long: self
                .long
                .end(self.agreement.long.expiry, touches(&actions, LegId::Long)),
            short: self
                .short
                .end(self.agreement.short.expiry, touches(&actions, LegId::Short)),
            done: actions.is_empty(),
        }
    }
}

/// The valid Unlock sends of his entry that Bob observed, with the time of the
/// momentum that confirmed each.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct SeenUnlocks(Vec<(Hash, Option<i64>)>);

impl SeenUnlocks {
    /// Take in what is new of `hash`. Returns whether it was seen before.
    pub(super) fn update(&mut self, hash: &Hash, confirmed_at: Option<i64>) -> Result<bool, Fault> {
        let Some((_, known)) = self.0.iter_mut().find(|(seen, _)| seen == hash) else {
            return Ok(false);
        };
        match (*known, confirmed_at) {
            (None, Some(_)) => *known = confirmed_at,
            (Some(known), Some(reported)) if known != reported => return Err(Fault::Conflict),
            _ => {}
        }
        Ok(true)
    }

    /// Whether one of them was confirmed before `expiry`, when the contract
    /// executes it.
    pub(super) fn in_time(&self, expiry: i64) -> bool {
        self.0
            .iter()
            .any(|(_, at)| at.is_some_and(|timestamp| timestamp < expiry))
    }

    /// Whether one more could tell Bob something. Once there are
    /// [`MAX_UNLOCKS`], only the first one that was confirmed in time does.
    /// Alice can sign as many others as she likes.
    pub(super) fn wants(&self, confirmed_at: Option<i64>, expiry: i64) -> bool {
        self.0.len() < MAX_UNLOCKS
            || confirmed_at.is_some_and(|timestamp| timestamp < expiry) && !self.in_time(expiry)
    }

    /// Keep one more, in the place of the last one if there is no room.
    pub(super) fn keep(&mut self, hash: Hash, confirmed_at: Option<i64>) {
        self.0.truncate(MAX_UNLOCKS - 1);
        self.0.push((hash, confirmed_at));
    }
}

/// Bob: funds the short leg after verifying the long leg, learns `t` from
/// Alice's short Unlock and unlocks the long leg.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Bob {
    agreement: Agreement,
    accept_sent: bool,
    abort_sent: bool,
    peer_abort: Option<AbortReason>,
    /// `now >= bob_fund_deadline`.
    fund_closed: bool,
    /// `now >= E_short + skew`.
    reclaim_open: bool,
    /// `now >= E_short + skew + confirm`.
    reclaim_anyway: bool,
    /// `now >= bob_unlock_until`.
    unlock_closed: bool,
    /// `now >= E_long + skew`: the contract refuses an Unlock.
    unlock_over: bool,
    long: Received,
    short: Funded,
    /// Bob's pre-signature as sent in `ShortFunded`.
    short_pre_signature: Option<[u8; 65]>,
    unlocks: SeenUnlocks,
    /// Alice's long pre-signature completed with the `t` her Unlock revealed.
    long_signature: Option<[u8; 64]>,
}

impl Bob {
    pub(super) fn new(agreement: Agreement) -> Self {
        Self {
            agreement,
            accept_sent: false,
            abort_sent: false,
            peer_abort: None,
            fund_closed: false,
            reclaim_open: false,
            reclaim_anyway: false,
            unlock_closed: false,
            unlock_over: false,
            long: Received::default(),
            short: Funded::default(),
            short_pre_signature: None,
            unlocks: SeenUnlocks::default(),
            long_signature: None,
        }
    }

    pub fn agreement(&self) -> &Agreement {
        &self.agreement
    }

    fn latch(&mut self, now: i64) {
        let agreement = &self.agreement;
        self.fund_closed |= now >= agreement.bob_fund_deadline();
        self.reclaim_open |= now >= agreement.reclaim_from(LegId::Short);
        self.reclaim_anyway |= now >= agreement.bob_reclaims_anyway_from();
        self.unlock_closed |= now >= agreement.bob_unlock_until();
        self.unlock_over |= now >= agreement.reclaim_from(LegId::Long);
    }

    pub(super) fn apply(&mut self, event: &Event, now: i64) -> Result<(), Fault> {
        self.latch(now);
        match event {
            Event::Tick => Ok(()),
            Event::Sent { body } => self.sent(body),
            Event::Received { body } => self.received(body),
            Event::Prepared { intent, hash, .. } => {
                requests_publish(&self.actions(), *intent)?;
                match intent {
                    Intent::CreateShort => self.short.create.prepare(*hash),
                    Intent::UnlockLong => self.long.unlock.prepare(*hash),
                    Intent::ReclaimShort => self.short.reclaim.prepare(*hash),
                    _ => Err(Fault::Unexpected),
                }
            }
            Event::Replaced {
                intent, old, hash, ..
            } => {
                requests_publish(&self.actions(), *intent)?;
                match intent {
                    Intent::CreateShort if self.short.presence != Presence::Unseen => {
                        Err(Fault::Conflict)
                    }
                    Intent::CreateShort => self.short.create.replace(*old, *hash),
                    Intent::UnlockLong => self.long.unlock.replace(*old, *hash),
                    Intent::ReclaimShort => self.short.reclaim.replace(*old, *hash),
                    _ => Err(Fault::Unexpected),
                }
            }
            Event::Restored { intent, hash } => match intent {
                Intent::CreateShort => self.short.restore_create(*hash),
                Intent::UnlockLong => self.long.unlock.restore(*hash),
                Intent::ReclaimShort => self.short.reclaim.restore(*hash),
                _ => Err(Fault::Unexpected),
            },
            Event::Confirmed {
                intent,
                momentum_timestamp,
            } => match intent {
                Intent::CreateShort => self.short.create.confirm(*momentum_timestamp),
                Intent::UnlockLong => self.long.unlock.confirm(*momentum_timestamp),
                Intent::ReclaimShort => self.short.reclaim.confirm(*momentum_timestamp),
                _ => Err(Fault::Unexpected),
            },
            Event::Verdict {
                intent: Intent::ReclaimShort,
                executed,
            } => self.short.record_verdict(*executed),
            Event::Verdict { .. } => Err(Fault::Unexpected),
            Event::Lapsed {
                leg: LegId::Long,
                momentum_timestamp,
            } => {
                let actions = self.actions();
                lapse(
                    &mut self.long.unlock,
                    &actions,
                    LegId::Long,
                    *momentum_timestamp,
                )
            }
            Event::Lapsed {
                leg: LegId::Short,
                momentum_timestamp,
            } => {
                let from = self.agreement.reclaim_from(LegId::Short);
                self.short.never_made(*momentum_timestamp, from)
            }
            Event::Entry { leg, id, entry } => {
                let matches = entry
                    .as_ref()
                    .is_none_or(|entry| entry_matches(&self.agreement, *leg, id, entry));
                match leg {
                    LegId::Long if self.long.entry_id == Some(*id) => {
                        self.long.observe(entry.as_ref(), matches);
                        Ok(())
                    }
                    LegId::Short if self.short.create.hash == Some(*id) => {
                        let made = self
                            .short
                            .create
                            .confirmed_before(self.agreement.short.expiry);
                        match self.short.presence {
                            // It was there, and this journal never saw it: it is
                            // an older copy, and Alice has got the pre-signature
                            // from the newest.
                            Presence::Unseen if made && entry.is_none() => {
                                self.short.presence = Presence::Gone;
                            }
                            _ => self.short.observe(entry.as_ref(), matches),
                        }
                        Ok(())
                    }
                    _ => Err(Fault::Unrequested),
                }
            }
            Event::UnlockSend {
                leg: LegId::Short,
                hash,
                sender,
                amount,
                data,
                confirmed_at,
            } => self.unlock_seen(hash, sender, amount, data, *confirmed_at),
            Event::Adopted {
                intent: Intent::CreateShort,
                hash,
                ..
            } => {
                self.short.adopt(*hash)?;
                // With nothing at stake, the session went by the local clock. A
                // wrong one may have closed what is open.
                self.fund_closed = false;
                self.reclaim_open = false;
                self.reclaim_anyway = false;
                self.unlock_closed = false;
                self.unlock_over = false;
                self.latch(now);
                Ok(())
            }
            Event::Adopted { .. }
            | Event::Revealed
            | Event::UnlockSend { .. }
            | Event::BitcoinTx { .. }
            | Event::Funding { .. }
            | Event::BitcoinTip { .. } => Err(Fault::Unexpected),
        }
    }

    fn sent(&mut self, body: &Body) -> Result<(), Fault> {
        let actions = self.actions();
        match body {
            Body::Accept {} => {
                requests_send(&actions, Draft::Accept)?;
                self.accept_sent = true;
            }
            Body::ShortFunded {
                entry_id,
                pre_signature,
            } => {
                requests_send(
                    &actions,
                    Draft::ShortFunded {
                        entry_id: *entry_id,
                    },
                )?;
                if !verify_pre_signature(&self.agreement, LegId::Short, entry_id, pre_signature) {
                    return Err(Fault::Conflict);
                }
                self.short_pre_signature = Some(*pre_signature);
            }
            Body::Abort { reason } => {
                requests_send(&actions, Draft::Abort { reason: *reason })?;
                self.abort_sent = true;
            }
            Body::Offer { .. }
            | Body::LongFunded { .. }
            | Body::BtcFunded { .. }
            | Body::NomFunded { .. } => return Err(Fault::Unexpected),
        }
        Ok(())
    }

    fn received(&mut self, body: &Body) -> Result<(), Fault> {
        match body {
            Body::LongFunded {
                entry_id,
                pre_signature,
            } => self
                .long
                .funded(&self.agreement, LegId::Long, entry_id, pre_signature),
            Body::Abort { reason } => {
                self.peer_abort.get_or_insert(*reason);
            }
            Body::Offer { .. }
            | Body::Accept {}
            | Body::ShortFunded { .. }
            | Body::BtcFunded { .. }
            | Body::NomFunded { .. } => {
                return Err(Fault::Unexpected);
            }
        }
        Ok(())
    }

    fn unlock_seen(
        &mut self,
        hash: &Hash,
        sender: &Address,
        amount: &[u8; 32],
        data: &[u8],
        confirmed_at: Option<i64>,
    ) -> Result<(), Fault> {
        let (Some(short_id), Some(short_pre)) = (self.short.create.hash, self.short_pre_signature)
        else {
            return Err(Fault::Unrequested);
        };
        // An adopted Create can be older than what he knows of Alice's entry.
        // He reads the Unlock again once he has her message.
        if self.long.entry_id.is_none() {
            return Ok(());
        }
        if self.unlocks.update(hash, confirmed_at)? {
            return Ok(());
        }
        // A send that cannot unlock this entry tells Bob nothing.
        let expiry = self.agreement.short.expiry;
        if *amount != [0; 32] || !self.unlocks.wants(confirmed_at, expiry) {
            return Ok(());
        }
        // Read the call as the contract does, so that no encoding it accepts
        // hides the secret, then give ptlc-crypto-core its canonical packing.
        // An Unlock pays its sender; a ProxyUnlock, from any account, pays
        // the destination it names.
        let Some(decoded) = abi::decode_unlock(data).filter(|call| call.id == short_id) else {
            return Ok(());
        };
        let canonical = match decoded.destination {
            None => abi::unlock(&decoded.id, PointType::Bip340, &decoded.witness),
            Some(destination) => abi::proxy_unlock(
                &decoded.id,
                &destination,
                PointType::Bip340,
                &decoded.witness,
            ),
        };
        let Ok(canonical) = canonical else {
            return Ok(());
        };
        let call = UnlockCall {
            chain_id: self.agreement.chain_id,
            contract: PTLC_CONTRACT,
            sender: *sender,
            data: &canonical,
        };
        let Some(secret) = extract(&self.agreement, LegId::Short, &short_id, &short_pre, &call)
        else {
            return Ok(());
        };
        self.unlocks.keep(*hash, confirmed_at);
        if self.long_signature.is_none()
            && let (Some(long_id), Some(long_pre)) = (self.long.entry_id, self.long.pre_signature)
        {
            self.long_signature =
                complete(&self.agreement, LegId::Long, &long_id, &long_pre, &secret).ok();
        }
        Ok(())
    }

    /// Why Bob stops before funding, if he does.
    fn abandon_reason(&self) -> Option<AbortReason> {
        if self.short.create.hash.is_some() {
            return None;
        }
        if let Some(reason) = self.peer_abort {
            return Some(reason);
        }
        if let Some(reason) = self.long.fault {
            return Some(reason);
        }
        if self.long.presence == Presence::Gone {
            return Some(AbortReason::InvalidEntry);
        }
        self.fund_closed.then_some(AbortReason::Timing)
    }

    /// An Unlock send confirmed before `E_short` will be executed, so Bob
    /// does not reclaim once he has seen one, unless the entry outlives it:
    /// then a reorganization deeper than the agreed confirmations took the
    /// Unlock away.
    ///
    /// An unconfirmed one does not hold him back: the node may have dropped
    /// it. The runtime publishes his Reclaim only once its frontier momentum
    /// is at or past `E_short`, and momentum timestamps increase, so a send
    /// still unconfirmed then can only be judged expired. If his view lags
    /// and the Unlock was in fact confirmed in time, the contract executes it
    /// first and refuses the Reclaim, and the verdict reports that.
    fn unlock_in_time(&self) -> bool {
        self.unlocks.in_time(self.agreement.short.expiry)
    }

    /// See [`super::Session::awaits_unlock`]. Alice can unlock his entry only
    /// once she has his pre-signature.
    pub(super) fn awaits_unlock(&self) -> Option<Awaited> {
        (self.short_pre_signature.is_some()
            && self.long.entry_id.is_some()
            && self.short.may_be_taken(self.agreement.short.expiry)
            && self.long_signature.is_none()
            && !self.unlock_closed)
            .then(|| Awaited {
                gone: self.short.taken(),
                until: self.agreement.long.expiry,
            })
    }

    pub(super) fn own_entry(&self) -> Option<Hash> {
        self.short.create.hash
    }

    pub(super) fn peers_entry(&self) -> Option<Hash> {
        self.long.entry_id
    }

    /// When Bob reclaims his entry if it is still there, as far as he knows.
    pub(super) fn reclaims_from(&self) -> i64 {
        if self.unlock_in_time() {
            self.agreement.bob_reclaims_anyway_from()
        } else {
            self.agreement.reclaim_from(LegId::Short)
        }
    }

    pub(super) fn actions(&self) -> Vec<Action> {
        let mut out = Vec::new();
        let Some(short_id) = self.short.create.hash else {
            if let Some(reason) = self.abandon_reason() {
                if self.peer_abort.is_none() && !self.abort_sent {
                    out.push(Action::Send(Draft::Abort { reason }));
                }
            } else if !self.accept_sent {
                out.push(Action::Send(Draft::Accept));
            } else {
                match (self.long.entry_id, self.long.presence) {
                    (None, _) => out.push(Action::Watch(Watch::Peer)),
                    (Some(id), Presence::Unseen) => out.push(Action::Watch(Watch::Entry {
                        leg: LegId::Long,
                        id,
                    })),
                    (Some(_), _) => {
                        out.push(Action::Publish(Publish::Create { leg: LegId::Short }))
                    }
                }
            }
            return out;
        };

        let short_expiry = self.agreement.short.expiry;
        match self.short.presence {
            Presence::Unseen => {
                self.short
                    .create_actions(LegId::Short, short_expiry, short_id, &mut out);
            }
            Presence::Live => {
                // This has Alice unlock his entry, so he must be able to answer.
                let answers = self.long.presence == Presence::Live;
                if self.short_pre_signature.is_none() && !self.short.fault && answers {
                    out.push(Action::Send(Draft::ShortFunded { entry_id: short_id }));
                }
                out.push(Action::Watch(Watch::Entry {
                    leg: LegId::Short,
                    id: short_id,
                }));
            }
            Presence::Gone => {
                // He needs his pre-signature to read `t` from her Unlock. It is
                // the same when it is built again.
                if self.short_pre_signature.is_none() && self.short.taken() && !self.unlock_closed {
                    out.push(Action::Send(Draft::ShortFunded { entry_id: short_id }));
                }
                self.short.verdict_actions(LegId::Short, &mut out);
            }
        }

        // He funds only once he has seen her entry. If he has adopted his Create,
        // her message comes again: she sends it each minute.
        let reclaimed = self.short.reclaim_executed == Some(true);
        if !self.unlock_closed && !reclaimed && self.long.fault.is_none() {
            match (self.long.entry_id, self.long.presence) {
                (None, _) => out.push(Action::Watch(Watch::Peer)),
                (Some(id), Presence::Unseen) => out.push(Action::Watch(Watch::Entry {
                    leg: LegId::Long,
                    id,
                })),
                _ => {}
            }
        }

        // Alice can reveal `t` only after Bob's pre-signature reached her.
        // Keep looking for her Unlock until it is found or useless: the long
        // Unlock window closed, or Bob reclaimed the short leg himself.
        if self.short_pre_signature.is_some()
            && self.long.entry_id.is_some()
            && self.long_signature.is_none()
            && !self.unlock_closed
            && !reclaimed
            && !self.short.refused(short_expiry)
        {
            out.push(Action::Watch(Watch::Unlocks {
                leg: LegId::Short,
                id: short_id,
            }));
        }
        if let Some(signature) = self.long_signature {
            let alice_reclaims = self.agreement.reclaim_from(LegId::Long);
            out.extend(self.long.unlock_actions(
                LegId::Long,
                self.agreement.long.expiry,
                Witness::Signature(signature),
                !self.unlock_closed,
                self.unlock_over.then_some(alice_reclaims),
            ));
        }
        // Last: the search for her Unlock and the answer to it have a
        // deadline, and the Reclaim has none. After a long stop, her Unlock
        // may already have taken the entry.
        if self.short.presence == Presence::Live
            && self.reclaim_open
            && (self.reclaim_anyway || !self.unlock_in_time())
        {
            self.short.reclaim_actions(LegId::Short, short_id, &mut out);
        }
        out
    }

    pub(super) fn summary(&self) -> Summary {
        let actions = self.actions();
        Summary {
            long: self
                .long
                .end(self.agreement.long.expiry, touches(&actions, LegId::Long)),
            short: self
                .short
                .end(self.agreement.short.expiry, touches(&actions, LegId::Short)),
            done: actions.is_empty(),
        }
    }
}
