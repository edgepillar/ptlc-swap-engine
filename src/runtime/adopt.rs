//! A lock on the chain that this copy of a session does not know, taken for its
//! own.
//!
//! A Bob whose disk is gone has a copy of his session directory at best, and
//! mostly one from before the swap. `run` ends with it, since his Create is on
//! the chain and not in the journal ([`older`](super::older)). His entry comes
//! back after its expiry. But an honest Alice unlocks it before that, and then
//! he has to answer. He still has all that he needs: his keys, the agreement, his
//! Create on the chain, and her message, which she sends each minute.
//!
//! So he can take the Create for his own, once he knows that there is no newer
//! copy. It has to be the very call that this session would have made. What
//! follows is the same as after any older copy that has the lock.
//!
//! Alice needs none of this: what she has locked comes back by hand, and nobody
//! waits for her to answer.

use std::{fmt, time::Duration};

use super::{
    Runtime, RuntimeError, Transport, clock, create_call, json, keys_match,
    keystore::Keystore,
    nodes,
    reclaim::{locks, own_blocks, takes_back},
    sender, since,
};
use crate::{
    nom::{
        Hash, PTLC_CONTRACT, amount_from_u128,
        client::{NomClient, ObservedBlock},
        encode,
    },
    session::{
        Action, Event, Intent, LegId, Role, Watch,
        agreement::Terms,
        journal::{JournalError, SessionJournal},
        status::utc,
    },
};

/// How long after `L`, in seconds, a Bob who has adopted his Create still waits
/// for the message with Alice's funding. An Alice who is there has had the time to
/// take the bitcoin back by then.
const NO_MORE_WORD: i64 = 3 * 3_600;

/// Each `run` listens for it at least this long: she may be there, and the bitcoin
/// unspent.
const LISTENS_FOR: Duration = Duration::from_secs(3_600);

/// Why this Create is not taken.
#[derive(Debug)]
pub enum AdoptError {
    /// Alice has no use for it.
    NotBob,
    /// The journal knows this one already.
    Known,
    /// No momentum of the node has it.
    Unknown,
    /// It is not the Create of this session: another account's, another call,
    /// or one with another sum.
    AnotherOne,
    /// It has so many confirmations, and needs so many.
    TooFresh(u64, u64),
    /// It came after its expiry, so the contract has paid it back.
    PaidBack,
    /// The lost copy has taken it back, or was about to.
    TakenBack,
    /// The journal has a Create of its own that is confirmed.
    HasOne,
    /// The account has made the second one after the first, which is this
    /// session's: for another swap, since a session makes one at most. The time is
    /// that of its momentum, if it has one.
    Earlier(Hash, Hash, Option<i64>),
    Runtime(RuntimeError),
}

impl fmt::Display for AdoptError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotBob => out.write_str(
                "only Bob has to answer. What Alice has locked comes back with `reclaim` or \
                 `refund`",
            ),
            Self::Known => out.write_str("the journal knows this one: start `run`"),
            Self::Unknown => out.write_str(
                "no momentum of the node has a block with this id. If `run` has just named it, it \
                 may still wait for one: try again in a moment. Otherwise the id is wrong, or the \
                 node is behind",
            ),
            Self::AnotherOne => out.write_str(
                "this is not what the session would have locked: another account made it, or it \
                 is another call of the contract, for another agreement or with another sum. \
                 Without --entry, this command looks for the right one itself",
            ),
            Self::TooFresh(has, needs) => write!(
                out,
                "it has {has} of the {needs} confirmations that it needs: try again in a moment"
            ),
            Self::PaidBack => out.write_str(
                "it came after its expiry, so the contract has paid it back. Nothing is locked, \
                 and `ptlc-swap reclaim` receives what it paid",
            ),
            Self::TakenBack => out.write_str(
                "this account has sent a Reclaim of it, which was carried out or still waits. \
                 `ptlc-swap reclaim` goes on with it. If that says that the contract has no such \
                 entry any more, come back to this command at once",
            ),
            Self::HasOne => out.write_str("the journal has another one that is confirmed"),
            Self::Earlier(this, later, at) => {
                let at = at.map_or("a moment ago".to_owned(), |at| format!("at {}", utc(at)));
                write!(
                    out,
                    "this is the wrong copy, if you have lost your newest swap: this account has \
                     locked for another swap since, {at}, with the block {}. So this copy is of \
                     an earlier one. Nothing has been changed: take the copy of the newest swap. \
                     Only if you want to go on with this earlier one, add --entry {}",
                    crate::nom::encode::hex(later),
                    crate::nom::encode::hex(this)
                )
            }
            Self::Runtime(error) => error.fmt(out),
        }
    }
}

impl<E: Into<RuntimeError>> From<E> for AdoptError {
    fn from(error: E) -> Self {
        Self::Runtime(error.into())
    }
}

/// Whether the block is the very Create that a session on `terms` makes for the
/// party with these keys. An Alice of v1b makes none.
pub(super) fn is_own_lock(
    terms: &Terms,
    keys: &Keystore,
    block: &ObservedBlock,
) -> Result<bool, RuntimeError> {
    let leg = match (terms, keys.role()) {
        (_, Role::Bob) => LegId::Short,
        (Terms::V1a(_), Role::Alice) => LegId::Long,
        (Terms::V1b(_), Role::Alice) => return Ok(false),
    };
    let (amount, token, data) = create_call(terms, leg)?;
    let Some(shown) = json(block) else {
        return Ok(false);
    };
    let is_ours = sender(block) == Some(keys.account().address())
        && shown["toAddress"] == encode::address(&PTLC_CONTRACT).as_str()
        && shown["tokenStandard"] == encode::token(&token).as_str()
        && shown["amount"]
            .as_str()
            .and_then(|text| text.parse().ok())
            .is_some_and(|shown| amount_from_u128(shown) == amount)
        && block.data() == Some(data);
    Ok(is_ours)
}

/// The newest block of Bob's account that is the Create of a session on `terms`,
/// among its last 129. Nobody has to know its id then. If the account has locked
/// for another session since, a person who has lost the newest one holds the copy of
/// an older one. `now` is the local clock: a node that is behind can show a lock, and
/// not that there is none.
pub fn find(
    terms: &Terms,
    keys: &Keystore,
    node: &NomClient,
    now: i64,
) -> Result<Option<Hash>, AdoptError> {
    if !keys_match(keys, terms, Role::Bob) {
        return Err(RuntimeError::Keys.into());
    }
    nodes::check_nom(terms, node)?;
    // Before the blocks: a node that catches up meanwhile shows old ones.
    let head = i64::try_from(node.frontier_momentum()?.timestamp).unwrap_or(i64::MAX);
    let mut later = None;
    for block in own_blocks(node, &keys.account().address())?.iter().rev() {
        if is_own_lock(terms, keys, block)? {
            return match later {
                Some((other, at)) => Err(AdoptError::Earlier(block.hash, other, at)),
                None => Ok(Some(block.hash)),
            };
        }
        if locks(block).is_some() {
            let taken = block.confirmation;
            later.get_or_insert((block.hash, taken.map(|taken| taken.momentum_timestamp)));
        }
    }
    match nodes::follows(terms, head, now) {
        true => Ok(None),
        false => Err(RuntimeError::NomBehind.into()),
    }
}

/// Whether a session on `terms` could take the Create `id` for its own: its
/// bytes, when a momentum took it, and the time of the chain.
pub fn examine(
    terms: &Terms,
    keys: &Keystore,
    node: &NomClient,
    id: &Hash,
) -> Result<(Vec<u8>, i64, i64), AdoptError> {
    let head = node.frontier_momentum()?;
    let block = node.account_block(id)?.ok_or(AdoptError::Unknown)?;
    if !is_own_lock(terms, keys, &block)? {
        return Err(AdoptError::AnotherOne);
    }
    let taken = block.confirmation.ok_or(AdoptError::Unknown)?;
    if taken.confirmations < terms.confirmations() {
        let (has, needs) = (taken.confirmations, terms.confirmations());
        return Err(AdoptError::TooFresh(has, needs));
    }
    let expiry = match terms {
        Terms::V1a(agreement) => agreement.short.expiry,
        Terms::V1b(agreement) => agreement.nom.expiry,
    };
    if taken.momentum_timestamp >= expiry {
        return Err(AdoptError::PaidBack);
    }
    if takes_back(keys, node, head.chain_id, id)? {
        return Err(AdoptError::TakenBack);
    }
    Ok((
        block.json.get().as_bytes().to_vec(),
        taken.momentum_timestamp,
        i64::try_from(head.timestamp).unwrap_or(i64::MAX),
    ))
}

/// Journal the Create `id`, which another copy of this session made, as Bob's own.
/// The caller knows that no newer copy exists. `now` is the local clock.
pub fn adopt(
    journal: &mut SessionJournal,
    keys: &Keystore,
    node: &NomClient,
    id: &Hash,
    now: i64,
) -> Result<(), AdoptError> {
    let terms = journal.session().terms();
    if journal.session().role() != Role::Bob {
        return Err(AdoptError::NotBob);
    }
    if !keys_match(keys, &terms, Role::Bob) {
        return Err(RuntimeError::Keys.into());
    }
    nodes::check_nom(&terms, node)?;
    if journal.session().own_entry() == Some(*id) {
        return Err(AdoptError::Known);
    }
    let (signed, _, chain_time) = examine(&terms, keys, node, id)?;
    let event = Event::Adopted {
        intent: Intent::CreateShort,
        hash: *id,
        signed,
    };
    // Either clock may be wrong, and one that is ahead would close what is open
    // for good.
    let time = chain_time.min(now);
    match journal.record(&event, time) {
        Ok(_) => Ok(()),
        Err(JournalError::Fault(_)) => Err(AdoptError::HasOne),
        Err(error) => Err(RuntimeError::from(error).into()),
    }
}

impl<T: Transport> Runtime<T> {
    /// Bob has adopted his Create, and lacks Alice's message about her leg.
    pub(super) fn note_the_wait(&mut self, now: i64) {
        self.listens.get_or_insert_with(clock);
        let until = match &self.terms {
            Terms::V1a(agreement) => agreement.long.expiry,
            Terms::V1b(agreement) => agreement.earliest_refund(),
        };
        let unseen = "without her message we cannot see whether she has";
        let by_when = self.by_when(until, now, unseen).unwrap_or_default();
        self.notes.push(format!(
            "waiting for Alice's message about her leg, which this copy lacks: without it, this \
             party cannot answer. She sends it again each minute while her `run` goes on, so ask \
             her to keep it going. {by_when}"
        ));
    }

    /// Whether Bob waits for nothing but that message, and it is of no use to wait
    /// any longer. In v1a, the deadline of his answer ends that. In v1b, he can
    /// answer for as long as she has not taken the bitcoin back, so it takes both
    /// [`NO_MORE_WORD`] and [`LISTENS_FOR`]. Nothing of it is journaled: each `run`
    /// listens anew.
    pub(super) fn gives_up(&mut self, now: i64) -> bool {
        let Terms::V1b(agreement) = &self.terms else {
            return false;
        };
        let over = i64::from(agreement.bitcoin.locktime) + NO_MORE_WORD;
        let gives_up = self.listens.is_some_and(|from| since(from) >= LISTENS_FOR)
            && self.session().actions() == [Action::Watch(Watch::Peer)]
            && self.session_time(now) >= over;
        if gives_up {
            self.notes.push(
                "Alice's message about her leg has not come, and she has had the time to take the \
                 bitcoin back. If her `run` starts again, start this one again too: it listens \
                 for another hour"
                    .to_owned(),
            );
        }
        gives_up
    }
}
