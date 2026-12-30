//! A session directory that is older than its swap.
//!
//! A lock is in the journal before it goes out. A copy of the session
//! directory from before that does not know of it. A party that went on from
//! such a copy would lock its funds again and follow the second lock alone:
//! the peer takes the first, and nothing says so. Past the deadline it would
//! end as if it had never locked anything. The same goes for keys that were
//! in another swap before, whose `t` may be out.
//!
//! The chains know better. What a party locks names a key of this session,
//! and nothing else of its account or wallet does. So a party whose journal
//! knows of no lock looks for one before it does anything, again before it
//! locks, and before it ends. A copy can also know of a Create, and not of the
//! block that took its place. So the party looks too while the journal has no
//! confirmation of its Create, and before it signs another block for it.

use std::time::Instant;

use zeroize::Zeroizing;

use super::{
    Runtime, RuntimeError, Transport, UNLISTED_FOR, clock, funding::funding_address, since,
};
use crate::{
    btc::txid_text,
    nom::Hash,
    session::{Intent, LegId, Role, agreement::Terms, lock::lock, wire::hex},
};

/// How many blocks below the account's newest are looked at. The account is
/// for this session only, which makes about ten.
const BLOCKS: u64 = 128;

/// Whether this process has looked for a lock that its journal does not know.
#[derive(Debug, Default)]
pub(super) struct Look {
    /// It has, and the nodes could have shown one.
    pub(super) done: bool,
    /// Since when nothing else keeps `run` from ending.
    last: Option<Instant>,
}

impl<T: Transport> Runtime<T> {
    /// Whether the journal can lack this party's lock.
    fn may_lack_a_lock(&self) -> bool {
        let mut sends = self.journal.prepared_sends().iter();
        let locks = [Intent::CreateLong, Intent::CreateShort, Intent::FundBitcoin];
        let lock = sends.find(|send| locks.contains(&send.intent));
        // Another block can have taken the place of a Create. Nothing takes
        // that of a funding.
        lock.is_none_or(|lock| !lock.confirmed && lock.intent != Intent::FundBitcoin)
    }

    /// Look once in a process. Any error but [`RuntimeError::OlderCopy`] says
    /// that the nodes could not show whether there is a lock.
    fn look(&mut self, now: i64) -> Result<(), RuntimeError> {
        if self.look.done || !self.may_lack_a_lock() {
            return Ok(());
        }
        // A node that is behind can show a lock all the same, and not that
        // there is none.
        let ready = self.nodes_answer(now);
        self.no_other_lock()?;
        ready?;
        self.look.done = true;
        Ok(())
    }

    /// Look before anything else in a round. The next one looks again if the
    /// nodes could show nothing: a lock waits for them, and so does the end.
    pub(super) fn look_at_the_start(&mut self, now: i64) -> Result<(), RuntimeError> {
        match self.look(now) {
            Err(error @ RuntimeError::OlderCopy(_)) => Err(error),
            _ => Ok(()),
        }
    }

    /// Look before `run` ends. Nodes that can show nothing keep it from that
    /// for [`UNLISTED_FOR`] only. The party reads then that nobody looked.
    pub(super) fn look_at_the_end(&mut self, now: i64) -> Result<(), RuntimeError> {
        let from = match self.look.last {
            Some(from) => from,
            // Another process can have locked since this one looked.
            None => {
                self.look.done = false;
                *self.look.last.insert(clock())
            }
        };
        match self.look(now) {
            Ok(()) => Ok(()),
            Err(error @ RuntimeError::OlderCopy(_)) => Err(error),
            Err(error) if since(from) < UNLISTED_FOR => Err(error),
            Err(error) => {
                self.notes.push(format!(
                    "nobody could see whether the keys of this session have locked anything: \
                     {error}. If this directory is an older copy, funds may be locked all the same"
                ));
                Ok(())
            }
        }
    }

    /// Fail with [`RuntimeError::OlderCopy`] if this session's keys have
    /// locked something, or have shown `t`, in a send that the journal does
    /// not know.
    pub(super) fn no_other_lock(&self) -> Result<(), RuntimeError> {
        // A Create has a lock of this agreement in v1a, and `T` in v1b. The keys
        // can also have been in another swap: then `T` is in Bob's Create of
        // v1b, Alice's Unlock shows `t` there, and a Create of the first version
        // of v1a names the lock key. A later one cannot be told.
        let lock_key = self.keys.lock().verification_key().to_bytes().to_vec();
        let lock = match (&self.terms, self.role()) {
            (Terms::V1a(agreement), Role::Alice) => lock(agreement, LegId::Long),
            (Terms::V1a(agreement), Role::Bob) => lock(agreement, LegId::Short),
            (Terms::V1b(_), _) => None,
        };
        let point = match self.keys.adaptor_scalar() {
            Some(secret) => secret.to_vec(),
            None => self.terms.adaptor().to_vec(),
        };
        let mut marks = vec![Zeroizing::new(lock_key), Zeroizing::new(point)];
        marks.extend(lock.map(|lock| Zeroizing::new(lock.to_vec())));
        let other = self.own_block(BLOCKS, |block| {
            let has = |data: &[u8], mark: &[u8]| data.windows(mark.len()).any(|part| part == mark);
            let marked = |data: Vec<u8>| marks.iter().any(|mark| has(&data, mark));
            !self.journaled(&block.hash) && block.data().is_some_and(marked)
        })?;
        if let Some(block) = other {
            let hash = hex::encode(&block.hash);
            return Err(RuntimeError::OlderCopy(format!("block {hash}")));
        }
        // Nobody looks once the journal has her funding, which this would find.
        if let (Terms::V1b(agreement), Role::Alice) = (&self.terms, self.role()) {
            let node = self.nodes.bitcoin()?;
            if let Some(txid) = node.wallet_payment(&funding_address(agreement)?)? {
                let txid = txid_text(&txid);
                return Err(RuntimeError::OlderCopy(format!("transaction {txid}")));
            }
        }
        Ok(())
    }

    fn journaled(&self, hash: &Hash) -> bool {
        self.journal.prepared_sends().iter().any(|send| {
            send.hash == *hash || send.earlier.iter().any(|(earlier, _)| earlier == hash)
        })
    }
}
