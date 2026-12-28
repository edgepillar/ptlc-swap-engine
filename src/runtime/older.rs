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
//! knows of no lock looks for one before it does anything, and again before
//! it locks. It does so too before it signs another block for a Create that
//! its node does not hold: a later process may have done that already.

use zeroize::Zeroizing;

use super::{Runtime, RuntimeError, Transport, funding::funding_address};
use crate::{
    btc::txid_text,
    nom::Hash,
    session::{Role, agreement::Terms, wire::hex},
};

/// How many blocks below the account's newest are looked at. The account is
/// for this session only, which makes about ten.
const BLOCKS: u64 = 128;

impl<T: Transport> Runtime<T> {
    /// Look for a lock once, as soon as the nodes can show one.
    pub(super) fn look_for_a_lock(&mut self, now: i64) -> Result<(), RuntimeError> {
        if self.looked || self.at_stake() {
            return Ok(());
        }
        let found = self.nodes_answer(now).and_then(|()| self.no_other_lock());
        self.looked = found.is_ok();
        match found {
            Err(error @ RuntimeError::OlderCopy(_)) => Err(error),
            // The next round looks again, and a lock waits for the same nodes.
            _ => Ok(()),
        }
    }

    /// Fail with [`RuntimeError::OlderCopy`] if this session's keys have
    /// locked something, or have shown `t`, in a send that the journal does
    /// not know.
    pub(super) fn no_other_lock(&self) -> Result<(), RuntimeError> {
        let mark = Zeroizing::new(match (&self.terms, self.role()) {
            (Terms::V1a(_), _) => self.keys.lock().verification_key().to_bytes().to_vec(),
            (Terms::V1b(agreement), Role::Bob) => agreement.adaptor.to_vec(),
            // Her lock is on Bitcoin. In a swap that is over, her Unlock has
            // shown `t`.
            (Terms::V1b(_), Role::Alice) => {
                let secret = self.keys.adaptor_scalar().ok_or(RuntimeError::Keys)?;
                secret.to_vec()
            }
        });
        let other = self.own_block(BLOCKS, |block| {
            let marked = |data: Vec<u8>| data.windows(mark.len()).any(|part| *part == **mark);
            !self.journaled(&block.hash) && block.data().is_some_and(marked)
        })?;
        if let Some(block) = other {
            let hash = hex::encode(&block.hash);
            return Err(RuntimeError::OlderCopy(format!("block {hash}")));
        }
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
