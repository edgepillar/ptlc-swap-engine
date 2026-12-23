//! Alice's funding transaction (v1b), from her wallet's coins to a refund by
//! hand.
//!
//! Her refund and Bob's claim name the funding by its txid. Two things could
//! put the same output on the chain under another txid:
//! - **Somebody changes the transaction on its way.** The signature of a
//!   legacy input has a second valid form, which anybody can compute. Her
//!   engine funds from segwit coins only, whose signatures the txid does not
//!   cover.
//! - **Her own wallet replaces it**, for example with `bumpfee`. Nothing here
//!   can stop that. The swap is over then: Bob's claim spends an output that
//!   does not exist, and so does the refund that her session knows. Nobody
//!   but her can spend the new output, since the claim needs a signature of
//!   hers that she never gave for it. From `L` on she takes it back with
//!   [`refund_by_hand`].

use std::fmt;

use bitcoin::{Transaction, consensus::deserialize};

use super::{Runtime, RuntimeError, Transport, keystore, keystore::Keystore, nodes};
use crate::{
    btc::{BitcoinClient, BitcoinRpcError, FeeLimit, txid_text},
    nom::Hash,
    session::{
        agreement::{BitcoinAgreement, Terms},
        journal::SessionJournal,
        status::utc,
        v1b::{self, BitcoinError},
    },
};

/// Whether nobody can change the txid of a signed transaction: every input
/// has its signature in the witness, which the txid does not cover.
fn keeps_its_txid(transaction: &[u8]) -> bool {
    deserialize::<Transaction>(transaction).is_ok_and(|transaction| {
        transaction
            .input
            .iter()
            .all(|input| !input.witness.is_empty())
    })
}

/// Why a refund by hand did not go out.
#[derive(Debug)]
pub enum RefundError {
    /// Only Alice of a v1b swap has bitcoin to take back.
    NotAlice,
    /// No funding was named, and her session journaled none.
    NoFunding,
    /// Neither the node nor the wallet has this transaction.
    Unknown(Hash),
    /// This transaction has no output of the swap's amount to its contract.
    NotThisSwap(Hash),
    /// No block has the output unspent.
    NotUnspent(Hash),
    /// The locktime, and the chain's median time, which has to pass it.
    TooEarly(i64, i64),
    /// The fee is below 1 sat/vB, or leaves less than the dust limit.
    Fee(u64),
    Runtime(RuntimeError),
}

impl fmt::Display for RefundError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAlice => out.write_str("only Alice of a v1b swap can refund bitcoin"),
            Self::NoFunding => {
                out.write_str("this session has funded nothing, and --funding names no transaction")
            }
            Self::Unknown(txid) => write!(
                out,
                "neither the node nor the wallet knows transaction {}",
                txid_text(txid)
            ),
            Self::NotThisSwap(txid) => write!(
                out,
                "transaction {} does not pay this swap's output",
                txid_text(txid)
            ),
            Self::NotUnspent(txid) => write!(
                out,
                "no block has the output of {} unspent: it is not confirmed yet, or it was spent",
                txid_text(txid)
            ),
            Self::TooEarly(locktime, median) => write!(
                out,
                "the refund is valid once the chain's median time has passed {}; it is at {}",
                utc(*locktime),
                utc(*median)
            ),
            Self::Fee(fee) => write!(
                out,
                "a refund cannot pay {fee} sat: it needs 1 sat/vB, and has to leave {} sat",
                super::bump::DUST_SAT
            ),
            Self::Runtime(error) => error.fmt(out),
        }
    }
}

impl<E: Into<RuntimeError>> From<E> for RefundError {
    fn from(error: E) -> Self {
        Self::Runtime(error.into())
    }
}

/// Pay the swap's bitcoin back to Alice, out of `funding` or, without one,
/// out of her session's own funding. The refund pays `fee_sat`, or what the
/// agreement says. Returns its txid. A later call with a higher fee replaces
/// it while it waits.
///
/// Her session does not learn of it.
pub fn refund_by_hand(
    journal: &SessionJournal,
    keys: &Keystore,
    node: &BitcoinClient,
    funding: Option<Hash>,
    fee_sat: Option<u64>,
) -> Result<Hash, RefundError> {
    use bitcoin::hashes::Hash as _;
    let terms = journal.session().terms();
    let Terms::V1b(mut agreement) = terms.clone() else {
        return Err(RefundError::NotAlice);
    };
    if journal.session().role() != crate::session::Role::Alice {
        return Err(RefundError::NotAlice);
    }
    nodes::check_bitcoin(&terms, Some(node), false)?;
    let bytes = match funding {
        Some(txid) => match node.raw_transaction(&txid)? {
            Some(bytes) => bytes,
            None => node
                .wallet_transaction(&txid)
                .ok()
                .flatten()
                .ok_or(RefundError::Unknown(txid))?,
        },
        None => journal
            .session()
            .bitcoin_funding()
            .ok_or(RefundError::NoFunding)?
            .to_vec(),
    };
    let txid = deserialize::<Transaction>(&bytes)
        .map_err(|_| RuntimeError::BitcoinTransaction(BitcoinError::Funding))?
        .compute_txid()
        .to_byte_array();
    let (_, vout) =
        v1b::funding_outpoint(&agreement, &bytes).ok_or(RefundError::NotThisSwap(txid))?;
    let leg = &mut agreement.bitcoin;
    leg.fee_sat = fee_sat.unwrap_or(leg.fee_sat);
    let least = v1b::refund_vsize(leg.locktime);
    let most = leg.amount_sat - super::bump::DUST_SAT;
    if !(least..=most).contains(&leg.fee_sat) {
        return Err(RefundError::Fee(leg.fee_sat));
    }
    let locktime = i64::from(leg.locktime);
    let median = i64::from(node.chain_info()?.median_time);
    if median <= locktime {
        return Err(RefundError::TooEarly(locktime, median));
    }
    if node.output_spent(&txid, vout)? {
        return Err(RefundError::NotUnspent(txid));
    }
    let refund = v1b::sign_refund(
        &agreement,
        &bytes,
        keys.bitcoin_secret(),
        &keystore::random()?,
    )
    .map_err(RuntimeError::BitcoinTransaction)?;
    node.send_raw(&refund, FeeLimit::Engine)?;
    let refund: Transaction =
        deserialize(&refund).map_err(|_| RuntimeError::BitcoinTransaction(BitcoinError::Review))?;
    Ok(refund.compute_txid().to_byte_array())
}

impl<T: Transport> Runtime<T> {
    /// Have the wallet build and sign Alice's funding. Its coins stay locked
    /// in the wallet, so that nothing else spends them, unless this fails.
    pub(super) fn build_funding(
        &self,
        agreement: &BitcoinAgreement,
    ) -> Result<Vec<u8>, RuntimeError> {
        let script = agreement.contract().commitment().script_pubkey();
        let address = bitcoin::Address::from_script(
            bitcoin::Script::from_bytes(&script),
            agreement.bitcoin.network.network(),
        )
        .map_err(|_| RuntimeError::Network)?;
        let node = self.nodes.bitcoin()?;
        let funding = node.fund_address(&address.to_string(), agreement.bitcoin.amount_sat)?;
        match self.review_funding(agreement, &funding) {
            Ok(()) => Ok(funding),
            Err(error) => {
                node.release_coins(&funding)?;
                Err(error)
            }
        }
    }

    /// Whether the rest of the swap can be built on `funding`. All of it is
    /// tried before the funding is journaled or broadcast.
    fn review_funding(
        &self,
        agreement: &BitcoinAgreement,
        funding: &[u8],
    ) -> Result<(), RuntimeError> {
        // Bob could not receive a larger one.
        if funding.len() > v1b::MAX_FUNDING_BYTES {
            return Err(RuntimeError::BitcoinTransaction(BitcoinError::Funding));
        }
        if !keeps_its_txid(funding) {
            return Err(RuntimeError::Bitcoin(BitcoinRpcError::LegacyCoin));
        }
        // Once it is out, Alice has to pre-sign Bob's claim of it, or to
        // refund it.
        let random = keystore::random()?;
        v1b::pre_sign_claim(agreement, funding, self.keys.bitcoin(), &random)
            .map_err(RuntimeError::BitcoinTransaction)?;
        v1b::sign_refund(agreement, funding, self.keys.bitcoin_secret(), &random)
            .map_err(RuntimeError::BitcoinTransaction)?;
        Ok(())
    }

    /// Whether Alice's wallet has another transaction in the place of her
    /// funding `txid`, which the node does not know. Says so, and what she
    /// can do.
    pub(super) fn funding_was_replaced(&mut self, txid: &Hash) -> bool {
        let Terms::V1b(agreement) = &self.terms else {
            return false;
        };
        let Ok(node) = self.nodes.bitcoin() else {
            return false;
        };
        let Ok(replacements) = node.wallet_replacements(txid) else {
            return false;
        };
        let Some((other, _)) = replacements.first() else {
            return false;
        };
        let pays =
            |(_, bytes): &&(Hash, Vec<u8>)| v1b::funding_outpoint(agreement, bytes).is_some();
        let old = &txid_text(txid)[..12];
        self.notes.push(match replacements.iter().find(pays) {
            Some((other, _)) => format!(
                "the wallet has put {} in the place of the funding transaction {old}. This swap \
                 cannot go on, and nobody else can take the bitcoin. After {}, stop this process \
                 and run `ptlc-swap refund --funding` with that txid",
                txid_text(other),
                utc(i64::from(agreement.bitcoin.locktime))
            ),
            None => format!(
                "the wallet has spent the coins of the funding transaction {old} in {}, which \
                 does not pay this swap: none of this party's bitcoin is locked",
                txid_text(other)
            ),
        });
        true
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::{ScriptBuf, TxIn, Witness, consensus::serialize};

    use super::*;

    /// One input whose signature the txid covers is enough.
    #[test]
    fn only_segwit_inputs_keep_a_txid() {
        let segwit = TxIn {
            witness: Witness::from_slice(&[[1; 64]]),
            ..TxIn::default()
        };
        // Behind a script hash, the script is the only one that is valid.
        let nested = TxIn {
            script_sig: ScriptBuf::from_bytes(vec![0x01, 0x00]),
            ..segwit.clone()
        };
        let legacy = TxIn {
            witness: Witness::new(),
            ..nested.clone()
        };
        let keeps = |input: &[&TxIn]| {
            keeps_its_txid(&serialize(&Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: input.iter().copied().cloned().collect(),
                output: Vec::new(),
            }))
        };
        assert!(keeps(&[&segwit]));
        assert!(keeps(&[&segwit, &nested]));
        assert!(!keeps(&[&legacy]));
        assert!(!keeps(&[&segwit, &legacy]));
        assert!(!keeps(&[&legacy, &segwit]));
        assert!(!keeps_its_txid(b"no transaction"));
    }
}
