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

use bitcoin::{OutPoint, Transaction, Txid, consensus::deserialize};

use super::{
    Runtime, RuntimeError, Transport, keystore,
    keystore::{BitcoinOutput, Keystore},
    nodes,
};
use crate::{
    btc::{BitcoinClient, BitcoinRpcError, FeeLimit, txid_text},
    nom::Hash,
    session::{
        Session,
        agreement::{BitcoinAgreement, BitcoinNetwork, Terms},
        status::utc,
        v1b::{self, BitcoinError},
    },
};

/// The address of the output that locks Alice's bitcoin.
pub(super) fn funding_address(agreement: &BitcoinAgreement) -> Result<String, RuntimeError> {
    let script = agreement.contract().commitment().script_pubkey();
    address(&script, agreement.bitcoin.network)
}

/// The address of an output that a party has named, as its wallet writes it.
pub fn output_address(output: &BitcoinOutput) -> Result<String, RuntimeError> {
    let script = [&[0x51, 32][..], &output.key].concat();
    address(&script, output.network)
}

fn address(script: &[u8], network: BitcoinNetwork) -> Result<String, RuntimeError> {
    let script = bitcoin::Script::from_bytes(script);
    let address = bitcoin::Address::from_script(script, network.network());
    Ok(address.map_err(|_| RuntimeError::Network)?.to_string())
}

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
    /// No funding was named, her session journaled none, and the wallet has paid nothing to
    /// this address, which is that of the swap.
    NoFunding(String),
    /// Neither the node nor the wallet has this transaction.
    Unknown(Hash),
    /// This transaction locks nothing in the swap's contract.
    NotThisSwap(Hash),
    /// No block has the output unspent.
    NotUnspent(Hash),
    /// The refund would pay this address, and nobody has said that she still has it: she
    /// named no wallet, or one that does not have it or does not answer.
    Unsure(String, Option<BitcoinRpcError>),
    Elsewhere(String),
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
            Self::NoFunding(_) => out.write_str(
                "neither the session nor the last 1,000 entries of the wallet have a funding \
                     of this swap, and --funding names none",
            ),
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
                "no block has the output of {} unspent: it is not confirmed yet, or it was spent, by \
                 Bob or by an earlier refund",
                txid_text(txid)
            ),
            Self::Elsewhere(address) => write!(
                out,
                "the wallet that you named does not have {address}, which you gave `keygen` and to \
                 which the refund would go. Nothing has been sent. If you can still use that \
                 address, give it as --to. If its wallet is lost, give --to an address of one that \
                 you have"
            ),
            Self::Unsure(address, None) => write!(
                out,
                "the refund would go to {address}, which you gave `keygen`. Nothing has been sent: \
                 name the wallet that has this address, with --bitcoin-wallet, so that the refund \
                 does not go to one that you have lost. Or say with --to where it goes"
            ),
            Self::Unsure(address, Some(error)) => write!(
                out,
                "the wallet that you named does not say whether it has {address}, which you gave \
                 `keygen` and to which the refund would go: {error}. Nothing has been sent. Look at \
                 the name of the wallet, and whether the node is up, or say with --to where the \
                 refund goes"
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
/// out of her session's own funding, or that which her wallet has paid if the
/// session knows none. If more than one output is locked there,
/// it is the largest that is left. The refund pays the fee `fee_sat`, or what
/// the agreement says, and the rest goes to the output key `to`, or to the one
/// in the agreement. Returns its txid. A later call with a higher fee replaces
/// it while it waits.
///
/// Her session does not learn of it. An older one will do, and so does what the
/// beginning of a damaged journal says: only she can take what is locked there.
pub fn refund_by_hand(
    session: &Session,
    keys: &Keystore,
    node: &BitcoinClient,
    funding: Option<Hash>,
    fee_sat: Option<u64>,
    to: Option<[u8; 32]>,
) -> Result<Hash, RefundError> {
    let terms = session.terms();
    let Terms::V1b(mut agreement) = terms.clone() else {
        return Err(RefundError::NotAlice);
    };
    if session.role() != crate::session::Role::Alice {
        return Err(RefundError::NotAlice);
    }
    nodes::check_bitcoin(&terms, Some(node), false)?;
    // Nothing else depends on that key: her signature alone says where a refund goes.
    if let Some(key) = to {
        agreement.bitcoin.alice_output_key = key;
    }
    let known = match funding {
        Some(txid) => Some(match node.raw_transaction(&txid)? {
            Some(bytes) => bytes,
            None => node
                .wallet_transaction(&txid)
                .ok()
                .flatten()
                .ok_or(RefundError::Unknown(txid))?,
        }),
        None => session.bitcoin_funding().map(<[u8]>::to_vec),
    };
    if let Some(bytes) = known {
        return refund_out_of(&bytes, agreement, keys, node, fee_sat, to.is_some());
    }
    // An older copy does not know it, and the wallet that paid it does. That can
    // have paid more than once, if another copy did not know of the first.
    let mut nothing = None;
    let address = funding_address(&agreement)?;
    for txid in node.wallet_payments(&address)? {
        let bytes = node.wallet_transaction(&txid)?;
        let bytes = bytes.ok_or(RefundError::Unknown(txid))?;
        match refund_out_of(&bytes, agreement.clone(), keys, node, fee_sat, to.is_some()) {
            Err(spent @ RefundError::NotUnspent(_)) => _ = nothing.get_or_insert(spent),
            done => return done,
        }
    }
    // The newest, which may only wait for its block.
    Err(nothing.unwrap_or(RefundError::NoFunding(address)))
}

/// The same out of the outputs of this one transaction. Unless the address is `chosen` for
/// this refund, a wallet has to say that it has it: she may have lost the one that did,
/// and nothing brings back what goes there. A refund has no deadline, so it can wait.
fn refund_out_of(
    bytes: &[u8],
    mut agreement: BitcoinAgreement,
    keys: &Keystore,
    node: &BitcoinClient,
    fee_sat: Option<u64>,
    chosen: bool,
) -> Result<Hash, RefundError> {
    use bitcoin::hashes::Hash as _;
    let txid = deserialize::<Transaction>(bytes)
        .map_err(|_| RuntimeError::BitcoinTransaction(BitcoinError::Funding))?
        .compute_txid()
        .to_byte_array();
    // Whatever is locked there is hers: her wallet may have put another
    // amount in the funding's place, or more of its coins than a message to
    // Bob could hold.
    let outputs = v1b::locked_outputs(&agreement, bytes);
    if outputs.is_empty() {
        return Err(RefundError::NotThisSwap(txid));
    }
    let mut unspent = None;
    for (_, vout, value) in outputs {
        let larger = unspent.is_none_or(|(_, most)| most < value);
        if larger && !node.output_spent(&txid, vout)? {
            unspent = Some((vout, value));
        }
    }
    let (vout, value) = unspent.ok_or(RefundError::NotUnspent(txid))?;
    let address = output_address(&BitcoinOutput {
        network: agreement.bitcoin.network,
        key: agreement.bitcoin.alice_output_key,
    })?;
    if !chosen {
        match node.wallet_has(&address) {
            Ok(Some(true)) => {}
            Ok(Some(false)) => return Err(RefundError::Elsewhere(address)),
            Ok(None) => return Err(RefundError::Unsure(address, None)),
            Err(error) => return Err(RefundError::Unsure(address, Some(error))),
        }
    }
    let leg = &mut agreement.bitcoin;
    (leg.amount_sat, leg.fee_sat) = (value, fee_sat.unwrap_or(leg.fee_sat));
    let least = v1b::refund_vsize(leg.locktime);
    let most = value.saturating_sub(super::bump::DUST_SAT);
    if !(least..=most).contains(&leg.fee_sat) {
        return Err(RefundError::Fee(leg.fee_sat));
    }
    let locktime = i64::from(leg.locktime);
    let median = i64::from(node.chain_info()?.median_time);
    if median <= locktime {
        return Err(RefundError::TooEarly(locktime, median));
    }
    let refund = v1b::sign_refund_of(
        &agreement,
        bytes,
        &OutPoint::new(Txid::from_byte_array(txid), vout),
        keys.bitcoin_secret(),
        &keystore::random()?,
    )
    .map_err(RuntimeError::BitcoinTransaction)?;
    node.send_raw(&refund, FeeLimit::Engine)?;
    let refund: Transaction =
        deserialize(&refund).map_err(|_| RuntimeError::BitcoinTransaction(BitcoinError::Review))?;
    Ok(refund.compute_txid().to_byte_array())
}

/// What Alice reads when her wallet may keep coins locked for nothing.
const MAY_BE_LOCKED: &str = "the wallet may have locked the coins of a funding that will not go \
     out. This process frees them once the node answers. If it ends before that, lockunspent or \
     a restart of the node does";

impl<T: Transport> Runtime<T> {
    /// Have the wallet build and sign Alice's funding.
    pub(super) fn build_funding(
        &self,
        agreement: &BitcoinAgreement,
    ) -> Result<Vec<u8>, RuntimeError> {
        let address = funding_address(agreement)?;
        let node = self.nodes.bitcoin()?;
        let funding = node.fund_address(&address, agreement.bitcoin.amount_sat)?;
        self.review_funding(agreement, &funding)?;
        Ok(funding)
    }

    /// Have the wallet lock the `coins` of a funding that is about to be
    /// journaled, so that nothing else spends them. If nobody knows whether it
    /// has, the funding does not go out, and each round tells the wallet to free
    /// them until it answers.
    pub(super) fn lock_funding(&mut self, coins: &[OutPoint]) -> Result<(), RuntimeError> {
        let locked = self.nodes.bitcoin()?.lock_coins(coins);
        if !matches!(locked, Ok(()) | Err(BitcoinRpcError::Rpc { .. })) {
            self.notes.push(MAY_BE_LOCKED.to_owned());
        }
        Ok(locked?)
    }

    /// The same for one that comes too late.
    pub(super) fn release_funding(&mut self, coins: &[OutPoint]) -> Result<(), RuntimeError> {
        if self.nodes.bitcoin()?.release_coins(coins).is_err() {
            self.notes.push(MAY_BE_LOCKED.to_owned());
        }
        Ok(())
    }

    /// Whether the rest of the swap can be built on `funding`. All of it is
    /// tried before the funding is journaled or broadcast.
    fn review_funding(
        &self,
        agreement: &BitcoinAgreement,
        funding: &[u8],
    ) -> Result<(), RuntimeError> {
        if !keeps_its_txid(funding) {
            return Err(RuntimeError::Bitcoin(BitcoinRpcError::LegacyCoin));
        }
        // Once it is out, Alice has to pre-sign Bob's claim of it, or to
        // refund it. Neither works for a funding too large for a message to
        // Bob.
        let random = keystore::random()?;
        v1b::pre_sign_claim(agreement, funding, self.keys.bitcoin(), &random)
            .map_err(RuntimeError::BitcoinTransaction)?;
        v1b::sign_refund(agreement, funding, self.keys.bitcoin_secret(), &random)
            .map_err(RuntimeError::BitcoinTransaction)?;
        Ok(())
    }

    /// Whether something of Alice's wallet took the place of her funding
    /// `txid`, which her node does not know. Says so, and what she can do.
    ///
    /// The wallet also names what is in no block and no mempool: a
    /// replacement that was replaced in turn, or a payment that she gave up
    /// long ago. The funding can still be mined then.
    pub(super) fn funding_was_replaced(&mut self, txid: &Hash) -> bool {
        let Terms::V1b(agreement) = &self.terms else {
            return false;
        };
        let Ok(node) = self.nodes.bitcoin() else {
            return false;
        };
        let Ok(others) = node.wallet_replacements(txid) else {
            return false;
        };
        let alive: Vec<_> = others
            .iter()
            .filter_map(|(other, bytes)| {
                let depth = node.transaction_depth(other).ok().flatten()?;
                Some((txid_text(other), bytes, depth))
            })
            .collect();
        let locks = |(_, bytes, _): &&(String, &Vec<u8>, u32)| {
            !v1b::locked_outputs(agreement, bytes).is_empty()
        };
        let old = &txid_text(txid)[..12];
        let final_at = agreement.bitcoin.confirmations;
        let note = if let Some((other, ..)) = alive.iter().find(locks) {
            format!(
                "the wallet has put {other} in the place of the funding transaction {old}. This \
                 swap cannot go on, and nobody else can take the bitcoin. After {}, stop this \
                 process and run `ptlc-swap refund --funding` with that txid, and with \
                 --bitcoin-wallet",
                utc(i64::from(agreement.bitcoin.locktime))
            )
        } else if let Some((other, _, depth)) = alive.iter().max_by_key(|(.., depth)| *depth) {
            format!(
                "the wallet spends the coins of the funding transaction {old} in {other}, which \
                 locks nothing in this swap. {}",
                if *depth >= final_at {
                    "None of this party's bitcoin is locked".to_owned()
                } else {
                    format!(
                        "Once that is {final_at} blocks deep, none of this party's bitcoin is locked"
                    )
                }
            )
        } else {
            return false;
        };
        self.notes.push(note);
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
