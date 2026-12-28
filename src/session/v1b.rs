//! v1b NoM to Bitcoin state machines.
//!
//! Alice funds a two-leaf Bitcoin output and gives Bob the funding
//! transaction, the unsigned claim transaction and her pre-signature over
//! its claim-leaf digest, adapted with `T`. Bob checks all three and the
//! funding depth, then funds a NoM entry locked to `T` with
//! `PointTypeSecp256k1Point` and Alice as fixed destination. Alice's Unlock
//! publishes `t`; Bob completes her pre-signature with it, adds his own
//! signature and claims the bitcoin. Past `E` Bob reclaims his entry; once
//! the median time past passes `L`, Alice refunds the output if it is still
//! unspent.
//!
//! Timing follows the MVP plan. Alice funds only while
//! `now < E - btc_confirm - confirm - alice_window`, Bob funds only while
//! `now < E - confirm - alice_window`, Alice reveals `t` only while
//! `now < E - confirm - skew`, and Bob reclaims only from `E + skew`. What
//! v1a says of an Unlock that a reorganization drops holds here too. In the
//! summary, `long` is the Bitcoin leg and `short` the NoM leg.

use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, TapLeafHash, Transaction, TxIn, TxOut, Txid, Witness,
    absolute::LockTime,
    consensus::{deserialize, serialize},
    hashes::Hash as _,
    secp256k1::{Keypair, Message, PublicKey, Secp256k1, SecretKey},
    sighash::{Prevouts, SighashCache, TapSighashType},
    transaction::Version,
};
use ptlc_crypto_core::{
    AdaptorPoint, CompletionSecret, PreSignature, VerificationKey, signing::SigningKey,
};
use sha2::{Digest, Sha256};

use super::{
    Action, Awaited, Draft, EntryView, Event, Fault, Intent, LegEnd, LegId, OutputSpend, Publish,
    Summary, Watch, Witness as UnlockWitness,
    agreement::BitcoinAgreement,
    message::{AbortReason, Body},
    v1a::{
        ChainSend, Funded, Presence, SeenUnlocks, lapse, requests_publish, requests_send, touches,
    },
};
use crate::{
    bitcoin::{
        ScriptPath, claim_template, claim_witness, funding_proof, refund_witness,
        spend_capture::Capture,
    },
    nom::{Hash, abi, amount_from_u128},
};

const POINT_TYPE: u8 = 2;
/// The largest funding transaction accepted. A `BtcFunded` message carries
/// it in hexadecimal, and each party journals that message, so it must fit
/// in one envelope and one journal record (64 KiB each) with room to spare.
/// It allows a funding transaction with about two hundred inputs.
pub const MAX_FUNDING_BYTES: usize = 30_000;
const REFUND_SEQUENCE: Sequence = Sequence(0xffff_fffe);

/// The virtual size of the signed claim. Every part of it has a fixed
/// length.
pub const CLAIM_VSIZE: u64 = 161;

/// The virtual size of the signed refund. A script holds a locktime from
/// 2038 on in one byte more.
pub fn refund_vsize(locktime: u32) -> u64 {
    138 + u64::from(locktime > i32::MAX as u32)
}

/// Why a Bitcoin transaction could not be built or signed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BitcoinError {
    /// The funding transaction has no output that matches the agreement.
    Funding,
    /// The claim template, pre-signature or completion does not verify.
    Claim,
    /// The key is not the one the agreement names.
    Key,
    /// The signed transaction failed its own review.
    Review,
}

fn p2tr(key: &[u8; 32]) -> ScriptBuf {
    let mut script = vec![0x51, 32];
    script.extend(key);
    ScriptBuf::from_bytes(script)
}

/// The outpoint of the agreement's output in a funding transaction, with
/// the transaction identifier in internal byte order.
pub fn funding_outpoint(agreement: &BitcoinAgreement, funding: &[u8]) -> Option<(Hash, u32)> {
    if funding.len() > MAX_FUNDING_BYTES {
        return None;
    }
    let transaction: Transaction = deserialize(funding).ok()?;
    // Consensus lets a coinbase output be spent only 100 blocks after its
    // own block. Bob's claim could then wait past the refund locktime, while
    // Alice already holds the NoM leg.
    if transaction.is_coinbase() {
        return None;
    }
    let script = agreement.contract().commitment().script_pubkey();
    let vout = transaction.output.iter().position(|output| {
        output.script_pubkey.as_bytes() == script
            && output.value.to_sat() == agreement.bitcoin.amount_sat
    })?;
    Some((
        transaction.compute_txid().to_byte_array(),
        u32::try_from(vout).ok()?,
    ))
}

/// Every output of a transaction that is locked in the agreement's contract,
/// for whatever amount: its index and value, with the transaction's
/// identifier. Alice can refund each of them, whether or not it is the one
/// that both parties agreed on.
pub fn locked_outputs(agreement: &BitcoinAgreement, transaction: &[u8]) -> Vec<(Hash, u32, u64)> {
    let Ok(transaction) = deserialize::<Transaction>(transaction) else {
        return Vec::new();
    };
    let script = agreement.contract().commitment().script_pubkey();
    let txid = transaction.compute_txid().to_byte_array();
    (0..)
        .zip(&transaction.output)
        .filter(|(_, output)| output.script_pubkey.as_bytes() == script)
        .map(|(vout, output)| (txid, vout, output.value.to_sat()))
        .collect()
}

fn outpoint(txid: &Hash, vout: u32) -> OutPoint {
    OutPoint::new(Txid::from_byte_array(*txid), vout)
}

/// The unsigned claim: the whole output, less the fee, to Bob's output key.
pub fn claim_template(agreement: &BitcoinAgreement, txid: &Hash, vout: u32) -> Vec<u8> {
    let leg = &agreement.bitcoin;
    serialize(&Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: outpoint(txid, vout),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(leg.amount_sat - leg.fee_sat),
            script_pubkey: p2tr(&leg.bob_output_key),
        }],
    })
}

/// Check a funding transaction, claim template and Alice's adapted
/// pre-signature against the agreement. Returns the claim-leaf digest.
pub fn verify_claim_offer(
    agreement: &BitcoinAgreement,
    funding: &[u8],
    vout: u32,
    template: &[u8],
    pre_signature: &[u8; 65],
) -> Option<[u8; 32]> {
    let (txid, found) = funding_outpoint(agreement, funding)?;
    if found != vout {
        return None;
    }
    let contract = agreement.contract();
    let matched =
        funding_proof::match_output(&contract, outpoint(&txid, vout), funding, None).ok()?;
    let terms = claim_template::Terms {
        recipient_output_key: agreement.bitcoin.bob_output_key,
        fee_sat: agreement.bitcoin.fee_sat,
    };
    let claim = claim_template::match_template(&matched, terms, template).ok()?;
    claim
        .verify_alice_pre_signature(agreement.adaptor, pre_signature)
        .ok()?;
    Some(claim.report().sighash)
}

/// Alice: build the claim template on her funding output and pre-sign its
/// claim-leaf digest with her Bitcoin key, adapted with `T`.
pub fn pre_sign_claim(
    agreement: &BitcoinAgreement,
    funding: &[u8],
    key: &SigningKey,
    auxiliary: &[u8; 32],
) -> Result<(u32, Vec<u8>, [u8; 65]), BitcoinError> {
    if key.verification_key().to_bytes() != agreement.bitcoin.alice_key {
        return Err(BitcoinError::Key);
    }
    let (txid, vout) = funding_outpoint(agreement, funding).ok_or(BitcoinError::Funding)?;
    let template = claim_template(agreement, &txid, vout);
    let contract = agreement.contract();
    let matched = funding_proof::match_output(&contract, outpoint(&txid, vout), funding, None)
        .map_err(|_| BitcoinError::Funding)?;
    let terms = claim_template::Terms {
        recipient_output_key: agreement.bitcoin.bob_output_key,
        fee_sat: agreement.bitcoin.fee_sat,
    };
    let claim = claim_template::match_template(&matched, terms, &template)
        .map_err(|_| BitcoinError::Claim)?;
    let adaptor = AdaptorPoint::from_bytes(agreement.adaptor).map_err(|_| BitcoinError::Claim)?;
    let pre = key
        .pre_sign(&adaptor, &claim.report().sighash, auxiliary)
        .map_err(|_| BitcoinError::Claim)?;
    Ok((vout, template, pre.to_bytes()))
}

fn sign_schnorr(
    secret: &[u8; 32],
    digest: [u8; 32],
    auxiliary: &[u8; 32],
) -> Result<[u8; 64], BitcoinError> {
    let secp = Secp256k1::new();
    let key = SecretKey::from_slice(secret).map_err(|_| BitcoinError::Key)?;
    let keypair = Keypair::from_secret_key(&secp, &key);
    let message = Message::from_digest(digest);
    Ok(secp
        .sign_schnorr_with_aux_rand(&message, &keypair, auxiliary)
        .serialize())
}

fn x_only(secret: &[u8; 32]) -> Result<[u8; 32], BitcoinError> {
    let key = SecretKey::from_slice(secret).map_err(|_| BitcoinError::Key)?;
    Ok(Keypair::from_secret_key(&Secp256k1::new(), &key)
        .x_only_public_key()
        .0
        .serialize())
}

/// Bob: complete the claim template with Alice's completed signature and his
/// own, then review the result before it leaves the process.
pub fn sign_claim(
    agreement: &BitcoinAgreement,
    funding: &[u8],
    template: &[u8],
    alice_signature: &[u8; 64],
    bob_secret: &[u8; 32],
    auxiliary: &[u8; 32],
) -> Result<Vec<u8>, BitcoinError> {
    if x_only(bob_secret)? != agreement.bitcoin.bob_key {
        return Err(BitcoinError::Key);
    }
    let (txid, vout) = funding_outpoint(agreement, funding).ok_or(BitcoinError::Funding)?;
    let contract = agreement.contract();
    let matched = funding_proof::match_output(&contract, outpoint(&txid, vout), funding, None)
        .map_err(|_| BitcoinError::Funding)?;
    let terms = claim_template::Terms {
        recipient_output_key: agreement.bitcoin.bob_output_key,
        fee_sat: agreement.bitcoin.fee_sat,
    };
    let claim = claim_template::match_template(&matched, terms, template)
        .map_err(|_| BitcoinError::Claim)?;
    let bob_signature = sign_schnorr(bob_secret, claim.report().sighash, auxiliary)?;
    let mut transaction: Transaction = deserialize(template).map_err(|_| BitcoinError::Claim)?;
    let [claim_control, _] = contract.commitment().control_blocks();
    transaction.input[0].witness = Witness::from_slice(&[
        bob_signature.as_slice(),
        alice_signature.as_slice(),
        contract.script(ScriptPath::Claim),
        claim_control.as_slice(),
    ]);
    let bytes = serialize(&transaction);
    let capture = Capture {
        bytes: &bytes,
        sha256: Sha256::digest(&bytes).into(),
    };
    claim_witness::review(&claim, capture, None).map_err(|_| BitcoinError::Review)?;
    Ok(bytes)
}

/// Alice: sign the refund through the refund leaf, locked until `L`, and
/// review it before it leaves the process.
pub fn sign_refund(
    agreement: &BitcoinAgreement,
    funding: &[u8],
    alice_secret: &[u8; 32],
    auxiliary: &[u8; 32],
) -> Result<Vec<u8>, BitcoinError> {
    let (txid, vout) = funding_outpoint(agreement, funding).ok_or(BitcoinError::Funding)?;
    sign_refund_of(
        agreement,
        funding,
        &outpoint(&txid, vout),
        alice_secret,
        auxiliary,
    )
}

/// [`sign_refund`] for `output` of any transaction, with its bytes: one of
/// [`locked_outputs`], whose value `agreement` has to name as its amount.
pub fn sign_refund_of(
    agreement: &BitcoinAgreement,
    funding: &[u8],
    output: &OutPoint,
    alice_secret: &[u8; 32],
    auxiliary: &[u8; 32],
) -> Result<Vec<u8>, BitcoinError> {
    let leg = &agreement.bitcoin;
    if x_only(alice_secret)? != leg.alice_key {
        return Err(BitcoinError::Key);
    }
    let contract = agreement.contract();
    let matched = funding_proof::match_output(&contract, *output, funding, None)
        .map_err(|_| BitcoinError::Funding)?;
    let previous = TxOut {
        value: Amount::from_sat(leg.amount_sat),
        script_pubkey: ScriptBuf::from_bytes(contract.commitment().script_pubkey().to_vec()),
    };
    let mut transaction = Transaction {
        version: Version::TWO,
        lock_time: LockTime::from_consensus(leg.locktime),
        input: vec![TxIn {
            previous_output: *output,
            script_sig: ScriptBuf::new(),
            sequence: REFUND_SEQUENCE,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(leg.amount_sat - leg.fee_sat),
            script_pubkey: p2tr(&leg.alice_output_key),
        }],
    };
    let [_, refund_leaf] = contract.commitment().leaf_hashes();
    let digest = SighashCache::new(&transaction)
        .taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(&[previous]),
            TapLeafHash::from_byte_array(refund_leaf),
            TapSighashType::Default,
        )
        .map_err(|_| BitcoinError::Review)?
        .to_byte_array();
    let signature = sign_schnorr(alice_secret, digest, auxiliary)?;
    let [_, refund_control] = contract.commitment().control_blocks();
    transaction.input[0].witness = Witness::from_slice(&[
        signature.as_slice(),
        contract.script(ScriptPath::Refund),
        refund_control.as_slice(),
    ]);
    let bytes = serialize(&transaction);
    let capture = Capture {
        bytes: &bytes,
        sha256: Sha256::digest(&bytes).into(),
    };
    let terms = refund_witness::Terms {
        recipient_output_key: leg.alice_output_key,
        fee_sat: leg.fee_sat,
    };
    refund_witness::review(&matched, terms, capture, None).map_err(|_| BitcoinError::Review)?;
    Ok(bytes)
}

/// The NoM entry Bob funds: his account to Alice's, locked to `T`.
pub fn entry_matches(agreement: &BitcoinAgreement, id: &Hash, entry: &EntryView) -> bool {
    entry.id == *id
        && entry.creator == agreement.bob.account
        && entry.destination == agreement.alice.account
        && entry.token == agreement.nom.token
        && entry.amount == amount_from_u128(agreement.nom.amount)
        && entry.expiration_time == agreement.nom.expiry
        && entry.point_type == POINT_TYPE
        && entry.point_lock == agreement.adaptor
}

/// The secret `t` that an Unlock or ProxyUnlock of this entry reveals, when
/// `tG = T` and the contract would pay Alice. An Unlock pays its sender. A
/// ProxyUnlock may come from any account and pays the destination it names.
/// The call is read as the contract reads it (`abi::decode_unlock`), so no
/// encoding the contract accepts hides `t`.
pub fn revealed_secret(
    agreement: &BitcoinAgreement,
    id: &Hash,
    sender: &[u8; 20],
    amount: &[u8; 32],
    data: &[u8],
) -> Option<CompletionSecret> {
    let call = abi::decode_unlock(data)?;
    if call.paid(sender) != agreement.alice.account || *amount != [0; 32] || call.id != *id {
        return None;
    }
    let mut secret: [u8; 32] = call.witness.as_slice().try_into().ok()?;
    let key = SecretKey::from_slice(&secret).ok()?;
    let point = PublicKey::from_secret_key(&Secp256k1::signing_only(), &key).serialize();
    if point != agreement.adaptor {
        return None;
    }
    CompletionSecret::from_mut_bytes(&mut secret).ok()
}

/// A Bitcoin transaction of this role: its txid once prepared and its depth,
/// capped at what the session needs, once the node reports it.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct BitcoinSend {
    txid: Option<Hash>,
    /// `Some(None)`: the node no longer knows it.
    depth: Option<Option<u32>>,
}

impl BitcoinSend {
    fn prepare(&mut self, txid: Hash) -> Result<(), Fault> {
        match self.txid {
            None => self.txid = Some(txid),
            Some(prepared) if prepared == txid => {}
            Some(_) => return Err(Fault::Conflict),
        }
        Ok(())
    }

    fn observe(&mut self, confirmations: Option<u32>, cap: u32) -> Result<(), Fault> {
        if self.txid.is_none() {
            return Err(Fault::Unrequested);
        }
        self.depth = Some(confirmations.map(|depth| depth.min(cap)));
        Ok(())
    }

    fn confirmed(&self, depth: u32) -> bool {
        matches!(self.depth, Some(Some(observed)) if observed >= depth)
    }
}

/// Which spend of the funding output is final.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Settled {
    /// This role's own claim or refund has the required depth.
    Ours,
    /// Another transaction spends the output, at least the required depth
    /// deep.
    Theirs,
}

/// The funding output as the node last reported it. Unlike a latch, it
/// follows the node through a reorganization: a spend counts as final only
/// once it is `bitcoin.confirmations` blocks deep. The runtime finds the
/// spend and its depth in one view of the chain, so the session never
/// combines answers from before and after a new block.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Output {
    /// A transaction in a block of the best chain spends the output.
    spent: bool,
    /// Which transaction that is and how deep, capped at the required
    /// depth. `None` while unknown.
    spend: Option<OutputSpend>,
}

impl Output {
    fn observe(&mut self, spent: bool, spend: Option<OutputSpend>, required: u32) {
        self.spent = spent;
        self.spend = spend.filter(|_| spent).map(|spend| OutputSpend {
            own: spend.own,
            depth: spend.depth.min(required),
        });
    }

    fn settled(&self, required: u32) -> Option<Settled> {
        let spend = self.spend?;
        (spend.depth >= required).then_some(if spend.own {
            Settled::Ours
        } else {
            Settled::Theirs
        })
    }
}

/// Alice: knows `t`, funds Bitcoin, unlocks the NoM entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Alice {
    agreement: BitcoinAgreement,
    offer_sent: bool,
    accepted: bool,
    abort_sent: bool,
    peer_abort: Option<AbortReason>,
    /// `now >= alice_fund_deadline`.
    fund_closed: bool,
    /// `now >= alice_unlock_deadline`.
    unlock_closed: bool,
    /// `t` is out: our node took the Unlock, or Bob's claim, which needs
    /// `t`, was in a block. The second tells it to a process that stopped
    /// before it journaled the first.
    revealed: bool,
    /// `now >= E + skew`: the contract refuses an Unlock.
    unlock_over: bool,
    /// The tip's median time past exceeds `L`.
    refund_open: bool,
    fund: BitcoinSend,
    /// The funding transaction as prepared, and its output index.
    funding: Option<(Vec<u8>, u32)>,
    btc_funded_sent: bool,
    output: Output,
    refund: BitcoinSend,
    entry_id: Option<Hash>,
    presence: Presence,
    entry_fault: bool,
    unlock: ChainSend,
}

impl Alice {
    pub(super) fn new(agreement: BitcoinAgreement) -> Self {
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
            refund_open: false,
            fund: BitcoinSend::default(),
            funding: None,
            btc_funded_sent: false,
            output: Output::default(),
            refund: BitcoinSend::default(),
            entry_id: None,
            presence: Presence::Unseen,
            entry_fault: false,
            unlock: ChainSend::default(),
        }
    }

    pub fn agreement(&self) -> &BitcoinAgreement {
        &self.agreement
    }

    /// The prepared funding transaction, which the runtime needs to build the
    /// claim template and the refund.
    pub fn funding(&self) -> Option<&[u8]> {
        self.funding.as_ref().map(|(bytes, _)| bytes.as_slice())
    }

    pub(super) fn revealed(&self) -> bool {
        self.revealed
    }

    pub(super) fn peers_entry(&self) -> Option<Hash> {
        self.entry_id
    }

    fn latch(&mut self, now: i64) {
        self.fund_closed |= now >= self.agreement.alice_fund_deadline();
        self.unlock_closed |= now >= self.agreement.alice_unlock_deadline();
        self.unlock_over |= now >= self.agreement.reclaim_from();
    }

    /// As in v1a: the Unlock goes out only before the deadline, or, once `t`
    /// is out, until the contract refuses it.
    fn may_unlock(&self) -> bool {
        !self.unlock_closed || (self.revealed && !self.unlock_over)
    }

    pub(super) fn apply(&mut self, event: &Event, now: i64) -> Result<(), Fault> {
        self.latch(now);
        let required = self.agreement.bitcoin.confirmations;
        match event {
            Event::Tick => Ok(()),
            Event::Sent { body } => self.sent(body),
            Event::Received { body } => self.received(body),
            Event::Prepared {
                intent,
                hash,
                signed,
            } => {
                requests_publish(&self.actions(), *intent)?;
                match intent {
                    Intent::FundBitcoin => {
                        let (txid, vout) =
                            funding_outpoint(&self.agreement, signed).ok_or(Fault::Conflict)?;
                        if txid != *hash {
                            return Err(Fault::Conflict);
                        }
                        self.fund.prepare(txid)?;
                        self.funding = Some((signed.clone(), vout));
                        Ok(())
                    }
                    Intent::RefundBitcoin => self.refund.prepare(*hash),
                    Intent::UnlockShort => self.unlock.prepare(*hash),
                    _ => Err(Fault::Unexpected),
                }
            }
            Event::Replaced {
                intent: Intent::UnlockShort,
                old,
                hash,
                ..
            } => {
                requests_publish(&self.actions(), Intent::UnlockShort)?;
                self.unlock.replace(*old, *hash)
            }
            Event::Restored {
                intent: Intent::UnlockShort,
                hash,
            } => self.unlock.restore(*hash),
            Event::Confirmed {
                intent: Intent::UnlockShort,
                momentum_timestamp,
            } => self.unlock.confirm(*momentum_timestamp),
            Event::Lapsed {
                leg: LegId::Short,
                momentum_timestamp,
            } => {
                let actions = self.actions();
                lapse(
                    &mut self.unlock,
                    &actions,
                    LegId::Short,
                    *momentum_timestamp,
                )
            }
            Event::Revealed if self.unlock.hash.is_none() => Err(Fault::Unrequested),
            Event::Revealed => {
                self.revealed = true;
                Ok(())
            }
            Event::BitcoinTx {
                intent: Intent::FundBitcoin,
                confirmations,
            } => self.fund.observe(*confirmations, required),
            Event::BitcoinTx {
                intent: Intent::RefundBitcoin,
                confirmations,
            } => self.refund.observe(*confirmations, required),
            Event::Funding {
                txid,
                vout,
                spent,
                spend,
                ..
            } => {
                if self.funding.as_ref().map(|(_, index)| *index) != Some(*vout)
                    || self.fund.txid != Some(*txid)
                {
                    return Err(Fault::Unrequested);
                }
                self.output.observe(*spent, *spend, required);
                self.revealed |= self.output.spend.is_some_and(|spend| !spend.own);
                Ok(())
            }
            Event::BitcoinTip { median_time } => {
                self.refund_open |= *median_time > self.agreement.bitcoin.locktime;
                Ok(())
            }
            Event::Entry {
                leg: LegId::Short,
                id,
                entry,
            } if self.entry_id == Some(*id) => {
                match (self.presence, entry) {
                    (Presence::Unseen, Some(entry))
                        if !entry_matches(&self.agreement, id, entry) =>
                    {
                        self.entry_fault = true;
                    }
                    (Presence::Unseen, Some(_)) => self.presence = Presence::Live,
                    (Presence::Live, None) => self.presence = Presence::Gone,
                    _ => {}
                }
                Ok(())
            }
            Event::Entry { .. } => Err(Fault::Unrequested),
            _ => Err(Fault::Unexpected),
        }
    }

    fn sent(&mut self, body: &Body) -> Result<(), Fault> {
        let actions = self.actions();
        match body {
            Body::Offer { agreement } => {
                requests_send(&actions, Draft::Offer)?;
                if **agreement != super::agreement::Terms::V1b(self.agreement.clone()) {
                    return Err(Fault::Conflict);
                }
                self.offer_sent = true;
            }
            Body::BtcFunded {
                funding,
                vout,
                template,
                pre_signature,
            } => {
                requests_send(&actions, Draft::BtcFunded)?;
                let ours = self.funding.as_ref().map(|(bytes, _)| bytes.as_slice());
                if ours != Some(funding.as_slice())
                    || verify_claim_offer(&self.agreement, funding, *vout, template, pre_signature)
                        .is_none()
                {
                    return Err(Fault::Conflict);
                }
                self.btc_funded_sent = true;
            }
            Body::Abort { reason } => {
                requests_send(&actions, Draft::Abort { reason: *reason })?;
                self.abort_sent = true;
            }
            _ => return Err(Fault::Unexpected),
        }
        Ok(())
    }

    fn received(&mut self, body: &Body) -> Result<(), Fault> {
        match body {
            Body::Accept => self.accepted = true,
            Body::NomFunded { entry_id } => {
                self.entry_id.get_or_insert(*entry_id);
            }
            Body::Abort { reason } => {
                self.peer_abort.get_or_insert(*reason);
            }
            _ => return Err(Fault::Unexpected),
        }
        Ok(())
    }

    fn abandoned(&self) -> bool {
        self.fund.txid.is_none() && (self.fund_closed || self.peer_abort.is_some())
    }

    pub(super) fn actions(&self) -> Vec<Action> {
        let mut out = Vec::new();
        let (Some(txid), Some((_, vout))) = (self.fund.txid, self.funding.as_ref()) else {
            if self.abandoned() {
                if self.offer_sent && self.peer_abort.is_none() && !self.abort_sent {
                    out.push(Action::Send(Draft::Abort {
                        reason: AbortReason::Timing,
                    }));
                }
            } else if !self.offer_sent {
                out.push(Action::Send(Draft::Offer));
            } else if self.accepted {
                out.push(Action::Publish(Publish::FundBitcoin));
            } else {
                out.push(Action::Watch(Watch::Peer));
            }
            return out;
        };
        let vout = *vout;
        let required = self.agreement.bitcoin.confirmations;

        // The Bitcoin leg. Until a spend of the output is final, keep
        // watching it, and while no block spends it, keep the refund going
        // once it may.
        let settled = self.output.settled(required);
        if !self.output.spent {
            if !self.fund.confirmed(1) {
                out.push(Action::Publish(Publish::FundBitcoin));
            }
            if !self.fund.confirmed(required) {
                out.push(Action::Watch(Watch::BitcoinTx {
                    intent: Intent::FundBitcoin,
                    txid,
                }));
            } else if !self.btc_funded_sent && self.peer_abort.is_none() {
                out.push(Action::Send(Draft::BtcFunded));
            }
            if self.refund_open {
                out.push(Action::Publish(Publish::RefundBitcoin));
            } else {
                out.push(Action::Watch(Watch::BitcoinTip));
            }
        }
        if settled.is_none() {
            out.push(Action::Watch(Watch::Funding { txid, vout }));
            if let Some(refund) = self.refund.txid
                && self.output.spent
            {
                // Learn whether the refund or Bob's claim spent the output,
                // and how deep.
                out.push(Action::Watch(Watch::BitcoinTx {
                    intent: Intent::RefundBitcoin,
                    txid: refund,
                }));
            }
        }

        // The NoM leg.
        if self.entry_fault {
            return out;
        }
        match self.entry_id {
            None => {
                if self.btc_funded_sent
                    && !self.unlock_closed
                    && self.peer_abort.is_none()
                    && !self.output.spent
                {
                    out.push(Action::Watch(Watch::Peer));
                }
            }
            Some(id) => match (self.presence, self.unlock.hash, self.unlock.confirmed) {
                // With her bitcoin back, she has no use for an entry that her
                // node has never shown, and which has expired by then.
                (Presence::Unseen, _, _)
                    if !self.unlock_closed && settled != Some(Settled::Ours) =>
                {
                    out.push(Action::Watch(Watch::Entry {
                        leg: LegId::Short,
                        id,
                    }));
                }
                (Presence::Live, _, Some(timestamp)) if timestamp < self.agreement.nom.expiry => {
                    out.push(Action::Watch(Watch::Entry {
                        leg: LegId::Short,
                        id,
                    }));
                }
                (Presence::Live, prepared, None) if self.unlock.waits() => {
                    let publish = Publish::Unlock {
                        leg: LegId::Short,
                        entry_id: id,
                        witness: UnlockWitness::Scalar,
                    };
                    let open = self.may_unlock();
                    if open {
                        out.push(Action::Publish(publish));
                    }
                    if let Some(hash) = prepared {
                        out.push(Action::Watch(Watch::Confirmation {
                            intent: Intent::UnlockShort,
                            hash,
                        }));
                    }
                    if open || prepared.is_some() {
                        out.push(Action::Watch(Watch::Entry {
                            leg: LegId::Short,
                            id,
                        }));
                    }
                    if prepared.is_some() && self.unlock_over {
                        out.push(Action::Watch(Watch::Lapse {
                            leg: LegId::Short,
                            id,
                            from: self.agreement.reclaim_from(),
                        }));
                    }
                }
                _ => {}
            },
        }
        out
    }

    pub(super) fn summary(&self) -> Summary {
        let actions = self.actions();
        let required = self.agreement.bitcoin.confirmations;
        let bitcoin = match (self.fund.txid, self.output.settled(required)) {
            (None, _) => LegEnd::NotFunded,
            (Some(_), Some(Settled::Ours)) => LegEnd::Reclaimed,
            (Some(_), Some(Settled::Theirs)) => LegEnd::Redeemed,
            (Some(_), None) => LegEnd::Open,
        };
        let nom = match (self.entry_id, self.presence) {
            (Some(_), Presence::Gone)
                if self.unlock.confirmed_before(self.agreement.nom.expiry) =>
            {
                LegEnd::Redeemed
            }
            (Some(_), Presence::Gone) => LegEnd::Reclaimed,
            _ if touches(&actions, LegId::Short) => LegEnd::Open,
            (Some(_), Presence::Live) => LegEnd::LeftOpen,
            _ => LegEnd::NotFunded,
        };
        Summary {
            long: bitcoin,
            short: nom,
            done: actions.is_empty(),
        }
    }
}

/// What Bob received in `BtcFunded`, after it verified.
#[derive(Clone, Debug, Eq, PartialEq)]
struct ClaimOffer {
    txid: Hash,
    vout: u32,
    funding: Vec<u8>,
    template: Vec<u8>,
    pre_signature: [u8; 65],
    sighash: [u8; 32],
}

/// How long after `L`, in seconds, a Bob who has adopted his Create still waits
/// for the message with Alice's funding. An Alice who is there has had the time to
/// take the bitcoin back by then.
const NO_MORE_WORD: i64 = 3 * 3_600;

/// He waits at least this long from the first event after the adoption, in
/// seconds: her message may be there, and the bitcoin unspent.
const READS_FOR: i64 = 3_600;

/// Bob: checks the Bitcoin output, funds the NoM entry, learns `t` from
/// Alice's Unlock and claims the bitcoin.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Bob {
    agreement: BitcoinAgreement,
    accept_sent: bool,
    abort_sent: bool,
    peer_abort: Option<AbortReason>,
    /// `now >= bob_fund_deadline`.
    fund_closed: bool,
    /// `now >= E + skew`.
    reclaim_open: bool,
    /// `now >= E + skew + confirm`.
    reclaim_anyway: bool,
    /// He has adopted his Create, and Alice's funding will not come any more.
    gives_up: bool,
    /// When `run` first went on without her funding.
    waits_since: Option<i64>,
    offer: Option<ClaimOffer>,
    offer_fault: Option<AbortReason>,
    /// The funding depth, capped at the required confirmations.
    funding_depth: u32,
    output: Output,
    nom: Funded,
    nom_funded_sent: bool,
    unlocks: SeenUnlocks,
    /// Alice's claim signature, completed with the `t` her Unlock revealed.
    alice_signature: Option<[u8; 64]>,
    claim: BitcoinSend,
}

/// What Bob's runtime needs to build the claim.
pub struct ClaimParts<'a> {
    pub funding: &'a [u8],
    pub template: &'a [u8],
}

impl Bob {
    pub(super) fn new(agreement: BitcoinAgreement) -> Self {
        Self {
            agreement,
            accept_sent: false,
            abort_sent: false,
            peer_abort: None,
            fund_closed: false,
            reclaim_open: false,
            reclaim_anyway: false,
            gives_up: false,
            waits_since: None,
            offer: None,
            offer_fault: None,
            funding_depth: 0,
            output: Output::default(),
            nom: Funded::default(),
            nom_funded_sent: false,
            unlocks: SeenUnlocks::default(),
            alice_signature: None,
            claim: BitcoinSend::default(),
        }
    }

    pub fn agreement(&self) -> &BitcoinAgreement {
        &self.agreement
    }

    /// The verified funding transaction and claim template.
    pub fn claim_parts(&self) -> Option<ClaimParts<'_>> {
        self.offer.as_ref().map(|offer| ClaimParts {
            funding: &offer.funding,
            template: &offer.template,
        })
    }

    fn latch(&mut self, now: i64) {
        // Only an adopted Create is there without her funding.
        if self.nom.create.hash.is_some() && self.offer.is_none() {
            let over = i64::from(self.agreement.bitcoin.locktime) + NO_MORE_WORD;
            let since = *self.waits_since.get_or_insert(now);
            self.gives_up |= now >= over.max(since + READS_FOR);
        }
        self.fund_closed |= now >= self.agreement.bob_fund_deadline();
        self.reclaim_open |= now >= self.agreement.reclaim_from();
        self.reclaim_anyway |= now >= self.agreement.bob_reclaims_anyway_from();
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
                    Intent::CreateShort => self.nom.create.prepare(*hash),
                    Intent::ReclaimShort => self.nom.reclaim.prepare(*hash),
                    Intent::ClaimBitcoin => self.claim.prepare(*hash),
                    _ => Err(Fault::Unexpected),
                }
            }
            Event::Replaced {
                intent, old, hash, ..
            } => {
                requests_publish(&self.actions(), *intent)?;
                match intent {
                    Intent::CreateShort if self.nom.presence != Presence::Unseen => {
                        Err(Fault::Conflict)
                    }
                    Intent::CreateShort => self.nom.create.replace(*old, *hash),
                    Intent::ReclaimShort => self.nom.reclaim.replace(*old, *hash),
                    _ => Err(Fault::Unexpected),
                }
            }
            Event::Adopted {
                intent: Intent::CreateShort,
                hash,
                ..
            } => {
                self.nom.adopt(*hash)?;
                // As in v1a: a wrong clock may have closed what is open.
                self.fund_closed = false;
                self.reclaim_open = false;
                self.reclaim_anyway = false;
                self.latch(now);
                // The user starts `run` later.
                self.waits_since = None;
                Ok(())
            }
            Event::Restored { intent, hash } => match intent {
                Intent::CreateShort => self.nom.restore_create(*hash),
                Intent::ReclaimShort => self.nom.reclaim.restore(*hash),
                _ => Err(Fault::Unexpected),
            },
            Event::Confirmed {
                intent,
                momentum_timestamp,
            } => match intent {
                Intent::CreateShort => self.nom.create.confirm(*momentum_timestamp),
                Intent::ReclaimShort => self.nom.reclaim.confirm(*momentum_timestamp),
                _ => Err(Fault::Unexpected),
            },
            Event::Verdict {
                intent: Intent::ReclaimShort,
                executed,
            } => self.nom.record_verdict(*executed),
            Event::BitcoinTx {
                intent: Intent::ClaimBitcoin,
                confirmations,
            } => self
                .claim
                .observe(*confirmations, self.agreement.bitcoin.confirmations),
            Event::Funding {
                txid,
                vout,
                confirmations,
                spent,
                spend,
            } => {
                let Some(offer) = &self.offer else {
                    return Err(Fault::Unrequested);
                };
                if offer.txid != *txid || offer.vout != *vout {
                    return Err(Fault::Unrequested);
                }
                let required = self.agreement.bitcoin.confirmations;
                self.funding_depth = self.funding_depth.max((*confirmations).min(required));
                self.output.observe(*spent, *spend, required);
                Ok(())
            }
            Event::Entry {
                leg: LegId::Short,
                id,
                entry,
            } if self.nom.create.hash == Some(*id) => {
                let matches = entry
                    .as_ref()
                    .is_none_or(|entry| entry_matches(&self.agreement, id, entry));
                self.nom.observe(entry.as_ref(), matches);
                // An entry Bob never saw live may already be gone, taken by
                // Alice as soon as his Create was on chain. A missing entry
                // alone is no evidence: the contract makes the entry only
                // when it receives the Create, after the Create is
                // confirmed. An Unlock confirmed before the expiry is. Once a
                // spend of the bitcoin is final, nothing depends on it any more.
                let required = self.agreement.bitcoin.confirmations;
                let over = self.output.settled(required).is_some() && self.is_made_unseen();
                // Nor can he look for one while he lacks her funding.
                let blind = self.offer.is_none() && self.is_made_unseen();
                if self.nom.presence == Presence::Unseen
                    && entry.is_none()
                    && (self.unlock_in_time() || over || blind)
                {
                    self.nom.presence = Presence::Gone;
                }
                Ok(())
            }
            Event::Entry { .. } => Err(Fault::Unrequested),
            Event::UnlockSend {
                leg: LegId::Short,
                hash,
                sender,
                amount,
                data,
                confirmed_at,
            } => self.unlock_seen(hash, sender, amount, data, *confirmed_at),
            _ => Err(Fault::Unexpected),
        }
    }

    fn sent(&mut self, body: &Body) -> Result<(), Fault> {
        let actions = self.actions();
        match body {
            Body::Accept => {
                requests_send(&actions, Draft::Accept)?;
                self.accept_sent = true;
            }
            Body::NomFunded { entry_id } => {
                requests_send(
                    &actions,
                    Draft::NomFunded {
                        entry_id: *entry_id,
                    },
                )?;
                self.nom_funded_sent = true;
            }
            Body::Abort { reason } => {
                requests_send(&actions, Draft::Abort { reason: *reason })?;
                self.abort_sent = true;
            }
            _ => return Err(Fault::Unexpected),
        }
        Ok(())
    }

    fn received(&mut self, body: &Body) -> Result<(), Fault> {
        match body {
            Body::BtcFunded {
                funding,
                vout,
                template,
                pre_signature,
            } => {
                if self.offer.is_some() || self.offer_fault.is_some() {
                    return Ok(());
                }
                match verify_claim_offer(&self.agreement, funding, *vout, template, pre_signature)
                    .zip(funding_outpoint(&self.agreement, funding))
                {
                    Some((sighash, (txid, _))) => {
                        self.offer = Some(ClaimOffer {
                            txid,
                            vout: *vout,
                            funding: funding.clone(),
                            template: template.clone(),
                            pre_signature: *pre_signature,
                            sighash,
                        });
                    }
                    None => self.offer_fault = Some(AbortReason::InvalidPreSignature),
                }
            }
            Body::Abort { reason } => {
                self.peer_abort.get_or_insert(*reason);
            }
            _ => return Err(Fault::Unexpected),
        }
        Ok(())
    }

    fn unlock_seen(
        &mut self,
        hash: &Hash,
        sender: &[u8; 20],
        amount: &[u8; 32],
        data: &[u8],
        confirmed_at: Option<i64>,
    ) -> Result<(), Fault> {
        // Alice needs nothing from Bob to unlock: `t` is her witness, and
        // the entry's id is public once the Create is published. So an
        // Unlock counts from then on, before Bob has told her of it too.
        let Some(id) = self.nom.create.hash else {
            return Err(Fault::Unrequested);
        };
        // An adopted Create can be older than what he knows of Alice's funding.
        // He reads the Unlock again once he has her message.
        if self.offer.is_none() {
            return Ok(());
        }
        if self.unlocks.update(hash, confirmed_at)?
            || !self.unlocks.wants(confirmed_at, self.agreement.nom.expiry)
        {
            return Ok(());
        }
        let Some(secret) = revealed_secret(&self.agreement, &id, sender, amount, data) else {
            return Ok(());
        };
        self.unlocks.keep(*hash, confirmed_at);
        if self.alice_signature.is_none()
            && let Some(offer) = &self.offer
        {
            self.alice_signature = complete_claim(&self.agreement, offer, &secret);
        }
        Ok(())
    }

    fn abandon_reason(&self) -> Option<AbortReason> {
        if self.nom.create.hash.is_some() {
            return None;
        }
        if let Some(reason) = self.peer_abort.or(self.offer_fault) {
            return Some(reason);
        }
        if self.output.spent {
            return Some(AbortReason::InvalidEntry);
        }
        self.fund_closed.then_some(AbortReason::Timing)
    }

    /// As in v1a: an Unlock confirmed before `E` will be executed, while an
    /// unconfirmed one, which the node may have dropped, does not hold back
    /// Bob's Reclaim. Nor does one that the entry outlives.
    fn unlock_in_time(&self) -> bool {
        self.unlocks.in_time(self.agreement.nom.expiry)
    }

    /// See [`super::Session::awaits_unlock`].
    pub(super) fn awaits_unlock(&self, is_missing: bool) -> Option<Awaited> {
        let settled = self.output.settled(self.agreement.bitcoin.confirmations);
        (self.offer.is_some()
            && self.nom.may_be_taken(self.agreement.nom.expiry)
            && self.alice_signature.is_none()
            && settled.is_none())
        .then(|| Awaited {
            gone: self.nom.taken() || is_missing && self.is_made_unseen(),
            until: self.agreement.earliest_refund(),
        })
    }

    pub(super) fn own_entry(&self) -> Option<Hash> {
        self.nom.create.hash
    }

    /// Whether the contract takes Bob's Create, and he never saw the entry.
    fn is_made_unseen(&self) -> bool {
        self.nom.presence == Presence::Unseen
            && self.nom.create.confirmed_before(self.agreement.nom.expiry)
    }

    /// When Bob reclaims his entry if it is still there, as far as he knows.
    pub(super) fn reclaims_from(&self) -> i64 {
        if self.unlock_in_time() {
            self.agreement.bob_reclaims_anyway_from()
        } else {
            self.agreement.reclaim_from()
        }
    }

    pub(super) fn actions(&self) -> Vec<Action> {
        let mut out = Vec::new();
        let Some(id) = self.nom.create.hash else {
            if let Some(reason) = self.abandon_reason() {
                if self.peer_abort.is_none() && !self.abort_sent {
                    out.push(Action::Send(Draft::Abort { reason }));
                }
            } else if !self.accept_sent {
                out.push(Action::Send(Draft::Accept));
            } else if let Some(offer) = &self.offer {
                if self.funding_depth >= self.agreement.bitcoin.confirmations {
                    out.push(Action::Publish(Publish::Create { leg: LegId::Short }));
                } else {
                    out.push(Action::Watch(Watch::Funding {
                        txid: offer.txid,
                        vout: offer.vout,
                    }));
                }
            } else {
                out.push(Action::Watch(Watch::Peer));
            }
            return out;
        };

        // The NoM leg Bob funded.
        let expiry = self.agreement.nom.expiry;
        match self.nom.presence {
            Presence::Unseen => self.nom.create_actions(LegId::Short, expiry, id, &mut out),
            Presence::Live => {
                // An honest Alice unlocks his entry then, so he must be able to
                // answer. Another one needs no message to do it.
                if !self.nom_funded_sent && !self.nom.fault && self.offer.is_some() {
                    out.push(Action::Send(Draft::NomFunded { entry_id: id }));
                }
                out.push(Action::Watch(Watch::Entry {
                    leg: LegId::Short,
                    id,
                }));
            }
            Presence::Gone => self.nom.verdict_actions(LegId::Short, &mut out),
        }
        let reclaimed = self.nom.reclaim_executed == Some(true);
        let required = self.agreement.bitcoin.confirmations;
        let settled = self.output.settled(required);
        // He funds only once he has seen her funding. If he has adopted his
        // Create, her message comes again: she sends it each minute.
        if self.offer.is_none()
            && self.offer_fault.is_none()
            && !self.gives_up
            && !reclaimed
            && !self.nom.refused(expiry)
        {
            out.push(Action::Watch(Watch::Peer));
        }
        // While Alice's refund is not final, `t` can still win the bitcoin.
        // Bob watches from his Create on: Alice can unlock the entry as soon
        // as she sees it on chain, before his watch reports it live and
        // before his NomFunded.
        let wants_t = self.offer.is_some()
            && self.alice_signature.is_none()
            && settled.is_none()
            && !reclaimed
            && !self.nom.refused(expiry);
        // While the bitcoin is not gone for good, an entry Bob never saw live
        // ends only on an Unlock confirmed in time. If he first read `t` in one that was not, he keeps reading
        // until that one comes. A Create that the contract refused made no
        // entry.
        let wants_evidence = self.alice_signature.is_some()
            && self.nom.presence == Presence::Unseen
            && !self.nom.refused(expiry)
            && !self.unlock_in_time();
        if wants_t || wants_evidence {
            out.push(Action::Watch(Watch::Unlocks {
                leg: LegId::Short,
                id,
            }));
        }
        // If the entry is gone, or never showed until its expiry, and nobody
        // shows him `t`, he looks for it until Alice's refund is final. So he
        // has to see that.
        if wants_t
            && (self.nom.taken() || self.reclaim_open && self.is_made_unseen())
            && let Some(offer) = &self.offer
        {
            out.push(Action::Watch(Watch::Funding {
                txid: offer.txid,
                vout: offer.vout,
            }));
        }

        // The Bitcoin leg: once `t` is known, claim while no block spends
        // the output, and watch until a spend of it is final.
        if let (Some(offer), Some(alice_signature), None) =
            (&self.offer, self.alice_signature, settled)
        {
            if !self.output.spent {
                out.push(Action::Publish(Publish::ClaimBitcoin { alice_signature }));
            }
            if let Some(txid) = self.claim.txid {
                out.push(Action::Watch(Watch::BitcoinTx {
                    intent: Intent::ClaimBitcoin,
                    txid,
                }));
            }
            out.push(Action::Watch(Watch::Funding {
                txid: offer.txid,
                vout: offer.vout,
            }));
        }
        // Last, as in v1a: the search for `t` and the claim have a deadline,
        // and the Reclaim, which may need proof of work, has none.
        if self.nom.presence == Presence::Live
            && self.reclaim_open
            && (self.reclaim_anyway || !self.unlock_in_time())
        {
            self.nom.reclaim_actions(LegId::Short, id, &mut out);
        }
        out
    }

    pub(super) fn summary(&self) -> Summary {
        let actions = self.actions();
        let required = self.agreement.bitcoin.confirmations;
        let bitcoin = match (&self.offer, self.output.settled(required)) {
            (None, _) => LegEnd::NotFunded,
            (Some(_), Some(Settled::Ours)) => LegEnd::Redeemed,
            (Some(_), Some(Settled::Theirs)) => LegEnd::Reclaimed,
            (Some(_), None) if touches(&actions, LegId::Long) => LegEnd::Open,
            (Some(_), None) => LegEnd::LeftOpen,
        };
        Summary {
            long: bitcoin,
            short: self
                .nom
                .end(self.agreement.nom.expiry, touches(&actions, LegId::Short)),
            done: actions.is_empty(),
        }
    }
}

/// Complete Alice's claim pre-signature with `t`.
fn complete_claim(
    agreement: &BitcoinAgreement,
    offer: &ClaimOffer,
    secret: &CompletionSecret,
) -> Option<[u8; 64]> {
    let key = VerificationKey::from_bytes(agreement.bitcoin.alice_key).ok()?;
    let adaptor = AdaptorPoint::from_bytes(agreement.adaptor).ok()?;
    let pre = PreSignature::from_bytes(&offer.pre_signature).ok()?;
    pre.verify(&key, &adaptor, &offer.sighash)
        .ok()?
        .complete(secret)
        .ok()
}
