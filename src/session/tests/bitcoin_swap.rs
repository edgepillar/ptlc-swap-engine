//! v1b: the agreement, the Bitcoin transactions both roles build, and both
//! state machines with their timing boundaries.

use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
    absolute::LockTime,
    consensus::{deserialize, serialize},
    hashes::Hash as _,
    secp256k1::{Keypair, Secp256k1, SecretKey},
    transaction::Version,
};

use super::*;
use crate::{
    nom::abi::{self, PointType},
    session::{
        Action::{self, Publish as P, Send as S, Watch as W},
        Draft, Event, Fault, Intent, LegEnd, OutputSpend, Publish, Session, Summary, Watch,
        Witness as UnlockWitness,
        agreement::{
            AgreementError, BitcoinAgreement, BitcoinLeg, BitcoinNetwork, BitcoinTiming, NomLeg,
        },
        message::{AbortReason, Body},
        v1b,
    },
};

pub(super) const E: i64 = 1_800_000_000;
pub(super) const L: u32 = (E + 3_600) as u32;
pub(super) const T0: i64 = E - 10_000;
pub(super) const ALICE_BTC: [u8; 32] = [0x71; 32];
pub(super) const BOB_BTC: [u8; 32] = [0x72; 32];
const NOM_ID: Hash = [0x53; 32];
const UNLOCK: Hash = [0x54; 32];

pub(crate) fn x_only(secret: &[u8; 32]) -> [u8; 32] {
    let key = SecretKey::from_slice(secret).unwrap();
    Keypair::from_secret_key(&Secp256k1::new(), &key)
        .x_only_public_key()
        .0
        .serialize()
}

pub(super) fn alice_bitcoin() -> ptlc_crypto_core::signing::SigningKey {
    ptlc_crypto_core::signing::SigningKey::from_mut_bytes(&mut ALICE_BTC.clone()).unwrap()
}

pub(crate) fn bitcoin_agreement() -> BitcoinAgreement {
    let pair = agreement();
    BitcoinAgreement {
        version: BitcoinAgreement::VERSION,
        session: [0x06; 32],
        chain_id: pair.chain_id,
        genesis: pair.genesis,
        confirmations: 1,
        alice: pair.alice,
        bob: pair.bob,
        adaptor: pair.adaptor,
        nom: NomLeg {
            token: crate::nom::QSR,
            amount: 5_000_000_000,
            expiry: E,
        },
        bitcoin: BitcoinLeg {
            network: BitcoinNetwork::Regtest,
            genesis: [0x0f; 32],
            alice_key: x_only(&ALICE_BTC),
            bob_key: x_only(&BOB_BTC),
            amount_sat: 100_000,
            locktime: L,
            bob_output_key: x_only(&[0x73; 32]),
            alice_output_key: x_only(&[0x74; 32]),
            fee_sat: 1_000,
            confirmations: 2,
        },
        timing: BitcoinTiming {
            confirm: 60,
            skew: 30,
            alice_window: 600,
            btc_confirm: 1_200,
            btc_window: 1_800,
        },
    }
}

/// The same swap on signet: the refund locktime is later by the time its
/// median time past may run ahead, so every window is as long.
pub(crate) fn signet_agreement() -> BitcoinAgreement {
    let mut agreement = bitcoin_agreement();
    agreement.bitcoin.network = BitcoinNetwork::Signet;
    agreement.bitcoin.locktime += 7_200;
    agreement
}

/// A funding transaction whose second output pays the contract.
fn funding() -> (Vec<u8>, Hash, u32) {
    let agreement = bitcoin_agreement();
    let script = agreement.contract().commitment().script_pubkey();
    let transaction = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([0x99; 32]), 3),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&[[0x01; 64]]),
        }],
        output: vec![
            TxOut {
                value: Amount::from_sat(5_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51, 0x20, 1, 2]),
            },
            TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: ScriptBuf::from_bytes(script.to_vec()),
            },
        ],
    };
    (
        serialize(&transaction),
        transaction.compute_txid().to_byte_array(),
        1,
    )
}

pub(super) fn claim_offer() -> Body {
    let agreement = bitcoin_agreement();
    let (funding, _, _) = funding();
    let (vout, template, pre_signature) =
        v1b::pre_sign_claim(&agreement, &funding, &alice_bitcoin(), &[0xaa; 32]).unwrap();
    Body::BtcFunded {
        funding,
        vout,
        template,
        pre_signature,
    }
}

fn nom_entry() -> EntryView {
    let agreement = bitcoin_agreement();
    EntryView {
        id: NOM_ID,
        creator: BOB_ACCOUNT,
        token: agreement.nom.token,
        amount: crate::nom::amount_from_u128(agreement.nom.amount),
        expiration_time: E,
        point_type: 2,
        point_lock: agreement.adaptor.to_vec(),
        destination: ALICE_ACCOUNT,
    }
}

pub(super) const SECRET_T: [u8; 32] = [0x41; 32];

pub(super) fn nom_unlock(confirmed_at: Option<i64>) -> Event {
    Event::UnlockSend {
        leg: LegId::Short,
        hash: UNLOCK,
        sender: ALICE_ACCOUNT,
        amount: [0; 32],
        data: abi::unlock(&NOM_ID, PointType::Secp256k1Point, &SECRET_T).unwrap(),
        confirmed_at,
    }
}

fn session(role: Role) -> Session {
    Session::new(role, Terms::V1b(bitcoin_agreement())).unwrap()
}

#[test]
fn the_bitcoin_agreement_has_its_own_rules_and_digest() {
    use AgreementError as E_;
    let valid = bitcoin_agreement();
    valid.validate().unwrap();
    assert_ne!(Terms::V1b(valid.clone()).digest(), terms().digest());
    type Case = (fn(&mut BitcoinAgreement), AgreementError);
    let cases: &[Case] = &[
        (|a| a.bitcoin.locktime = 499_999_999, E_::Bitcoin),
        (|a| a.bitcoin.fee_sat = 99_700, E_::Bitcoin),
        (|a| a.bitcoin.fee_sat = 0, E_::Bitcoin),
        (|a| a.bitcoin.bob_key = a.bitcoin.alice_key, E_::Bitcoin),
        (|a| a.bitcoin.bob_output_key = [0xff; 32], E_::Bitcoin),
        (|a| a.bitcoin.confirmations = 0, E_::Bitcoin),
        (|a| a.bitcoin.confirmations = 101, E_::Bitcoin),
        (|a| a.bitcoin.genesis = [0; 32], E_::Bitcoin),
        (|a| a.timing.confirm = 0, E_::Timing),
        (|a| a.timing.skew = 366 * 24 * 60 * 60, E_::Timing),
        (|a| a.timing.alice_window = 90, E_::Timing),
        (|a| a.timing.btc_window = 30, E_::Timing),
        (|a| a.timing.btc_confirm = 0, E_::Timing),
        (
            |a| a.bitcoin.locktime = (E + 60 + 1_800 - 1) as u32,
            E_::Expiry,
        ),
        (|a| a.nom.amount = 0, E_::Amount),
    ];
    for (index, (mutate, error)) in cases.iter().enumerate() {
        let mut changed = bitcoin_agreement();
        mutate(&mut changed);
        assert_eq!(changed.validate(), Err(*error), "case {index}");
    }
    let mut boundary = bitcoin_agreement();
    boundary.bitcoin.confirmations = 100;
    boundary.bitcoin.locktime = (E + 60 + 1_800) as u32;
    boundary.timing.alice_window = 91;
    boundary.timing.btc_window = 31;
    boundary.validate().unwrap();
    let json = serde_json::to_value(Terms::V1b(valid.clone())).unwrap();
    assert_eq!(json["profile"], "v1b");
    assert_eq!(json["bitcoin"]["network"], "regtest");
    assert_eq!(
        serde_json::from_value::<Terms>(json).unwrap(),
        Terms::V1b(valid)
    );
}

/// Regtest and signet, and no other network: not mainnet in particular.
#[test]
fn an_agreement_names_regtest_or_signet() {
    use BitcoinNetwork::{Regtest, Signet};
    assert_eq!(BitcoinNetwork::ALL, [Regtest, Signet]);
    assert_eq!(Regtest.network(), bitcoin::Network::Regtest);
    assert_eq!(Signet.network(), bitcoin::Network::Signet);
    assert_eq!((Regtest.chain(), Signet.chain()), ("regtest", "signet"));
    let signet = signet_agreement();
    signet.validate().unwrap();
    let mut json = serde_json::to_value(Terms::V1b(signet.clone())).unwrap();
    assert_eq!(json["bitcoin"]["network"], "signet");
    assert_eq!(
        serde_json::from_value::<Terms>(json.clone()).unwrap(),
        Terms::V1b(signet.clone())
    );
    // The digest that both parties sign for covers the network.
    let mut regtest = signet.clone();
    regtest.bitcoin.network = Regtest;
    assert_ne!(Terms::V1b(signet).digest(), Terms::V1b(regtest).digest());
    for network in ["main", "bitcoin", "test", "testnet", "testnet4"] {
        json["bitcoin"]["network"] = network.into();
        assert!(
            serde_json::from_value::<Terms>(json.clone()).is_err(),
            "{network}"
        );
    }
}

/// On signet, whoever makes the blocks can push the median time past two
/// hours ahead, so Alice's refund can become valid two hours before `L`.
/// Bob's time to claim ends there, not at `L`.
#[test]
fn a_signet_refund_may_come_two_hours_before_its_locktime() {
    let mut agreement = signet_agreement();
    assert_eq!(agreement.earliest_refund(), E + 3_600);
    agreement.bitcoin.locktime = (E + 60 + 1_800 + 7_200) as u32;
    agreement.validate().unwrap();
    agreement.bitcoin.locktime -= 1;
    assert_eq!(agreement.validate(), Err(AgreementError::Expiry));
    // Regtest keeps the whole time up to `L`.
    agreement.bitcoin.network = BitcoinNetwork::Regtest;
    agreement.validate().unwrap();
    assert_eq!(
        agreement.earliest_refund(),
        i64::from(agreement.bitcoin.locktime)
    );
}

/// Alice's funding may pay the contract's script more than once. Only an
/// output of the agreed amount funds the swap: a smaller one before it is
/// passed over, and alone it funds nothing.
#[test]
fn the_funding_output_is_the_one_of_the_agreed_amount() {
    let agreement = bitcoin_agreement();
    let (funding, _, _) = funding();
    let mut transaction: Transaction = deserialize(&funding).unwrap();
    let mut smaller = transaction.output[1].clone();
    smaller.value = Amount::from_sat(agreement.bitcoin.amount_sat - 1);
    transaction.output.insert(0, smaller);
    let funding = serialize(&transaction);
    let txid = transaction.compute_txid().to_byte_array();
    assert_eq!(v1b::funding_outpoint(&agreement, &funding), Some((txid, 2)));
    let (vout, _, _) =
        v1b::pre_sign_claim(&agreement, &funding, &alice_bitcoin(), &[0xaa; 32]).unwrap();
    assert_eq!(vout, 2);
    transaction.output.remove(2);
    assert_eq!(
        v1b::funding_outpoint(&agreement, &serialize(&transaction)),
        None
    );
}

#[test]
fn claims_verify_complete_and_review() {
    let agreement = bitcoin_agreement();
    let (funding, txid, vout) = funding();
    assert_eq!(
        v1b::funding_outpoint(&agreement, &funding),
        Some((txid, vout))
    );
    let Body::BtcFunded {
        template,
        pre_signature,
        ..
    } = claim_offer()
    else {
        unreachable!()
    };
    let sighash =
        v1b::verify_claim_offer(&agreement, &funding, vout, &template, &pre_signature).unwrap();
    // Anything else fails: another output index, template or pre-signature.
    assert!(v1b::verify_claim_offer(&agreement, &funding, 0, &template, &pre_signature).is_none());
    let mut other = template.clone();
    let last = other.len() - 5;
    other[last] ^= 1;
    assert!(v1b::verify_claim_offer(&agreement, &funding, vout, &other, &pre_signature).is_none());
    let mut forged = pre_signature;
    forged[64] ^= 1;
    assert!(v1b::verify_claim_offer(&agreement, &funding, vout, &template, &forged).is_none());
    // Bob's key cannot pre-sign for Alice.
    let bob = ptlc_crypto_core::signing::SigningKey::from_mut_bytes(&mut BOB_BTC.clone()).unwrap();
    assert_eq!(
        v1b::pre_sign_claim(&agreement, &funding, &bob, &[1; 32]).err(),
        Some(v1b::BitcoinError::Key)
    );

    let alice_signature = ptlc_crypto_core::PreSignature::from_bytes(&pre_signature)
        .unwrap()
        .verify(
            &ptlc_crypto_core::VerificationKey::from_bytes(agreement.bitcoin.alice_key).unwrap(),
            &ptlc_crypto_core::AdaptorPoint::from_bytes(agreement.adaptor).unwrap(),
            &sighash,
        )
        .unwrap()
        .complete(&secret())
        .unwrap();
    let claim = v1b::sign_claim(
        &agreement,
        &funding,
        &template,
        &alice_signature,
        &BOB_BTC,
        &[2; 32],
    )
    .unwrap();
    let claim: Transaction = deserialize(&claim).unwrap();
    assert_eq!(claim.input[0].witness.len(), 4);
    assert_eq!(claim.output[0].value.to_sat(), 99_000);
    assert_eq!(claim.vsize() as u64, v1b::CLAIM_VSIZE);
    // A signature that is not Alice's fails the review.
    assert_eq!(
        v1b::sign_claim(
            &agreement, &funding, &template, &[3; 64], &BOB_BTC, &[2; 32]
        )
        .err(),
        Some(v1b::BitcoinError::Review)
    );
    assert_eq!(
        v1b::sign_claim(
            &agreement,
            &funding,
            &template,
            &alice_signature,
            &ALICE_BTC,
            &[2; 32]
        )
        .err(),
        Some(v1b::BitcoinError::Key)
    );
}

/// The refund's script holds the locktime, in a byte more from 2038 on.
#[test]
fn a_refund_has_the_size_that_is_counted_for_it() {
    for (locktime, vsize) in [(0x7fff_ffff, 138), (0x8000_0000, 139)] {
        let mut agreement = bitcoin_agreement();
        agreement.bitcoin.locktime = locktime;
        let (funding, _, _) = funding();
        let mut funding: Transaction = deserialize(&funding).unwrap();
        let script = agreement.contract().commitment().script_pubkey().to_vec();
        funding.output[1].script_pubkey = ScriptBuf::from_bytes(script);
        let refund =
            v1b::sign_refund(&agreement, &serialize(&funding), &ALICE_BTC, &[4; 32]).unwrap();
        let refund: Transaction = deserialize(&refund).unwrap();
        assert_eq!(refund.vsize() as u64, vsize);
        assert_eq!(v1b::refund_vsize(locktime), vsize);
    }
}

#[test]
fn refunds_are_locked_until_the_locktime_and_review() {
    let agreement = bitcoin_agreement();
    let (funding, _, _) = funding();
    let refund = v1b::sign_refund(&agreement, &funding, &ALICE_BTC, &[4; 32]).unwrap();
    let refund: Transaction = deserialize(&refund).unwrap();
    assert_eq!(refund.lock_time.to_consensus_u32(), L);
    assert_eq!(refund.input[0].sequence, Sequence(0xffff_fffe));
    assert_eq!(refund.input[0].witness.len(), 3);
    assert_eq!(refund.vsize() as u64, v1b::refund_vsize(L));
    assert_eq!(
        v1b::sign_refund(&agreement, &funding, &BOB_BTC, &[4; 32]).err(),
        Some(v1b::BitcoinError::Key)
    );
}

#[test]
fn only_alice_s_unlock_of_this_entry_reveals_t() {
    let agreement = bitcoin_agreement();
    let data = abi::unlock(&NOM_ID, PointType::Secp256k1Point, &SECRET_T).unwrap();
    let reveal = |id: &Hash, sender: &[u8; 20], amount: &[u8; 32], data: &[u8]| {
        v1b::revealed_secret(&agreement, id, sender, amount, data).is_some()
    };
    assert!(reveal(&NOM_ID, &ALICE_ACCOUNT, &[0; 32], &data));
    assert!(!reveal(&LONG_ID, &ALICE_ACCOUNT, &[0; 32], &data));
    assert!(!reveal(&NOM_ID, &BOB_ACCOUNT, &[0; 32], &data));
    let mut paid = [0; 32];
    paid[31] = 1;
    assert!(!reveal(&NOM_ID, &ALICE_ACCOUNT, &paid, &data));
    let other = abi::unlock(&NOM_ID, PointType::Secp256k1Point, &[0x42; 32]).unwrap();
    assert!(!reveal(&NOM_ID, &ALICE_ACCOUNT, &[0; 32], &other));
    assert!(!reveal(&NOM_ID, &ALICE_ACCOUNT, &[0; 32], &data[..100]));

    // A ProxyUnlock from any account that pays Alice reveals `t` as well.
    let relayer = account(0x3c);
    let proxy = abi::proxy_unlock(
        &NOM_ID,
        &ALICE_ACCOUNT,
        PointType::Secp256k1Point,
        &SECRET_T,
    )
    .unwrap();
    assert!(reveal(&NOM_ID, &relayer, &[0; 32], &proxy));
    assert!(reveal(&NOM_ID, &BOB_ACCOUNT, &[0; 32], &proxy));
    let elsewhere =
        abi::proxy_unlock(&NOM_ID, &relayer, PointType::Secp256k1Point, &SECRET_T).unwrap();
    assert!(!reveal(&NOM_ID, &ALICE_ACCOUNT, &[0; 32], &elsewhere));

    // An encoding the contract reads but does not pack canonically: the
    // offset points at its own word, which go-zenon reads as the length.
    let mut overlapping = abi::UNLOCK.to_vec();
    overlapping.extend(NOM_ID);
    let mut offset = [0; 32];
    offset[31] = 32;
    overlapping.extend(offset);
    overlapping.extend(SECRET_T);
    overlapping.extend([0x77; 32]);
    assert!(reveal(&NOM_ID, &ALICE_ACCOUNT, &[0; 32], &overlapping));
}

fn alice_path() -> Vec<(Event, Vec<Action>)> {
    let (funding, txid, vout) = funding();
    let tip = W(Watch::BitcoinTip);
    let output = W(Watch::Funding { txid, vout });
    let entry = W(Watch::Entry {
        leg: LegId::Short,
        id: NOM_ID,
    });
    let unlock = P(Publish::Unlock {
        leg: LegId::Short,
        entry_id: NOM_ID,
        witness: UnlockWitness::Scalar,
    });
    vec![
        (
            Event::Sent {
                body: Body::Offer {
                    agreement: Box::new(Terms::V1b(bitcoin_agreement())),
                },
            },
            vec![W(Watch::Peer)],
        ),
        (
            Event::Received {
                body: Body::Accept {},
            },
            vec![P(Publish::FundBitcoin)],
        ),
        (
            Event::Prepared {
                intent: Intent::FundBitcoin,
                hash: txid,
                signed: funding,
            },
            vec![
                P(Publish::FundBitcoin),
                W(Watch::BitcoinTx {
                    intent: Intent::FundBitcoin,
                    txid,
                }),
                tip,
                output,
            ],
        ),
        (
            Event::BitcoinTx {
                intent: Intent::FundBitcoin,
                confirmations: Some(5),
            },
            vec![S(Draft::BtcFunded), tip, output],
        ),
        (
            Event::Sent {
                body: claim_offer(),
            },
            vec![tip, output, W(Watch::Peer)],
        ),
        (
            Event::Received {
                body: Body::NomFunded { entry_id: NOM_ID },
            },
            vec![tip, output, entry],
        ),
        (
            Event::Entry {
                leg: LegId::Short,
                id: NOM_ID,
                entry: Some(nom_entry()),
            },
            vec![tip, output, unlock, entry],
        ),
        (
            Event::Prepared {
                intent: Intent::UnlockShort,
                hash: UNLOCK,
                signed: Vec::new(),
            },
            vec![
                tip,
                output,
                unlock,
                W(Watch::Confirmation {
                    intent: Intent::UnlockShort,
                    hash: UNLOCK,
                }),
                entry,
            ],
        ),
        (
            Event::Confirmed {
                intent: Intent::UnlockShort,
                momentum_timestamp: T0,
            },
            vec![tip, output, entry],
        ),
        (
            Event::Entry {
                leg: LegId::Short,
                id: NOM_ID,
                entry: None,
            },
            vec![tip, output],
        ),
        // Bob's claim spends the output. It counts once it is
        // `bitcoin.confirmations` blocks deep.
        (
            Event::Funding {
                txid,
                vout,
                confirmations: 9,
                spent: true,
                spend: Some(OutputSpend {
                    own: false,
                    depth: 1,
                }),
            },
            vec![output],
        ),
        (
            Event::Funding {
                txid,
                vout,
                confirmations: 10,
                spent: true,
                spend: Some(OutputSpend {
                    own: false,
                    depth: 2,
                }),
            },
            vec![],
        ),
    ]
}

fn completed_claim_signature() -> [u8; 64] {
    let agreement = bitcoin_agreement();
    let Body::BtcFunded {
        funding,
        vout,
        template,
        pre_signature,
    } = claim_offer()
    else {
        unreachable!()
    };
    let sighash =
        v1b::verify_claim_offer(&agreement, &funding, vout, &template, &pre_signature).unwrap();
    ptlc_crypto_core::PreSignature::from_bytes(&pre_signature)
        .unwrap()
        .verify(
            &ptlc_crypto_core::VerificationKey::from_bytes(agreement.bitcoin.alice_key).unwrap(),
            &ptlc_crypto_core::AdaptorPoint::from_bytes(agreement.adaptor).unwrap(),
            &sighash,
        )
        .unwrap()
        .complete(&secret())
        .unwrap()
}

fn bob_path() -> Vec<(Event, Vec<Action>)> {
    let (_, txid, vout) = funding();
    let output = W(Watch::Funding { txid, vout });
    let entry = W(Watch::Entry {
        leg: LegId::Short,
        id: NOM_ID,
    });
    let claim = P(Publish::ClaimBitcoin {
        alice_signature: completed_claim_signature(),
    });
    let claim_depth = W(Watch::BitcoinTx {
        intent: Intent::ClaimBitcoin,
        txid: [0x55; 32],
    });
    let unlocks = W(Watch::Unlocks {
        leg: LegId::Short,
        id: NOM_ID,
    });
    vec![
        (
            Event::Sent {
                body: Body::Accept {},
            },
            vec![W(Watch::Peer)],
        ),
        (
            Event::Received {
                body: claim_offer(),
            },
            vec![output],
        ),
        (
            Event::Funding {
                txid,
                vout,
                confirmations: 1,
                spent: false,
                spend: None,
            },
            vec![output],
        ),
        (
            Event::Funding {
                txid,
                vout,
                confirmations: 2,
                spent: false,
                spend: None,
            },
            vec![P(Publish::Create { leg: LegId::Short })],
        ),
        (
            Event::Prepared {
                intent: Intent::CreateShort,
                hash: NOM_ID,
                signed: Vec::new(),
            },
            vec![
                P(Publish::Create { leg: LegId::Short }),
                W(Watch::Confirmation {
                    intent: Intent::CreateShort,
                    hash: NOM_ID,
                }),
                entry,
                unlocks,
            ],
        ),
        (
            Event::Confirmed {
                intent: Intent::CreateShort,
                momentum_timestamp: T0,
            },
            vec![entry, unlocks],
        ),
        (
            Event::Entry {
                leg: LegId::Short,
                id: NOM_ID,
                entry: Some(nom_entry()),
            },
            vec![S(Draft::NomFunded { entry_id: NOM_ID }), entry, unlocks],
        ),
        (
            Event::Sent {
                body: Body::NomFunded { entry_id: NOM_ID },
            },
            vec![entry, unlocks],
        ),
        (nom_unlock(None), vec![entry, claim, output]),
        (
            Event::Prepared {
                intent: Intent::ClaimBitcoin,
                hash: [0x55; 32],
                signed: Vec::new(),
            },
            vec![entry, claim, claim_depth, output],
        ),
        (
            Event::BitcoinTx {
                intent: Intent::ClaimBitcoin,
                confirmations: Some(1),
            },
            vec![entry, claim, claim_depth, output],
        ),
        (
            Event::Funding {
                txid,
                vout,
                confirmations: 3,
                spent: true,
                spend: Some(OutputSpend {
                    own: true,
                    depth: 1,
                }),
            },
            vec![entry, claim_depth, output],
        ),
        // The claim counts once it is `bitcoin.confirmations` blocks deep.
        (
            Event::Funding {
                txid,
                vout,
                confirmations: 4,
                spent: true,
                spend: Some(OutputSpend {
                    own: true,
                    depth: 2,
                }),
            },
            vec![entry],
        ),
        (
            Event::Entry {
                leg: LegId::Short,
                id: NOM_ID,
                entry: None,
            },
            vec![],
        ),
    ]
}

/// Alice needs nothing from Bob to unlock his entry: `t` is her witness and
/// the entry's id is public. She unlocks it as soon as his Create is on
/// chain, before his watch has seen the entry live. Bob still learns `t`
/// from her Unlock and claims the bitcoin. Once her Unlock is confirmed
/// before the expiry, a missing entry counts as taken by her, so the leg
/// ends redeemed and Bob never reclaims it.
#[test]
fn bob_claims_after_alice_unlocks_before_his_entry_shows() {
    // Bob's Create is confirmed; the step that would report the entry live
    // is where the path diverges.
    let steps = bob_path()
        .iter()
        .position(|(event, _)| matches!(event, Event::Entry { entry: Some(_), .. }))
        .unwrap();
    let mut bob = advanced(Role::Bob, steps);
    let unlocks = W(Watch::Unlocks {
        leg: LegId::Short,
        id: NOM_ID,
    });
    assert!(bob.actions().contains(&unlocks), "{:?}", bob.actions());
    let gone = Event::Entry {
        leg: LegId::Short,
        id: NOM_ID,
        entry: None,
    };
    // Alice's Unlock reveals `t`; Bob claims.
    assert_eq!(bob.apply(&nom_unlock(Some(T0)), T0), Ok(true));
    assert!(publishes(&bob, Intent::ClaimBitcoin), "{:?}", bob.actions());
    assert!(
        !bob.actions()
            .iter()
            .any(|action| matches!(action, S(Draft::NomFunded { .. }))),
        "{:?}",
        bob.actions()
    );
    // With her Unlock confirmed in time, the missing entry is hers.
    assert_eq!(bob.apply(&gone, T0), Ok(true));
    assert_eq!(bob.summary().short, LegEnd::Redeemed);
    // Long after L, nothing lets Bob reclaim an entry Alice took.
    let late = tick(&bob, bitcoin_agreement().bitcoin.locktime as i64 + 10_000);
    assert!(
        !publishes(&late, Intent::ReclaimShort),
        "{:?}",
        late.actions()
    );
}

/// As in v1a: once he has adopted his Create with the right time, what a clock far
/// ahead had opened is not open any more.
#[test]
fn a_wrong_clock_before_a_v1b_adoption_leaves_nothing_open() {
    let mut bob = session(Role::Bob);
    bob.apply(&Event::Tick, E + 1_000_000).unwrap();
    let adopted = Event::Adopted {
        intent: Intent::CreateShort,
        hash: NOM_ID,
        signed: vec![1],
    };
    let seen = Event::Entry {
        leg: LegId::Short,
        id: NOM_ID,
        entry: Some(nom_entry()),
    };
    for event in [adopted, seen] {
        assert_eq!(bob.apply(&event, T0), Ok(true), "{event:?}");
    }
    assert!(!publishes(&bob, Intent::ReclaimShort));
    assert!(publishes(&tick(&bob, E + 1_000_000), Intent::ReclaimShort));
}

/// Bob has adopted his Create, and reads her Unlock before her message about the
/// bitcoin. He cannot claim yet. It counts all the same once he has the message.
#[test]
fn an_unlock_that_bob_reads_before_her_funding_still_counts() {
    let mut bob = session(Role::Bob);
    let adopted = Event::Adopted {
        intent: Intent::CreateShort,
        hash: NOM_ID,
        signed: vec![1],
    };
    assert_eq!(bob.apply(&adopted, T0), Ok(true));
    let unlock = nom_unlock(Some(T0));
    assert_eq!(bob.apply(&unlock, T0), Ok(false));
    let offer = Event::Received {
        body: claim_offer(),
    };
    for event in [offer, unlock] {
        assert_eq!(bob.apply(&event, T0), Ok(true), "{event:?}");
    }
    assert!(publishes(&bob, Intent::ClaimBitcoin), "{:?}", bob.actions());
}

/// Bob first reads Alice's Unlock unconfirmed, from her own account chain.
/// He claims at once, and keeps reading Unlocks while his entry was never
/// seen, until her Unlock's confirmation shows. Then the missing entry
/// ends redeemed, and the session can finish.
#[test]
fn bob_waits_for_the_unlock_s_confirmation_to_end_an_unseen_entry() {
    let steps = bob_path()
        .iter()
        .position(|(event, _)| matches!(event, Event::Entry { entry: Some(_), .. }))
        .unwrap();
    let mut bob = advanced(Role::Bob, steps);
    let unlocks = W(Watch::Unlocks {
        leg: LegId::Short,
        id: NOM_ID,
    });
    let gone = Event::Entry {
        leg: LegId::Short,
        id: NOM_ID,
        entry: None,
    };
    assert_eq!(bob.apply(&nom_unlock(None), T0), Ok(true));
    assert!(publishes(&bob, Intent::ClaimBitcoin), "{:?}", bob.actions());
    assert!(bob.actions().contains(&unlocks), "{:?}", bob.actions());
    // Without the confirmation, the missing entry is still no evidence.
    bob.apply(&gone, T0).unwrap();
    assert_eq!(bob.summary().short, LegEnd::Open);
    assert_eq!(bob.apply(&nom_unlock(Some(T0)), T0), Ok(true));
    assert!(!bob.actions().contains(&unlocks), "{:?}", bob.actions());
    assert_eq!(bob.apply(&gone, T0), Ok(true));
    assert_eq!(bob.summary().short, LegEnd::Redeemed);
}

/// The contract makes the entry only when it receives the Create, after
/// the Create is confirmed. So the first look can find no entry. Without an
/// Unlock, that is no evidence it was taken: when the entry shows, Bob
/// tells Alice of it as usual.
#[test]
fn a_missing_entry_without_an_unlock_is_not_taken() {
    let steps = bob_path()
        .iter()
        .position(|(event, _)| matches!(event, Event::Entry { entry: Some(_), .. }))
        .unwrap();
    let mut bob = advanced(Role::Bob, steps);
    let before = bob.actions();
    let missing = Event::Entry {
        leg: LegId::Short,
        id: NOM_ID,
        entry: None,
    };
    bob.apply(&missing, T0).unwrap();
    assert_eq!(bob.actions(), before);
    let shown = Event::Entry {
        leg: LegId::Short,
        id: NOM_ID,
        entry: Some(nom_entry()),
    };
    assert_eq!(bob.apply(&shown, T0), Ok(true));
    assert!(
        bob.actions()
            .contains(&S(Draft::NomFunded { entry_id: NOM_ID })),
        "{:?}",
        bob.actions()
    );
}

#[test]
fn both_roles_settle_a_bitcoin_swap() {
    for (role, first, path) in [
        (Role::Alice, S(Draft::Offer), alice_path()),
        (Role::Bob, S(Draft::Accept), bob_path()),
    ] {
        let mut session = session(role);
        assert_eq!(session.actions(), [first]);
        for (index, (event, expected)) in path.into_iter().enumerate() {
            assert_eq!(session.apply(&event, T0), Ok(true), "{role:?} step {index}");
            assert_eq!(session.actions(), expected, "{role:?} step {index}");
        }
        assert_eq!(
            session.summary(),
            Summary {
                long: LegEnd::Redeemed,
                short: LegEnd::Redeemed,
                done: true,
            },
            "{role:?}"
        );
    }
}

pub(super) fn path(role: Role) -> Vec<(Event, Vec<Action>)> {
    match role {
        Role::Alice => alice_path(),
        Role::Bob => bob_path(),
    }
}

fn advanced(role: Role, steps: usize) -> Session {
    let mut session = session(role);
    for (event, _) in path(role).into_iter().take(steps) {
        assert_eq!(session.apply(&event, T0), Ok(true));
    }
    session
}

/// A NoM block that was replaced can become the send again, as in v1a.
#[test]
fn a_replaced_nom_block_can_become_the_send_again() {
    use super::machine::takes_replaced_blocks_back;

    takes_replaced_blocks_back(&advanced(Role::Alice, 8), Intent::UnlockShort, UNLOCK, T0);
    takes_replaced_blocks_back(&advanced(Role::Bob, 5), Intent::CreateShort, NOM_ID, T0);
    let from = bitcoin_agreement().reclaim_from();
    let mut reclaiming = tick(&advanced(Role::Bob, 8), from);
    let reclaim = [0x57; 32];
    let prepared = Event::Prepared {
        intent: Intent::ReclaimShort,
        hash: reclaim,
        signed: Vec::new(),
    };
    assert_eq!(reclaiming.apply(&prepared, from), Ok(true));
    takes_replaced_blocks_back(&reclaiming, Intent::ReclaimShort, reclaim, from);

    // An earlier Create can also be the send once the entry of the later one was seen.
    // Bitcoin sends are never replaced.
    let restored = |intent, hash| Event::Restored { intent, hash };
    let old = [0x70; 32];
    let mut seen = advanced(Role::Bob, 4);
    for event in [
        Event::Prepared {
            intent: Intent::CreateShort,
            hash: old,
            signed: Vec::new(),
        },
        Event::Replaced {
            intent: Intent::CreateShort,
            old,
            hash: NOM_ID,
            signed: Vec::new(),
        },
        before_nom_entry(Role::Bob).1,
    ] {
        assert_eq!(seen.apply(&event, T0), Ok(true), "{event:?}");
    }
    assert_eq!(
        seen.apply(&restored(Intent::CreateShort, old), T0),
        Ok(true)
    );
    assert_eq!(seen.own_entry(), Some(old));
    for (role, intent) in [
        (Role::Alice, Intent::FundBitcoin),
        (Role::Bob, Intent::ClaimBitcoin),
    ] {
        assert_eq!(
            advanced(role, 9).apply(&restored(intent, old), T0),
            Err(Fault::Unexpected)
        );
    }
}

/// The session of `role` just before it first sees the NoM entry live, and
/// that event.
fn before_nom_entry(role: Role) -> (Session, Event) {
    let path = path(role);
    let mut session = session(role);
    for (event, _) in path {
        if matches!(
            event,
            Event::Entry {
                leg: LegId::Short,
                entry: Some(_),
                ..
            }
        ) {
            return (session, event);
        }
        assert_eq!(session.apply(&event, T0), Ok(true));
    }
    unreachable!("{role:?} never sees the NoM entry")
}

/// Both roles check the NoM entry against the agreement, field by field,
/// before they act on it. Alice, whose Unlock reveals `t`, never unlocks an
/// entry that differs, and still refunds her Bitcoin. Bob never offers one,
/// and still reclaims it.
#[test]
fn neither_role_acts_on_a_nom_entry_that_differs_from_the_agreement() {
    let mutations: [fn(&mut EntryView); 8] = [
        |entry| entry.id[0] ^= 1,
        |entry| entry.creator = ALICE_ACCOUNT,
        |entry| entry.destination = BOB_ACCOUNT,
        |entry| entry.token = crate::nom::ZNN,
        |entry| entry.amount[31] ^= 1,
        |entry| entry.expiration_time -= 1,
        |entry| entry.point_type = 1,
        |entry| entry.point_lock[1] ^= 1,
    ];
    let agreement = bitcoin_agreement();
    for role in [Role::Alice, Role::Bob] {
        let (session, event) = before_nom_entry(role);
        let Event::Entry {
            leg,
            id,
            entry: Some(view),
        } = event
        else {
            unreachable!()
        };
        let acts = |session: &Session| match role {
            Role::Alice => publishes(session, Intent::UnlockShort),
            Role::Bob => session
                .actions()
                .contains(&S(Draft::NomFunded { entry_id: id })),
        };
        let shown = |view: EntryView| {
            let mut session = session.clone();
            session
                .apply(
                    &Event::Entry {
                        leg,
                        id,
                        entry: Some(view),
                    },
                    T0,
                )
                .unwrap();
            session
        };
        assert!(acts(&shown(view.clone())), "{role:?}");
        for (index, mutate) in mutations.into_iter().enumerate() {
            let mut wrong = view.clone();
            mutate(&mut wrong);
            let mut wrong = shown(wrong);
            assert!(!acts(&wrong), "{role:?} acted on mutation {index}");
            match role {
                Role::Alice => {
                    let tip = Event::BitcoinTip {
                        median_time: agreement.bitcoin.locktime + 1,
                    };
                    wrong.apply(&tip, agreement.reclaim_from()).unwrap();
                    assert!(
                        publishes(&wrong, Intent::RefundBitcoin),
                        "Alice does not refund after mutation {index}"
                    );
                }
                Role::Bob => assert!(
                    publishes(
                        &tick(&wrong, agreement.reclaim_from()),
                        Intent::ReclaimShort
                    ),
                    "Bob does not reclaim after mutation {index}"
                ),
            }
        }
    }
}

fn tick(session: &Session, now: i64) -> Session {
    let mut session = session.clone();
    session.apply(&Event::Tick, now).unwrap();
    session
}

fn publishes(session: &Session, intent: Intent) -> bool {
    session
        .actions()
        .iter()
        .any(|action| matches!(action, P(publish) if publish.intent() == intent))
}

/// Alice can sign as many Unlocks of Bob's entry as she likes. However many
/// there are that never get in, or that come too late, he still finds the one
/// that took the entry before he saw it live. Without that he would wait for
/// ever.
#[test]
fn bob_finds_the_unlock_that_counts_behind_any_number_of_others() {
    let missing = Event::Entry {
        leg: LegId::Short,
        id: NOM_ID,
        entry: None,
    };
    let reads_on = |bob: &Session| {
        let mut actions = bob.actions().into_iter();
        actions.any(|action| matches!(action, W(Watch::Unlocks { .. })))
    };
    let other = |number: u8, at| match nom_unlock(at) {
        Event::UnlockSend {
            leg,
            sender,
            amount,
            data,
            ..
        } => Event::UnlockSend {
            leg,
            hash: [number; 32],
            sender,
            amount,
            data,
            confirmed_at: at,
        },
        _ => unreachable!(),
    };
    for at in [None, Some(E), Some(E + 10)] {
        // His Create is confirmed, and he has not seen the entry.
        let mut bob = advanced(Role::Bob, 6);
        for number in 0..20 {
            bob.apply(&other(number, at), T0).unwrap();
        }
        assert!(publishes(&bob, Intent::ClaimBitcoin), "{at:?}");
        assert_eq!(bob.apply(&missing, T0), Ok(false), "{at:?}");
        assert!(reads_on(&bob), "{at:?}");
        assert_eq!(bob.apply(&nom_unlock(Some(E - 1)), T0), Ok(true), "{at:?}");
        assert_eq!(bob.apply(&missing, T0), Ok(true), "{at:?}");
        assert!(!reads_on(&bob), "{at:?}");
        assert_eq!(bob.summary().short, LegEnd::Redeemed, "{at:?}");
        // More of them change nothing now.
        for number in 20..40 {
            assert_eq!(bob.apply(&other(number, at), T0), Ok(false), "{at:?}");
        }
    }

    // A Create that came too late made no entry, so there is no such Unlock.
    let mut refused = advanced(Role::Bob, 5);
    refused.apply(&nom_unlock(None), T0).unwrap();
    assert!(reads_on(&refused));
    let late = Event::Confirmed {
        intent: Intent::CreateShort,
        momentum_timestamp: E,
    };
    assert_eq!(refused.apply(&late, T0), Ok(true));
    assert!(!reads_on(&refused));
}

/// A claim that drops out of the mempool, for example when bitcoind restarts
/// without it, while no block spends the output. Bob publishes it again and
/// does not finish. The runtime reports a spend only once a block holds it.
#[test]
fn bob_publishes_a_dropped_claim_again() {
    let mut bob = advanced(Role::Bob, bob_path().len() - 4);
    let (_, txid, vout) = funding();
    let claim = P(Publish::ClaimBitcoin {
        alice_signature: completed_claim_signature(),
    });
    let depth = |confirmations| Event::BitcoinTx {
        intent: Intent::ClaimBitcoin,
        confirmations,
    };
    let output = |spend: Option<OutputSpend>| Event::Funding {
        txid,
        vout,
        confirmations: 3,
        spent: spend.is_some(),
        spend,
    };
    let ours = |depth| Some(OutputSpend { own: true, depth });
    assert_eq!(bob.apply(&depth(None), T0), Ok(true));
    bob.apply(&output(None), T0).unwrap();
    assert!(bob.actions().contains(&claim));
    let summary = bob.summary();
    assert_eq!(summary.long, LegEnd::Open);
    assert!(!summary.done);

    // A block holds the claim. Bob stops publishing it, but is paid only
    // once it is `bitcoin.confirmations` blocks deep.
    bob.apply(&depth(Some(1)), T0).unwrap();
    bob.apply(&output(ours(1)), T0).unwrap();
    assert!(!bob.actions().contains(&claim));
    assert_eq!(bob.summary().long, LegEnd::Open);

    // A reorganization takes the block away and the claim drops out:
    // Bob publishes it again.
    let mut reorganized = bob.clone();
    reorganized.apply(&output(None), T0).unwrap();
    reorganized.apply(&depth(None), T0).unwrap();
    assert!(reorganized.actions().contains(&claim));
    assert_eq!(reorganized.summary().long, LegEnd::Open);

    assert_eq!(bob.apply(&output(ours(2)), T0), Ok(true));
    assert_eq!(bob.summary().long, LegEnd::Redeemed);
}

/// Another transaction spends the output: Alice's refund, which her refund
/// leaf lets her sign in any form. Bob takes it as final only once the
/// runtime reports it `bitcoin.confirmations` blocks deep. Until then a
/// reorganization can still let his claim through.
#[test]
fn bob_takes_alice_s_refund_as_final_only_when_it_is_deep() {
    let mut bob = advanced(Role::Bob, bob_path().len() - 4);
    let (_, txid, vout) = funding();
    let claim = P(Publish::ClaimBitcoin {
        alice_signature: completed_claim_signature(),
    });
    let output = |spend: Option<OutputSpend>| Event::Funding {
        txid,
        vout,
        confirmations: 5,
        spent: spend.is_some(),
        spend,
    };
    let theirs = |depth| Some(OutputSpend { own: false, depth });
    bob.apply(&output(theirs(1)), T0).unwrap();
    assert!(!bob.actions().contains(&claim));
    assert_eq!(bob.summary().long, LegEnd::Open);

    let mut reorganized = bob.clone();
    reorganized.apply(&output(None), T0).unwrap();
    assert!(reorganized.actions().contains(&claim));
    assert_eq!(reorganized.summary().long, LegEnd::Open);

    bob.apply(&output(theirs(2)), T0).unwrap();
    assert_eq!(bob.summary().long, LegEnd::Reclaimed);
    assert!(
        !bob.actions()
            .iter()
            .any(|action| matches!(action, W(Watch::Funding { .. } | Watch::BitcoinTx { .. })))
    );
}

/// The session decides which spend holds the output only from the runtime's
/// report, which comes from one view of the chain. A depth of its own claim
/// read before the claim was mined cannot make Bob take his own claim for
/// Alice's refund.
#[test]
fn a_stale_own_depth_does_not_turn_bob_s_claim_into_alice_s_refund() {
    let mut bob = advanced(Role::Bob, bob_path().len() - 4);
    let (_, txid, vout) = funding();
    let stale = Event::BitcoinTx {
        intent: Intent::ClaimBitcoin,
        confirmations: Some(0),
    };
    let output = |depth| Event::Funding {
        txid,
        vout,
        confirmations: 5,
        spent: true,
        spend: Some(OutputSpend { own: true, depth }),
    };
    bob.apply(&stale, T0).unwrap();
    bob.apply(&output(1), T0).unwrap();
    bob.apply(&output(2), T0).unwrap();
    assert_eq!(bob.summary().long, LegEnd::Redeemed);
}

#[test]
fn v1b_deadlines_follow_the_plan() {
    let agreement = bitcoin_agreement();
    let BitcoinTiming {
        confirm,
        skew,
        alice_window,
        btc_confirm,
        ..
    } = agreement.timing;
    let [confirm, skew, alice_window, btc_confirm] =
        [confirm, skew, alice_window, btc_confirm].map(|margin| margin as i64);
    assert_eq!(agreement.alice_fund_deadline(), E - 1_860);
    assert_eq!(agreement.bob_fund_deadline(), E - 660);
    assert_eq!(agreement.alice_unlock_deadline(), E - 90);
    assert_eq!(agreement.reclaim_from(), E + 30);
    assert_eq!(Terms::V1b(agreement.clone()).momentum_lag(), 90);
    // Alice's funding, deep within `btc_confirm`, reaches Bob before his
    // deadline.
    assert!(agreement.alice_fund_deadline() + btc_confirm <= agreement.bob_fund_deadline());
    // Bob's Create, confirmed within `confirm`, leaves Alice her window.
    assert!(agreement.bob_fund_deadline() + confirm + alice_window <= E);
    // Alice's last Unlock is confirmed before `E`, even with her clock
    // `skew` behind; a later one would be refused but still reveal `t`.
    assert!(agreement.alice_unlock_deadline() + confirm + skew <= E);
    // Bob's Reclaim is confirmed at or after `E`, even with his clock
    // `skew` ahead.
    assert!(agreement.reclaim_from() - skew >= E);
}

/// Alice announces her funding only once it has the agreement's
/// `bitcoin.confirmations`, two here.
#[test]
fn alice_announces_her_funding_only_once_it_is_deep() {
    let (_, txid, vout) = funding();
    let after = |confirmations| {
        let mut alice = advanced(Role::Alice, 3);
        let event = Event::BitcoinTx {
            intent: Intent::FundBitcoin,
            confirmations: Some(confirmations),
        };
        assert_eq!(alice.apply(&event, T0), Ok(true));
        alice.actions()
    };
    let (tip, output) = (W(Watch::BitcoinTip), W(Watch::Funding { txid, vout }));
    let watch = W(Watch::BitcoinTx {
        intent: Intent::FundBitcoin,
        txid,
    });
    assert_eq!(after(1), [watch, tip, output]);
    assert_eq!(after(2), [S(Draft::BtcFunded), tip, output]);
}

/// The contract refuses an Unlock confirmed at the expiry. Alice then stops
/// watching the entry, and once Bob reclaims it the leg reads as
/// reclaimed, not redeemed.
#[test]
fn alice_s_unlock_confirmed_at_the_expiry_does_not_redeem() {
    let after = |momentum_timestamp| {
        let mut alice = advanced(Role::Alice, 8);
        let event = Event::Confirmed {
            intent: Intent::UnlockShort,
            momentum_timestamp,
        };
        assert_eq!(alice.apply(&event, T0), Ok(true));
        alice
    };
    let entry = W(Watch::Entry {
        leg: LegId::Short,
        id: NOM_ID,
    });
    let (_, txid, vout) = funding();
    let (tip, output) = (W(Watch::BitcoinTip), W(Watch::Funding { txid, vout }));
    assert_eq!(after(E - 1).actions(), [tip, output, entry]);
    let mut late = after(E);
    assert_eq!(late.actions(), [tip, output]);
    assert_eq!(late.summary().short, LegEnd::LeftOpen);
    let gone = Event::Entry {
        leg: LegId::Short,
        id: NOM_ID,
        entry: None,
    };
    assert_eq!(late.apply(&gone, T0), Ok(true));
    assert_eq!(late.summary().short, LegEnd::Reclaimed);
}

/// As in v1a: once the chain rules out her Unlock, Alice leaves Bob's entry
/// to him. Her refund goes on.
#[test]
fn a_v1b_unlock_that_is_too_late_for_good_ends_the_wait() {
    let from = bitcoin_agreement().reclaim_from();
    let judge = W(Watch::Lapse {
        leg: LegId::Short,
        id: NOM_ID,
        from,
    });
    let lapsed = |momentum_timestamp| Event::Lapsed {
        leg: LegId::Short,
        momentum_timestamp,
    };
    let pending = advanced(Role::Alice, 8);
    let early = tick(&pending, from - 1);
    assert!(!early.actions().contains(&judge));
    assert_eq!(
        early.clone().apply(&lapsed(from), from - 1),
        Err(Fault::Unrequested)
    );
    let mut late = tick(&pending, from);
    assert!(late.actions().contains(&judge));
    assert_eq!(late.apply(&lapsed(from - 1), from), Err(Fault::Conflict));
    assert_eq!(late.summary().short, LegEnd::Open);
    assert_eq!(late.apply(&lapsed(from), from), Ok(true));
    assert_eq!(late.apply(&lapsed(from), from), Ok(false));
    let (_, txid, vout) = funding();
    assert_eq!(
        late.actions(),
        [W(Watch::BitcoinTip), W(Watch::Funding { txid, vout })]
    );
    assert_eq!(late.summary().short, LegEnd::LeftOpen);

    // Bob watches his own entry until it is gone, however long that takes, unless the
    // chain never took his Create.
    let mut bob = tick(&advanced(Role::Bob, 7), from);
    assert_eq!(bob.summary().short, LegEnd::Open);
    assert_eq!(bob.apply(&lapsed(from - 1), from), Err(Fault::Conflict));
    assert_eq!(bob.apply(&lapsed(from), from), Ok(true));
    assert_eq!(bob.summary().short, LegEnd::NotFunded);
    assert!(bob.summary().done);
}

/// As in v1a: an Unlock that Alice's node took goes out again past her
/// deadline, under a replacement too, until the contract refuses it.
#[test]
fn alice_publishes_a_v1b_unlock_her_node_took_until_the_expiry() {
    let agreement = bitcoin_agreement();
    let (deadline, until) = (agreement.alice_unlock_deadline(), agreement.reclaim_from());
    let prepared = advanced(Role::Alice, 8);
    let mut taken = prepared.clone();
    assert_eq!(taken.apply(&Event::Revealed, T0), Ok(true));
    assert_eq!(taken.apply(&Event::Revealed, T0), Ok(false));
    assert!(taken.revealed() && !prepared.revealed());
    for now in [deadline, until - 1] {
        assert!(publishes(&tick(&taken, now), Intent::UnlockShort));
        assert!(!publishes(&tick(&prepared, now), Intent::UnlockShort));
    }
    assert_eq!(
        tick(&taken, until).actions(),
        tick(&prepared, until).actions()
    );

    let mut late = tick(&prepared, deadline);
    assert_eq!(late.apply(&Event::Revealed, deadline), Ok(true));
    let replacement = Event::Replaced {
        intent: Intent::UnlockShort,
        old: UNLOCK,
        hash: [0x71; 32],
        signed: Vec::new(),
    };
    assert_eq!(late.apply(&replacement, deadline), Ok(true));
    assert!(publishes(&late, Intent::UnlockShort));

    // Bob's claim in a block tells it too, also once a reorganization has
    // taken that block away. Her own refund does not.
    let (_, txid, vout) = funding();
    let output = |own: Option<bool>| Event::Funding {
        txid,
        vout,
        confirmations: 9,
        spent: own.is_some(),
        spend: own.map(|own| OutputSpend { own, depth: 1 }),
    };
    for (own, out) in [(false, true), (true, false)] {
        let mut spent = tick(&prepared, deadline);
        for event in [output(Some(own)), output(None)] {
            assert_eq!(spent.apply(&event, deadline), Ok(true));
            assert_eq!(spent.revealed(), out);
        }
        for (now, asked) in [(deadline, out), (until - 1, out), (until, false)] {
            assert_eq!(publishes(&tick(&spent, now), Intent::UnlockShort), asked);
        }
    }

    for (role, fault) in [
        (Role::Alice, Fault::Unrequested),
        (Role::Bob, Fault::Unexpected),
    ] {
        let mut session = advanced(role, 7);
        assert_eq!(session.apply(&Event::Revealed, T0), Err(fault));
        assert!(!session.revealed());
    }
}

#[test]
fn each_v1b_deadline_holds_on_both_sides() {
    let agreement = bitcoin_agreement();

    let accepted = advanced(Role::Alice, 2);
    let deadline = agreement.alice_fund_deadline();
    assert_eq!(deadline, E - 1_200 - 60 - 600);
    assert!(publishes(
        &tick(&accepted, deadline - 1),
        Intent::FundBitcoin
    ));
    assert_eq!(
        tick(&accepted, deadline).actions(),
        [S(Draft::Abort {
            reason: AbortReason::Timing
        })]
    );

    let funded = advanced(Role::Bob, 4);
    let deadline = agreement.bob_fund_deadline();
    assert!(publishes(&tick(&funded, deadline - 1), Intent::CreateShort));
    assert_eq!(
        tick(&funded, deadline).actions(),
        [S(Draft::Abort {
            reason: AbortReason::Timing
        })]
    );

    let ready = advanced(Role::Alice, 7);
    let deadline = agreement.alice_unlock_deadline();
    assert!(publishes(&tick(&ready, deadline - 1), Intent::UnlockShort));
    assert!(!publishes(&tick(&ready, deadline), Intent::UnlockShort));

    let waiting = advanced(Role::Bob, 8);
    let from = agreement.reclaim_from();
    assert!(!publishes(&tick(&waiting, from - 1), Intent::ReclaimShort));
    assert!(publishes(&tick(&waiting, from), Intent::ReclaimShort));

    // Alice refunds only once the median time past exceeds `L`.
    let mut refund = advanced(Role::Alice, 5);
    refund
        .apply(&Event::BitcoinTip { median_time: L }, T0)
        .unwrap();
    assert!(!publishes(&refund, Intent::RefundBitcoin));
    refund
        .apply(&Event::BitcoinTip { median_time: L + 1 }, T0)
        .unwrap();
    assert!(publishes(&refund, Intent::RefundBitcoin));
    let (_, txid, vout) = funding();
    for event in [
        Event::Prepared {
            intent: Intent::RefundBitcoin,
            hash: [0x56; 32],
            signed: Vec::new(),
        },
        Event::Funding {
            txid,
            vout,
            confirmations: 9,
            spent: true,
            spend: Some(OutputSpend {
                own: true,
                depth: 1,
            }),
        },
    ] {
        assert_eq!(refund.apply(&event, T0), Ok(true), "{event:?}");
    }
    // The refund counts once it is `bitcoin.confirmations` blocks deep.
    assert_eq!(refund.summary().long, LegEnd::Open);
    let deep = Event::Funding {
        txid,
        vout,
        confirmations: 10,
        spent: true,
        spend: Some(OutputSpend {
            own: true,
            depth: 2,
        }),
    };
    assert_eq!(refund.apply(&deep, T0), Ok(true));
    let summary = refund.summary();
    assert_eq!(summary.long, LegEnd::Reclaimed);
}

/// The largest funding transaction travels in one envelope, and both
/// parties can journal the messages and the transaction that carry it.
#[test]
fn the_largest_funding_transaction_fits_an_envelope_and_the_journals() {
    use crate::{
        peer::envelope::Envelope,
        session::{journal::SessionJournal, tests::identity},
    };

    let agreement = bitcoin_agreement();
    let terms = Terms::V1b(agreement.clone());
    let (small, _, _) = funding();
    let mut transaction: Transaction = deserialize(&small).unwrap();
    // Pad the input's witness until the transaction has the largest size.
    let mut pad = v1b::MAX_FUNDING_BYTES - small.len();
    loop {
        transaction.input[0].witness = Witness::from_slice(&[vec![0x01; pad]]);
        let size = serialize(&transaction).len();
        if size == v1b::MAX_FUNDING_BYTES {
            break;
        }
        pad = pad + v1b::MAX_FUNDING_BYTES - size;
    }
    let funding = serialize(&transaction);
    let txid = transaction.compute_txid().to_byte_array();
    assert_eq!(funding.len(), v1b::MAX_FUNDING_BYTES);
    let mut too_large = transaction.clone();
    too_large.input[0].witness = Witness::from_slice(&[vec![0x01; pad + 1]]);
    assert_eq!(
        v1b::funding_outpoint(&agreement, &serialize(&too_large)),
        None
    );

    let (vout, template, pre_signature) =
        v1b::pre_sign_claim(&agreement, &funding, &alice_bitcoin(), &[0xaa; 32]).unwrap();
    let offer = Body::BtcFunded {
        funding: funding.clone(),
        vout,
        template,
        pre_signature,
    };
    let envelope = Envelope::seal(
        &identity(Role::Alice),
        &terms,
        Role::Alice,
        2,
        offer.clone(),
    )
    .unwrap();
    assert!(envelope.to_json().is_ok());

    let mut alice =
        SessionJournal::create(&super::directory(), Role::Alice, terms.clone()).unwrap();
    for event in [
        Event::Sent {
            body: Body::Offer {
                agreement: Box::new(terms.clone()),
            },
        },
        Event::Received {
            body: Body::Accept {},
        },
        Event::Prepared {
            intent: Intent::FundBitcoin,
            hash: txid,
            signed: funding,
        },
        Event::BitcoinTx {
            intent: Intent::FundBitcoin,
            confirmations: Some(5),
        },
        Event::Sent {
            body: offer.clone(),
        },
    ] {
        assert!(matches!(alice.record(&event, T0), Ok(true)), "{event:?}");
    }
    let mut bob = SessionJournal::create(&super::directory(), Role::Bob, terms).unwrap();
    for event in [
        Event::Sent {
            body: Body::Accept {},
        },
        Event::Received { body: offer },
    ] {
        assert!(matches!(bob.record(&event, T0), Ok(true)), "{event:?}");
    }
}

#[test]
fn bob_reclaims_the_nom_leg_unless_alice_s_unlock_was_confirmed_in_time() {
    let from = bitcoin_agreement().reclaim_from();
    let waiting = advanced(Role::Bob, 8);
    // An Unlock the node dropped after Bob saw it unconfirmed does not hold
    // back his Reclaim. Bob still learned `t` from it.
    let mut dropped = waiting.clone();
    dropped.apply(&nom_unlock(None), T0).unwrap();
    assert!(!publishes(&tick(&dropped, from - 1), Intent::ReclaimShort));
    let dropped = tick(&dropped, from);
    assert!(publishes(&dropped, Intent::ReclaimShort));
    assert!(publishes(&dropped, Intent::ClaimBitcoin));

    let mut in_time = waiting.clone();
    in_time.apply(&nom_unlock(Some(E - 1)), T0).unwrap();
    let confirm = i64::try_from(bitcoin_agreement().timing.confirm).unwrap();
    for (now, reclaims) in [(from + confirm - 1, false), (from + confirm, true)] {
        assert_eq!(
            publishes(&tick(&in_time, now), Intent::ReclaimShort),
            reclaims
        );
    }

    // A late Unlock is refused by the contract but still reveals `t`.
    let mut late = waiting.clone();
    late.apply(&nom_unlock(Some(E)), T0).unwrap();
    let late = tick(&late, from);
    assert!(publishes(&late, Intent::ReclaimShort));
    assert!(publishes(&late, Intent::ClaimBitcoin));

    // Once the entry is gone, the contract's verdict on the Reclaim names
    // the outcome.
    let reclaim = [0x57; 32];
    let mut gone = tick(&waiting, from);
    for event in [
        Event::Prepared {
            intent: Intent::ReclaimShort,
            hash: reclaim,
            signed: Vec::new(),
        },
        Event::Entry {
            leg: LegId::Short,
            id: NOM_ID,
            entry: None,
        },
    ] {
        assert_eq!(gone.apply(&event, from), Ok(true), "{event:?}");
    }
    assert!(gone.actions().contains(&W(Watch::Verdict {
        intent: Intent::ReclaimShort,
        hash: reclaim,
    })));
    assert_eq!(gone.summary().short, LegEnd::Open);
    for (executed, end) in [(true, LegEnd::Reclaimed), (false, LegEnd::Redeemed)] {
        let mut decided = gone.clone();
        let verdict = Event::Verdict {
            intent: Intent::ReclaimShort,
            executed,
        };
        assert_eq!(decided.apply(&verdict, from), Ok(true));
        assert_eq!(decided.summary().short, end);
    }
}

#[test]
fn bob_refuses_a_claim_offer_that_does_not_verify() {
    let accepted = advanced(Role::Bob, 1);
    let Body::BtcFunded {
        funding,
        vout,
        template,
        mut pre_signature,
    } = claim_offer()
    else {
        unreachable!()
    };
    pre_signature[40] ^= 1;
    let mut bob = accepted.clone();
    bob.apply(
        &Event::Received {
            body: Body::BtcFunded {
                funding,
                vout,
                template,
                pre_signature,
            },
        },
        T0,
    )
    .unwrap();
    assert_eq!(
        bob.actions(),
        [S(Draft::Abort {
            reason: AbortReason::InvalidPreSignature
        })]
    );
}

/// A coinbase output can be spent only 100 blocks after its own block, so a
/// claim on one could wait past `L` while Alice already holds the NoM leg.
/// Alice's engine does not pre-sign a claim on one, and Bob refuses an
/// offer on one even when its pre-signature is valid.
#[test]
fn a_coinbase_cannot_fund_the_contract() {
    use bitcoin::{
        TapLeafHash,
        sighash::{Prevouts, SighashCache, TapSighashType},
    };

    let agreement = bitcoin_agreement();
    let contract = agreement.contract();
    let output = TxOut {
        value: Amount::from_sat(agreement.bitcoin.amount_sat),
        script_pubkey: ScriptBuf::from_bytes(contract.commitment().script_pubkey().to_vec()),
    };
    let coinbase = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            // The block height, as BIP34 asks.
            script_sig: ScriptBuf::from_bytes(vec![0x03, 0x10, 0x27, 0x00]),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&[[0u8; 32]]),
        }],
        output: vec![output.clone()],
    };
    assert!(coinbase.is_coinbase());
    let funding = serialize(&coinbase);
    let txid = coinbase.compute_txid().to_byte_array();
    assert_eq!(v1b::funding_outpoint(&agreement, &funding), None);
    assert!(v1b::pre_sign_claim(&agreement, &funding, &alice_bitcoin(), &[0xaa; 32]).is_err());

    // Alice's valid pre-signature on the claim of that output.
    let template = v1b::claim_template(&agreement, &txid, 0);
    let claim: Transaction = deserialize(&template).unwrap();
    let leaf = TapLeafHash::from_byte_array(contract.commitment().leaf_hashes()[0]);
    let sighash = SighashCache::new(&claim)
        .taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(&[output]),
            leaf,
            TapSighashType::Default,
        )
        .unwrap()
        .to_byte_array();
    let adaptor = ptlc_crypto_core::AdaptorPoint::from_bytes(agreement.adaptor).unwrap();
    let pre_signature = alice_bitcoin()
        .pre_sign(&adaptor, &sighash, &[0xaa; 32])
        .unwrap()
        .to_bytes();
    assert!(v1b::verify_claim_offer(&agreement, &funding, 0, &template, &pre_signature).is_none());
    let mut bob = advanced(Role::Bob, 1);
    bob.apply(
        &Event::Received {
            body: Body::BtcFunded {
                funding,
                vout: 0,
                template,
                pre_signature,
            },
        },
        T0,
    )
    .unwrap();
    assert_eq!(
        bob.actions(),
        [S(Draft::Abort {
            reason: AbortReason::InvalidPreSignature
        })]
    );
}

/// As in v1a, Bob looks for Alice's Unlock, and claims, before he reclaims:
/// both have a deadline, and the Reclaim may need a long search for proof of
/// work.
#[test]
fn bob_claims_the_bitcoin_before_he_reclaims() {
    let from = bitcoin_agreement().reclaim_from();
    let place = |bob: &Session, wanted: &dyn Fn(&Action) -> bool| {
        let actions = bob.actions();
        actions.iter().position(wanted).unwrap()
    };
    let publishes = |intent: Intent| move |action: &Action| matches!(action, P(publish) if publish.intent() == intent);
    let watches = |action: &Action| matches!(action, W(Watch::Unlocks { .. }));
    let reclaim = publishes(Intent::ReclaimShort);
    let mut late = tick(&advanced(Role::Bob, 8), from);
    assert!(place(&late, &watches) < place(&late, &reclaim));
    late.apply(&nom_unlock(None), from).unwrap();
    assert!(place(&late, &publishes(Intent::ClaimBitcoin)) < place(&late, &reclaim));
}
