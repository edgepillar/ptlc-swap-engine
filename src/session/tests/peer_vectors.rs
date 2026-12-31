//! The examples of `docs/PROTOCOL.md` in `fixtures/peer_v1.json`. A test holds
//! the engine against them, and `scripts/check_protocol.py` checks them without
//! it.

use std::{env, fs, path::Path};

use bitcoin::{Transaction, consensus::deserialize};
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{Value, json};

use super::{
    bitcoin_swap::{ALICE_BTC, BOB_BTC, bitcoin_agreement, claim_offer, signet_agreement},
    *,
};
use crate::{
    bitcoin::ScriptPath,
    nom::{
        abi::{self, PointType},
        encode::hex,
    },
    peer::{
        call::{Call, Line},
        envelope::Envelope,
    },
    session::{
        Event, Session,
        agreement::BitcoinAgreement,
        message::{AbortReason, Body},
        v1b,
    },
};

const FIXTURE: &str = include_str!("../../../fixtures/peer_v1.json");

fn party(role: Role) -> &'static str {
    match role {
        Role::Alice => "alice",
        Role::Bob => "bob",
    }
}

fn message(terms: &Terms, from: Role, sequence: u64, body: Body) -> Value {
    let encoding = hex(&body.canonical());
    let envelope = Envelope::seal(&identity(from), terms, from, sequence, body).unwrap();
    json!({"from": party(from), "encoding": encoding, "envelope": envelope})
}

/// Both parties' messages of a swap, in order.
fn messages(terms: &Terms, alice_funded: Body, bob_funded: Body) -> Vec<Value> {
    let offer = Body::Offer {
        agreement: Box::new(terms.clone()),
    };
    let abort = |reason| Body::Abort { reason };
    vec![
        message(terms, Role::Alice, 0, offer),
        message(terms, Role::Bob, 0, Body::Accept {}),
        message(terms, Role::Alice, 1, alice_funded),
        message(terms, Role::Bob, 1, bob_funded),
        message(terms, Role::Alice, 2, abort(AbortReason::Declined)),
        message(terms, Role::Bob, 2, abort(AbortReason::Timing)),
        message(terms, Role::Bob, 3, abort(AbortReason::InvalidEntry)),
        message(terms, Role::Bob, 4, abort(AbortReason::InvalidPreSignature)),
        message(terms, Role::Bob, 5, abort(AbortReason::Conflict)),
    ]
}

/// Bytes that count up from `first`, so that no order of them is like another.
fn counted(first: u8) -> Hash {
    std::array::from_fn(|index| first + index as u8)
}

/// The agreements of the examples.
fn examples() -> (Agreement, BitcoinAgreement) {
    let (mut v1a, mut v1b) = (agreement(), bitcoin_agreement());
    (v1a.session, v1b.session) = (counted(0), counted(0x80));
    (v1a.genesis, v1b.genesis) = (counted(0x20), counted(0x20));
    v1b.bitcoin.genesis = counted(0xa0);
    (v1a, v1b)
}

/// The identifier of an entry whose pre-signature begins with `parity`.
fn entry_with(leg: LegId, first: u8, parity: u8) -> (Hash, [u8; 65]) {
    let agreement = examples().0;
    let secret = lock_secret(match leg {
        LegId::Long => Role::Alice,
        LegId::Short => Role::Bob,
    });
    let ids = (0..=255).map(|last| {
        let mut id = counted(first);
        id[31] = last;
        let pre = v1a::pre_sign(&agreement, leg, &id, &secret, &[0xaa; 32]);
        (id, pre.unwrap())
    });
    ids.into_iter().find(|(_, pre)| pre[0] == parity).unwrap()
}

fn v1a() -> Value {
    let agreement = examples().0;
    let (long, short) = (
        entry_with(LegId::Long, 0x40, 2),
        entry_with(LegId::Short, 0x60, 3),
    );
    let terms = Terms::V1a(agreement.clone());
    let entry = |leg: LegId, name: &str, (id, pre): (Hash, [u8; 65])| {
        let destination = match leg {
            LegId::Long => BOB_ACCOUNT,
            LegId::Short => ALICE_ACCOUNT,
        };
        let part = agreement.leg(leg);
        let signature = v1a::complete(&agreement, leg, &id, &pre, &secret()).unwrap();
        let unlock =
            ptlc_crypto_core::nom_unlock::FixedUnlock::new(agreement.chain_id, id, destination)
                .unwrap();
        let lock = lock(&agreement, leg).unwrap();
        json!({
            "leg": name,
            "id": hex(&id),
            "lock": hex(&lock),
            "create": hex(&abi::create(part.expiry, PointType::Bip340, &lock, &destination).unwrap()),
            "message": hex(unlock.message()),
            "signature": hex(&signature),
            "unlock": hex(&abi::unlock(&id, PointType::Bip340, &signature).unwrap()),
        })
    };
    json!({
        "profile": "v1a",
        "agreement": terms,
        "encoding": hex(&terms.canonical()),
        "digest": hex(&terms.digest()),
        "times": {
            "alice_funds_before": agreement.alice_fund_deadline(),
            "bob_funds_before": agreement.bob_fund_deadline(),
            "alice_shows_t_before": agreement.alice_unlock_deadline(),
            "bob_takes_back_from": agreement.reclaim_from(LegId::Short),
            "alice_takes_back_from": agreement.reclaim_from(LegId::Long),
        },
        "t": hex(&SECRET),
        "entries": [entry(LegId::Long, "long", long), entry(LegId::Short, "short", short)],
        "messages": messages(
            &terms,
            Body::LongFunded {
                entry_id: long.0,
                pre_signature: long.1,
            },
            Body::ShortFunded {
                entry_id: short.0,
                pre_signature: short.1,
            },
        ),
    })
}

fn v1b() -> Value {
    let agreement = examples().1;
    let nom_id = counted(0xc0);
    let terms = Terms::V1b(agreement.clone());
    let offer = claim_offer();
    let Body::BtcFunded {
        funding,
        vout,
        template,
        pre_signature,
    } = &offer
    else {
        unreachable!()
    };
    let digest =
        v1b::verify_claim_offer(&agreement, funding, *vout, template, pre_signature).unwrap();
    let signature = {
        let key =
            ptlc_crypto_core::VerificationKey::from_bytes(agreement.bitcoin.alice_key).unwrap();
        let adaptor = ptlc_crypto_core::AdaptorPoint::from_bytes(agreement.adaptor).unwrap();
        let pre = ptlc_crypto_core::PreSignature::from_bytes(pre_signature).unwrap();
        let verified = pre.verify(&key, &adaptor, &digest).unwrap();
        verified.complete(&secret()).unwrap()
    };
    let claim = v1b::sign_claim(
        &agreement,
        funding,
        template,
        &signature,
        &BOB_BTC,
        &[0xbb; 32],
    )
    .unwrap();
    let refund = v1b::sign_refund(&agreement, funding, &ALICE_BTC, &[0xbb; 32]).unwrap();
    let contract = agreement.contract();
    let transaction: Transaction = deserialize(funding).unwrap();
    json!({
        "profile": "v1b",
        "agreement": terms,
        "encoding": hex(&terms.canonical()),
        "digest": hex(&terms.digest()),
        "times": {
            "alice_funds_before": agreement.alice_fund_deadline(),
            "bob_funds_before": agreement.bob_fund_deadline(),
            "alice_shows_t_before": agreement.alice_unlock_deadline(),
            "bob_takes_back_from": agreement.reclaim_from(),
        },
        "t": hex(&SECRET),
        "entries": [{
            "leg": "nom",
            "id": hex(&nom_id),
            "create": hex(&abi::create(
                agreement.nom.expiry,
                PointType::Secp256k1Point,
                &agreement.adaptor,
                &ALICE_ACCOUNT,
            ).unwrap()),
            "unlock": hex(&abi::unlock(&nom_id, PointType::Secp256k1Point, &SECRET).unwrap()),
        }],
        "bitcoin": {
            "claim_script": hex(contract.script(ScriptPath::Claim)),
            "refund_script": hex(contract.script(ScriptPath::Refund)),
            "output_script": hex(&contract.commitment().script_pubkey()),
            "funding_txid": transaction.compute_txid().to_string(),
            "claim_digest": hex(&digest),
            "alice_signature": hex(&signature),
            "claim": hex(&claim),
            "refund": hex(&refund),
        },
        "messages": messages(&terms, offer.clone(), Body::NomFunded { entry_id: nom_id }),
    })
}

/// Values of an agreement by their fields. `null` takes one away.
type Changes = Value;

/// Changes to the agreement of a profile that break a rule, the rule in a word,
/// and whether it is for new agreements only.
fn refused_agreements() -> Vec<Value> {
    let zero = |bytes: usize| "00".repeat(bytes);
    let year = 365 * 24 * 60 * 60;
    let own = bitcoin_agreement().contract().commitment().script_pubkey();
    let keys = bitcoin_agreement().bitcoin;
    let expiry = bitcoin_agreement().nom.expiry;
    let alice = hex(identity(Role::Alice).verifying_key().as_bytes());
    let cases: &[(&str, &str, Changes, bool)] = &[
        ("v1a", "version", json!({"version": 3}), false),
        ("v1a", "first version", json!({"version": 1}), true),
        ("v1a", "version", json!({"version": 0}), false),
        ("v1a", "session", json!({"session": zero(32)}), false),
        ("v1a", "chain", json!({"chain_id": 0}), false),
        ("v1a", "chain", json!({"genesis": zero(32)}), false),
        ("v1a", "confirmations", json!({"confirmations": 0}), false),
        (
            "v1a",
            "confirmations",
            json!({"confirmations": 1001}),
            false,
        ),
        ("v1a", "confirm", json!({"confirmations": 7}), true),
        ("v1a", "confirm", json!({"timing.confirm": 19}), true),
        ("v1a", "account", json!({"alice.account": zero(20)}), false),
        (
            "v1a",
            "account",
            json!({"alice.account": "01".repeat(20)}),
            false,
        ),
        (
            "v1a",
            "account",
            json!({"bob.account": hex(&ALICE_ACCOUNT)}),
            false,
        ),
        // The point of order four, one that is none, and the neutral one.
        (
            "v1a",
            "identity",
            json!({"alice.identity": zero(32)}),
            false,
        ),
        (
            "v1a",
            "identity",
            json!({"alice.identity": format!("02{}", zero(31))}),
            false,
        ),
        (
            "v1a",
            "identity",
            json!({"alice.identity": format!("01{}", zero(31))}),
            false,
        ),
        ("v1a", "identity", json!({"bob.identity": alice}), false),
        (
            "v1a",
            "point",
            json!({"adaptor": format!("04{}", hex(&adaptor()[1..]))}),
            false,
        ),
        // No point of the curve has this x-coordinate.
        (
            "v1a",
            "point",
            json!({"adaptor": format!("02{}05", zero(31))}),
            false,
        ),
        (
            "v1a",
            "point",
            json!({"long.lock_key": "ff".repeat(32)}),
            false,
        ),
        (
            "v1a",
            "lock keys",
            json!({"short.lock_key": hex(&agreement().long.lock_key)}),
            false,
        ),
        ("v1a", "token", json!({"long.token": zero(10)}), false),
        ("v1a", "amount", json!({"short.amount": "0"}), false),
        ("v1a", "expiry", json!({"short.expiry": 0}), false),
        (
            "v1a",
            "expiry",
            json!({"long.expiry": (1_i64 << 40) + 1}),
            false,
        ),
        (
            "v1a",
            "time to answer",
            json!({"long.expiry": E_SHORT + 60 + 300 - 1}),
            false,
        ),
        ("v1a", "timing", json!({"timing.confirm": 0}), false),
        ("v1a", "timing", json!({"timing.alice_window": 90}), false),
        (
            "v1a",
            "timing",
            json!({"timing.alice_window": year + 1}),
            false,
        ),
        ("v1a", "timing", json!({"timing.bob_window": 30}), false),
        ("v1a", "form", json!({"long.amount": 150_000_000}), false),
        ("v1a", "form", json!({"long.amount": "0150000000"}), false),
        ("v1a", "form", json!({"long.amount": "+150000000"}), false),
        (
            "v1a",
            "form",
            json!({"long.amount": "340282366920938463463374607431768211456"}),
            false,
        ),
        ("v1a", "form", json!({"chain_id": 3.0}), false),
        ("v1a", "form", json!({"genesis": "0A".repeat(32)}), false),
        ("v1a", "form", json!({"genesis": "07".repeat(31)}), false),
        ("v1a", "form", json!({"unknown": 1}), false),
        ("v1a", "form", json!({"long.unknown": 1}), false),
        ("v1a", "form", json!({"long.token": null}), false),
        ("v1a", "form", json!({"timing": null}), false),
        ("v1a", "form", json!({"profile": "v1b"}), false),
        ("v1b", "version", json!({"version": 2}), false),
        ("v1b", "amount", json!({"nom.amount": "0"}), false),
        ("v1b", "expiry", json!({"nom.expiry": 0}), false),
        ("v1b", "form", json!({"bitcoin.network": "mainnet"}), false),
        ("v1b", "chain", json!({"bitcoin.genesis": zero(32)}), false),
        (
            "v1b",
            "signing keys",
            json!({"bitcoin.bob_key": hex(&keys.alice_key)}),
            false,
        ),
        (
            "v1b",
            "point",
            json!({"bitcoin.alice_key": "ff".repeat(32)}),
            false,
        ),
        (
            "v1b",
            "point",
            json!({"bitcoin.bob_output_key": "ff".repeat(32)}),
            false,
        ),
        (
            "v1b",
            "own output",
            json!({"bitcoin.bob_output_key": hex(&own[2..])}),
            true,
        ),
        (
            "v1b",
            "own output",
            json!({"bitcoin.alice_output_key": hex(&own[2..])}),
            true,
        ),
        ("v1b", "fee", json!({"bitcoin.amount_sat": 1_329}), false),
        ("v1b", "fee", json!({"bitcoin.fee_sat": 0}), false),
        ("v1b", "fee", json!({"bitcoin.fee_sat": 99_671}), false),
        ("v1b", "fee", json!({"bitcoin.fee_sat": 100_001}), false),
        (
            "v1b",
            "amount",
            json!({"bitcoin.amount_sat": 2_100_000_000_000_001_u64}),
            false,
        ),
        // Early enough for the locktime to be the only fault.
        (
            "v1b",
            "locktime",
            json!({"nom.expiry": 1_000, "bitcoin.locktime": 499_999_999}),
            false,
        ),
        (
            "v1b",
            "confirmations",
            json!({"bitcoin.confirmations": 0}),
            false,
        ),
        (
            "v1b",
            "confirmations",
            json!({"bitcoin.confirmations": 101}),
            false,
        ),
        ("v1b", "timing", json!({"timing.btc_confirm": 0}), false),
        (
            "v1b",
            "timing",
            json!({"timing.btc_confirm": year + 1}),
            false,
        ),
        ("v1b", "timing", json!({"timing.btc_window": 30}), false),
        (
            "v1b",
            "time to answer",
            json!({"timing.btc_window": 3_541}),
            false,
        ),
        (
            "v1b",
            "time to answer",
            json!({"bitcoin.locktime": expiry + 60 + 1_800 - 1}),
            false,
        ),
        // Its median time past may be two hours ahead.
        (
            "v1b",
            "time to answer",
            json!({"bitcoin.network": "signet", "bitcoin.locktime": expiry + 9_059}),
            false,
        ),
    ];
    let cases = cases.iter().map(|(profile, why, changes, new_only)| {
        json!({"profile": profile, "why": why, "changes": changes, "new_only": new_only})
    });
    cases.collect()
}

/// Changes to the edge of a rule that keep it.
fn accepted_agreements() -> Vec<Value> {
    let expiry = bitcoin_agreement().nom.expiry;
    let cases: &[(&str, Changes, bool)] = &[
        ("v1a", json!({"confirmations": 6}), false),
        ("v1a", json!({"confirmations": 1_000}), true),
        ("v1a", json!({"long.expiry": 1_i64 << 40}), false),
        ("v1a", json!({"long.expiry": E_SHORT + 60 + 300}), false),
        ("v1a", json!({"timing.confirm": 20}), false),
        ("v1a", json!({"timing.skew": 0}), false),
        ("v1a", json!({"timing.alice_window": 91}), false),
        (
            "v1a",
            json!({"timing.alice_window": 365 * 24 * 60 * 60}),
            false,
        ),
        ("v1a", json!({"timing.bob_window": 31}), false),
        ("v1a", json!({"long.amount": "1"}), false),
        ("v1a", json!({"long.amount": u128::MAX.to_string()}), false),
        ("v1b", json!({"bitcoin.amount_sat": 1_330}), false),
        (
            "v1b",
            json!({"bitcoin.amount_sat": 2_100_000_000_000_000_u64}),
            false,
        ),
        ("v1b", json!({"bitcoin.fee_sat": 1}), false),
        ("v1b", json!({"bitcoin.fee_sat": 99_670}), false),
        (
            "v1b",
            json!({"nom.expiry": 1_000, "bitcoin.locktime": 500_000_000}),
            false,
        ),
        (
            "v1b",
            json!({"bitcoin.locktime": expiry + 60 + 1_800}),
            false,
        ),
        ("v1b", json!({"bitcoin.locktime": u32::MAX}), false),
        (
            "v1b",
            json!({"bitcoin.network": "signet", "bitcoin.locktime": expiry + 9_060}),
            false,
        ),
        ("v1b", json!({"bitcoin.confirmations": 1}), false),
        ("v1b", json!({"bitcoin.confirmations": 100}), false),
        ("v1b", json!({"timing.btc_window": 31}), false),
        ("v1b", json!({"timing.btc_window": 3_540}), false),
    ];
    let cases = cases.iter().map(|(profile, changes, new_only)| {
        json!({"profile": profile, "changes": changes, "new_only": new_only})
    });
    cases.collect()
}

/// What an envelope's signature covers, written out from the document.
fn sign(key: &SigningKey, envelope: &Value, body: &Body) -> Value {
    let bytes = |field: &str| crate::session::wire::hex::decode(envelope[field].as_str().unwrap());
    let signed = [
        &b"Zenon/PTLC/swap/envelope/v1\0"[..],
        &[envelope["version"].as_u64().unwrap() as u8],
        &bytes("session").unwrap(),
        &bytes("agreement").unwrap(),
        &envelope["sequence"].as_u64().unwrap().to_be_bytes(),
        &bytes("sender").unwrap(),
        &body.canonical(),
    ]
    .concat();
    json!(hex(&key.sign(&signed).to_bytes()))
}

/// Envelopes that a party of the v1a swap does not take from `from`.
fn refused_envelopes() -> Vec<Value> {
    let agreement = examples().0;
    let terms = Terms::V1a(agreement.clone());
    let (alice, bob) = (identity(Role::Alice), identity(Role::Bob));
    let stranger = SigningKey::from_bytes(&[0x33; 32]);
    let accept = || {
        let sealed = Envelope::seal(&bob, &terms, Role::Bob, 0, Body::Accept {}).unwrap();
        serde_json::to_value(sealed).unwrap()
    };
    let mut out = Vec::new();
    let mut refused = |why: &str, from: Role, envelope: Value| {
        out.push(json!({"why": why, "from": party(from), "envelope": envelope}));
    };

    // Each of these has a valid signature over what it says.
    for (why, field, value) in [
        ("another version", "version", json!(2)),
        ("another session", "session", json!("06".repeat(32))),
        ("another agreement", "agreement", json!("06".repeat(32))),
    ] {
        let mut changed = accept();
        changed[field] = value;
        changed["signature"] = sign(&bob, &changed, &Body::Accept {});
        refused(why, Role::Bob, changed);
    }
    for (why, key) in [
        ("the receiver's own", &alice),
        ("someone else's", &stranger),
    ] {
        let mut changed = accept();
        changed["sender"] = json!(hex(key.verifying_key().as_bytes()));
        changed["signature"] = sign(key, &changed, &Body::Accept {});
        refused(why, Role::Bob, changed);
    }
    let offer = |agreement: Agreement| Body::Offer {
        agreement: Box::new(Terms::V1a(agreement)),
    };
    let mut other = agreement.clone();
    other.long.amount += 1;
    let (entry_id, pre_signature) = entry_with(LegId::Long, 0x40, 2);
    let funded = Body::LongFunded {
        entry_id,
        pre_signature,
    };
    let nom_funded = Body::NomFunded { entry_id };
    for (why, from, key, body) in [
        ("an offer from Bob", Role::Bob, &bob, offer(agreement)),
        ("an offer of other terms", Role::Alice, &alice, offer(other)),
        ("Alice's message from Bob", Role::Bob, &bob, funded),
        (
            "Bob's message from Alice",
            Role::Alice,
            &alice,
            Body::Accept {},
        ),
        (
            "a message of the other profile",
            Role::Bob,
            &bob,
            nom_funded,
        ),
    ] {
        let mut changed = accept();
        changed["sender"] = json!(hex(key.verifying_key().as_bytes()));
        changed["body"] = serde_json::to_value(&body).unwrap();
        changed["signature"] = sign(key, &changed, &body);
        refused(why, from, changed);
    }

    // These have the signature of another content.
    let mut changed = accept();
    changed["sequence"] = json!(1);
    refused("another sequence number", Role::Bob, changed);
    let mut changed = accept();
    changed["body"] = json!({"kind": "abort", "reason": "timing"});
    refused("another message", Role::Bob, changed);
    let mut changed = accept();
    let signature = changed["signature"].as_str().unwrap().to_owned();
    let last = if signature.ends_with('0') { "1" } else { "0" };
    changed["signature"] = json!(format!("{}{last}", &signature[..127]));
    refused("a changed signature", Role::Bob, changed);
    let mut changed = accept();
    changed["signature"] = json!(unreduced(&signature));
    refused("a scalar that is not reduced", Role::Bob, changed);

    // These are not well formed.
    let mut changed = accept();
    changed["unknown"] = json!(1);
    refused("an unknown field", Role::Bob, changed);
    let mut changed = accept();
    changed["body"]["unknown"] = json!(1);
    refused("an unknown field in the message", Role::Bob, changed);
    let mut changed = accept();
    changed["session"] = json!(hex(&counted(0)[..31]));
    refused("a short session", Role::Bob, changed);
    let mut changed = accept();
    changed["signature"] = json!(signature.to_uppercase());
    refused("uppercase digits", Role::Bob, changed);
    let mut changed = accept();
    changed.as_object_mut().unwrap().remove("sequence");
    refused("a missing field", Role::Bob, changed);
    let mut changed = accept();
    changed["body"] = json!({"kind": "greeting"});
    refused("an unknown message", Role::Bob, changed);
    out
}

/// The line of `role` with the other party.
fn line(role: Role) -> Line {
    Line {
        own: identity(role),
        peer: identity(role.peer()).verifying_key().to_bytes(),
    }
}

fn calls() -> Vec<Value> {
    let call = |from, took| json!({"from": party(from), "call": Call::sign(&line(from), took)});
    vec![call(Role::Bob, vec![]), call(Role::Alice, vec![0, 258])]
}

/// The same signature with the group's order added to its scalar.
fn unreduced(signature: &str) -> String {
    const ORDER: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut bytes = crate::session::wire::hex::decode(signature).unwrap();
    let mut carry = 0;
    for (byte, order) in bytes[32..].iter_mut().zip(ORDER) {
        let sum = u16::from(*byte) + u16::from(order) + carry;
        *byte = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    hex(&bytes)
}

/// Set `PTLC_WRITE_VECTORS=1` to write the file. A change of it is a change of
/// the protocol, unless it only adds examples.
#[test]
fn the_protocol_s_examples_are_what_the_engine_makes() {
    let made = json!({
        "about": "Examples for docs/PROTOCOL.md. All keys and values are synthetic: the identifiers of entries are not the hashes of any blocks.",
        "swaps": [v1a(), v1b()],
        "accepted_agreements": accepted_agreements(),
        "refused_agreements": refused_agreements(),
        "refused_envelopes": refused_envelopes(),
        "calls": calls(),
    });
    let text = serde_json::to_string_pretty(&made).unwrap() + "\n";
    if env::var_os("PTLC_WRITE_VECTORS").is_some() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/peer_v1.json");
        fs::write(path, &text).unwrap();
    } else {
        assert!(text == FIXTURE, "fixtures/peer_v1.json has other examples");
    }
}

#[test]
fn the_engine_takes_the_protocol_s_examples_and_no_others() {
    let examples: Value = serde_json::from_str(FIXTURE).unwrap();
    let swap = |profile: &str| {
        let mut swaps = examples["swaps"].as_array().unwrap().iter();
        swaps.find(|swap| swap["profile"] == profile).unwrap()
    };
    let role = |from: &Value| match from.as_str().unwrap() {
        "alice" => Role::Alice,
        _ => Role::Bob,
    };
    for profile in ["v1a", "v1b"] {
        let swap = swap(profile);
        let terms: Terms = serde_json::from_value(swap["agreement"].clone()).unwrap();
        assert_eq!(terms.validate_new(), Ok(()));
        for message in swap["messages"].as_array().unwrap() {
            let bytes = serde_json::to_vec(&message["envelope"]).unwrap();
            let envelope = Envelope::from_json(&bytes).unwrap();
            let body = envelope.open(&terms, role(&message["from"])).unwrap();
            assert_eq!(message["encoding"], hex(&body.canonical()));
        }
    }
    for case in examples["calls"].as_array().unwrap() {
        let call: Call = serde_json::from_value(case["call"].clone()).unwrap();
        let took: Vec<u64> = serde_json::from_value(case["call"]["took"].clone()).unwrap();
        let to = role(&case["from"]).peer();
        assert_eq!(call.open(&line(to)), Ok(&took[..]));
    }
    let changed = |case: &Value| {
        let mut changed = swap(case["profile"].as_str().unwrap())["agreement"].clone();
        for (field, value) in case["changes"].as_object().unwrap() {
            let (at, name) = match field.split_once('.') {
                Some((part, name)) => (&mut changed[part], name),
                None => (&mut changed, field.as_str()),
            };
            let at = at.as_object_mut().unwrap();
            match value {
                Value::Null => at.remove(name),
                value => at.insert(name.to_owned(), value.clone()),
            };
        }
        serde_json::from_value::<Terms>(changed)
    };
    let lists = [
        "accepted_agreements",
        "refused_agreements",
        "refused_envelopes",
    ];
    let [accepted, refused, envelopes] = lists.map(|list| examples[list].as_array().unwrap());
    for case in accepted {
        let terms = changed(case).unwrap();
        assert_eq!(terms.validate(), Ok(()), "{case}");
        assert_eq!(
            terms.validate_new().is_err(),
            case["new_only"] == true,
            "{case}"
        );
    }
    for case in refused {
        let terms = changed(case);
        match case["new_only"].as_bool().unwrap() {
            true => {
                let terms = terms.unwrap();
                assert_eq!(terms.validate(), Ok(()), "{case}");
                assert!(terms.validate_new().is_err(), "{case}");
            }
            false => assert!(
                terms.is_err() || terms.unwrap().validate().is_err(),
                "{case}"
            ),
        }
    }
    let terms = Terms::V1a(self::examples().0);
    for case in envelopes {
        let bytes = serde_json::to_vec(&case["envelope"]).unwrap();
        let from = role(&case["from"]);
        let opened =
            Envelope::from_json(&bytes).and_then(|envelope| envelope.open(&terms, from).cloned());
        // The session refuses what its peer has no business to send.
        let taken = opened.is_ok_and(|body| {
            let mut session = Session::new(from.peer(), terms.clone()).unwrap();
            session.apply(&Event::Received { body }, 0).is_ok()
        });
        assert!(!taken, "{case}");
    }
    assert!(accepted.len() > 15 && refused.len() > 60 && envelopes.len() > 18);
    // Only the lead of its median time past refuses the swap on signet.
    assert_eq!(Terms::V1b(signet_agreement()).validate_new(), Ok(()));
}
