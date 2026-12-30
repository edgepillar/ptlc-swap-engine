//! Agreement validation, digests and the JSON forms of agreements, messages
//! and events.

use serde_json::{Value, json};

use super::*;
use crate::session::{
    Event, Intent,
    agreement::AgreementError,
    message::{AbortReason, Body},
};

type Mutation = fn(&mut Agreement);

#[test]
fn the_fixture_agreement_is_valid() {
    agreement().validate().unwrap();
}

#[test]
fn each_rule_refuses_its_violation() {
    use AgreementError as E;
    let cases: &[(Mutation, AgreementError)] = &[
        (|a| a.version = 0, E::Version),
        (|a| a.version = 3, E::Version),
        (|a| a.session = [0; 32], E::Session),
        (|a| a.chain_id = 0, E::Network),
        (|a| a.genesis = [0; 32], E::Network),
        (|a| a.confirmations = 0, E::Confirmations),
        (|a| a.confirmations = 1001, E::Confirmations),
        (|a| a.alice.account[0] = 1, E::Account),
        (|a| a.bob.account = [0; 20], E::Account),
        (|a| a.bob.account = a.alice.account, E::Account),
        (|a| a.alice.identity = a.bob.identity, E::Identity),
        (|a| a.bob.identity = [0; 32], E::Identity),
        (|a| a.adaptor[0] = 4, E::Adaptor),
        // No secp256k1 point has x = 0.
        (
            |a| {
                a.adaptor = [0; 33];
                a.adaptor[0] = 2;
            },
            E::Adaptor,
        ),
        (|a| a.long.lock_key = [0xff; 32], E::LockKey),
        (|a| a.short.lock_key = a.long.lock_key, E::LockKey),
        (|a| a.short.token = [0; 10], E::Token),
        (|a| a.long.amount = 0, E::Amount),
        (|a| a.short.expiry = 0, E::Expiry),
        (|a| a.long.expiry = (1 << 40) + 1, E::Expiry),
        (|a| a.timing.confirm = 0, E::Timing),
        (|a| a.timing.skew = 366 * 24 * 60 * 60, E::Timing),
        (|a| a.timing.alice_window = 90, E::Timing),
        (|a| a.timing.bob_window = 30, E::Timing),
        (|a| a.long.expiry = E_SHORT + 60 + 300 - 1, E::Expiry),
    ];
    for (index, (mutate, error)) in cases.iter().enumerate() {
        let mut changed = agreement();
        mutate(&mut changed);
        assert_eq!(changed.validate(), Err(*error), "case {index}");
    }
    let mut boundary = agreement();
    boundary.long.expiry = E_SHORT + 60 + 300;
    boundary.timing.alice_window = 91;
    boundary.timing.bob_window = 31;
    boundary.validate().unwrap();
}

#[test]
fn the_digest_covers_every_field() {
    let mutations: &[Mutation] = &[
        |a| a.session[0] ^= 1,
        |a| a.chain_id += 1,
        |a| a.genesis[0] ^= 1,
        |a| a.confirmations += 1,
        |a| a.alice.identity[0] ^= 1,
        |a| a.alice.account[19] ^= 1,
        |a| a.bob.identity[0] ^= 1,
        |a| a.bob.account[19] ^= 1,
        |a| a.adaptor[32] ^= 1,
        |a| a.long.token[9] ^= 1,
        |a| a.long.amount += 1,
        |a| a.long.lock_key[0] ^= 1,
        |a| a.long.expiry += 1,
        |a| a.short.token[9] ^= 1,
        |a| a.short.amount += 1,
        |a| a.short.lock_key[0] ^= 1,
        |a| a.short.expiry += 1,
        |a| a.timing.confirm += 1,
        |a| a.timing.skew += 1,
        |a| a.timing.alice_window += 1,
        |a| a.timing.bob_window += 1,
    ];
    let original = agreement();
    assert_eq!(
        original.canonical().len(),
        2 + 32 + 8 + 32 + 8 + 2 * 52 + 33 + 2 * 66 + 32
    );
    for (index, mutate) in mutations.iter().enumerate() {
        let mut changed = original.clone();
        mutate(&mut changed);
        assert_eq!(changed.canonical().len(), original.canonical().len());
        assert_ne!(changed.digest(), original.digest(), "mutation {index}");
    }
}

#[test]
fn agreements_round_trip_through_strict_json() {
    let original = terms();
    let value = serde_json::to_value(&original).unwrap();
    assert_eq!(value["profile"], "v1a");
    assert_eq!(value["long"]["amount"], "150000000");
    assert_eq!(value["alice"]["account"], format!("00{}", "a1".repeat(19)));
    let parsed: Terms = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(parsed, original);

    let refused: &[fn(&mut Value)] = &[
        |v| v["extra"] = json!(1),
        |v| v["long"]["extra"] = json!(1),
        |v| v["long"]["amount"] = json!(150000000),
        |v| v["long"]["amount"] = json!("0150000000"),
        |v| v["long"]["amount"] = json!("-1"),
        // Rust's integer parser takes a leading `+`; an amount has one spelling.
        |v| v["long"]["amount"] = json!("+150000000"),
        |v| v["long"]["amount"] = json!(""),
        |v| v["long"]["amount"] = json!("340282366920938463463374607431768211456"),
        |v| v["genesis"] = json!("07".repeat(31)),
        |v| v["genesis"] = json!("0G".repeat(32)),
        |v| v["genesis"] = json!(format!("{}0A", "07".repeat(31))),
        |v| v["genesis"] = json!("07".repeat(32) + "0"),
        |v| v["profile"] = json!("v1b"),
        |v| v["profile"] = json!("v1c"),
        |v| {
            v.as_object_mut().unwrap().remove("profile");
        },
    ];
    for (index, mutate) in refused.iter().enumerate() {
        let mut changed = value.clone();
        mutate(&mut changed);
        assert!(
            serde_json::from_value::<Terms>(changed).is_err(),
            "case {index}"
        );
    }
    let mut zero = value.clone();
    zero["long"]["amount"] = json!("0");
    assert_eq!(
        serde_json::from_value::<Terms>(zero).unwrap().validate(),
        Err(AgreementError::Amount)
    );
}

#[test]
fn deadlines_follow_the_plan() {
    let agreement = agreement();
    assert_eq!(agreement.alice_fund_deadline(), 49_280);
    assert_eq!(agreement.bob_fund_deadline(), 49_340);
    assert_eq!(agreement.alice_unlock_deadline(), 49_910);
    assert_eq!(agreement.reclaim_from(LegId::Short), 50_030);
    assert_eq!(agreement.reclaim_from(LegId::Long), 100_030);
    assert_eq!(agreement.bob_unlock_until(), 100_060);
    // A send is confirmed within 60 seconds, and the clocks differ by 30.
    assert_eq!(terms().momentum_lag(), 90);
    // Bob's funding check leaves Alice her whole window before her deadline.
    assert!(
        agreement.bob_fund_deadline() + agreement.timing.confirm as i64
            <= agreement.alice_unlock_deadline()
    );
}

/// A long `confirm` leaves time for the bids of a send. It says nothing for a
/// node that has seen no momentum for five minutes.
#[test]
fn a_long_confirm_excuses_no_node_that_is_behind() {
    for (confirm, skew, lag) in [
        (299, 30, 329),
        (300, 30, 330),
        (301, 30, 330),
        (1_800, 30, 330),
        // Nor does a long `skew`, which the other party may have written.
        (60, 60, 120),
        (60, 61, 120),
        (60, 3_800, 120),
        (1_800, 3_800, 360),
    ] {
        let mut v1a = agreement();
        let mut v1b = bitcoin_swap::bitcoin_agreement();
        (v1a.timing.confirm, v1b.timing.confirm) = (confirm, confirm);
        (v1a.timing.skew, v1b.timing.skew) = (skew, skew);
        for terms in [Terms::V1a(v1a), Terms::V1b(v1b)] {
            assert_eq!(terms.momentum_lag(), lag, "{confirm} {skew}");
        }
    }
}

/// New terms keep two rules that a session under way need not: `confirm`
/// holds all the confirmations, and no address is the swap's own output.
#[test]
fn new_terms_keep_rules_that_old_ones_need_not() {
    for (confirm, confirmations, kept) in [
        (10, 1, true),
        (9, 1, false),
        (60, 6, true),
        (60, 7, false),
        (9_999, 1_000, false),
        (10_000, 1_000, true),
    ] {
        let mut v1a = agreement();
        let mut v1b = bitcoin_swap::bitcoin_agreement();
        (v1a.timing.confirm, v1b.timing.confirm) = (confirm, confirm);
        (v1a.confirmations, v1b.confirmations) = (confirmations, confirmations);
        // Room for the longest of them.
        (v1a.timing.alice_window, v1b.timing.alice_window) = (20_000, 20_000);
        v1b.bitcoin.locktime += 20_000;
        for terms in [Terms::V1a(v1a), Terms::V1b(v1b)] {
            assert_eq!(terms.validate(), Ok(()));
            let expected = if kept {
                Ok(())
            } else {
                Err(AgreementError::Confirm)
            };
            assert_eq!(terms.validate_new(), expected, "{confirm} {confirmations}");
        }
    }

    let swap = bitcoin_swap::bitcoin_agreement();
    let own = swap.contract().commitment().script_pubkey();
    for party in [Role::Alice, Role::Bob] {
        let mut swap = swap.clone();
        let key = match party {
            Role::Alice => &mut swap.bitcoin.alice_output_key,
            Role::Bob => &mut swap.bitcoin.bob_output_key,
        };
        key.copy_from_slice(&own[2..]);
        let terms = Terms::V1b(swap);
        assert_eq!(terms.validate(), Ok(()));
        assert_eq!(terms.validate_new(), Err(AgreementError::Address));
    }
}

/// A session that began with version 1 is carried to its end, and no new one
/// begins with it: its entries do not say which swap they are for.
#[test]
fn a_new_swap_needs_the_version_whose_locks_name_it() {
    let mut old = agreement();
    old.version = 1;
    let old = Terms::V1a(old);
    assert_eq!(old.validate(), Ok(()));
    assert_eq!(old.validate_new(), Err(AgreementError::Version));
    let mut v1b = bitcoin_swap::bitcoin_agreement();
    assert_eq!(v1b.version, 1);
    v1b.version = 2;
    assert_eq!(v1b.validate(), Err(AgreementError::Version));
}

const REASONS: [(AbortReason, u8, &str); 5] = [
    (AbortReason::Declined, 1, "declined"),
    (AbortReason::Timing, 2, "timing"),
    (AbortReason::InvalidEntry, 3, "invalid_entry"),
    (AbortReason::InvalidPreSignature, 4, "invalid_pre_signature"),
    (AbortReason::Conflict, 5, "conflict"),
];

fn bitcoin_funded(funding: &[u8], template: &[u8], vout: u32, pre_signature: [u8; 65]) -> Body {
    Body::BtcFunded {
        funding: funding.to_vec(),
        vout,
        template: template.to_vec(),
        pre_signature,
    }
}

#[test]
fn message_bodies_have_distinct_canonical_forms() {
    let mut bodies = vec![
        Body::Offer {
            agreement: Box::new(terms()),
        },
        Body::Offer {
            agreement: Box::new(Terms::V1b(bitcoin_swap::bitcoin_agreement())),
        },
        Body::Accept {},
        Body::LongFunded {
            entry_id: LONG_ID,
            pre_signature: pre_signature(LegId::Long, &LONG_ID),
        },
        Body::ShortFunded {
            entry_id: LONG_ID,
            pre_signature: pre_signature(LegId::Long, &LONG_ID),
        },
        bitcoin_funded(&[0xf1; 3], &[0x7e; 2], 2, [0x65; 65]),
        Body::NomFunded { entry_id: LONG_ID },
    ];
    bodies.extend(REASONS.map(|(reason, _, _)| Body::Abort { reason }));
    for (index, body) in bodies.iter().enumerate() {
        for other in &bodies[index + 1..] {
            assert_ne!(body.canonical(), other.canonical());
        }
        let json = serde_json::to_string(body).unwrap();
        assert_eq!(&serde_json::from_str::<Body>(&json).unwrap(), body);
    }
    assert_eq!(
        serde_json::to_value(&bodies[2]).unwrap(),
        json!({"kind": "accept"})
    );
    assert!(
        serde_json::from_value::<Body>(json!({"kind": "abort", "reason": "timing", "x": 1}))
            .is_err()
    );
    assert!(serde_json::from_value::<Body>(json!({"kind": "unknown"})).is_err());
    // The signature covers none of this, so nothing may read it.
    for body in &bodies {
        let mut more = serde_json::to_value(body).unwrap();
        more["x"] = json!(1);
        assert!(serde_json::from_value::<Body>(more).is_err(), "{body:?}");
    }
}

/// The envelope's signature covers a body through its canonical form, so
/// each field of a body must change that form. BtcFunded's two lengths
/// keep a byte from moving between its funding and its template unseen.
#[test]
fn a_body_s_canonical_form_covers_each_field() {
    let signature = [0x65; 65];
    let mut other_signature = signature;
    other_signature[64] ^= 1;
    let mut other_terms = agreement();
    other_terms.long.amount += 1;
    let funded = bitcoin_funded(&[0xf1, 0xf2, 0xf3], &[0x7e, 0x7f], 2, signature);
    let cases = [
        (
            Body::LongFunded {
                entry_id: LONG_ID,
                pre_signature: signature,
            },
            Body::LongFunded {
                entry_id: SHORT_ID,
                pre_signature: signature,
            },
        ),
        (
            Body::LongFunded {
                entry_id: LONG_ID,
                pre_signature: signature,
            },
            Body::LongFunded {
                entry_id: LONG_ID,
                pre_signature: other_signature,
            },
        ),
        (
            Body::ShortFunded {
                entry_id: SHORT_ID,
                pre_signature: signature,
            },
            Body::ShortFunded {
                entry_id: LONG_ID,
                pre_signature: signature,
            },
        ),
        (
            Body::ShortFunded {
                entry_id: SHORT_ID,
                pre_signature: signature,
            },
            Body::ShortFunded {
                entry_id: SHORT_ID,
                pre_signature: other_signature,
            },
        ),
        (
            funded.clone(),
            bitcoin_funded(&[0xf1, 0xf2, 0xf4], &[0x7e, 0x7f], 2, signature),
        ),
        (
            funded.clone(),
            bitcoin_funded(&[0xf1, 0xf2, 0xf3], &[0x7e, 0x70], 2, signature),
        ),
        (
            funded.clone(),
            bitcoin_funded(&[0xf1, 0xf2], &[0xf3, 0x7e, 0x7f], 2, signature),
        ),
        (
            funded.clone(),
            bitcoin_funded(&[0xf1, 0xf2, 0xf3], &[0x7e, 0x7f], 3, signature),
        ),
        (
            funded,
            bitcoin_funded(&[0xf1, 0xf2, 0xf3], &[0x7e, 0x7f], 2, other_signature),
        ),
        (
            Body::NomFunded { entry_id: LONG_ID },
            Body::NomFunded { entry_id: SHORT_ID },
        ),
        (
            Body::Offer {
                agreement: Box::new(terms()),
            },
            Body::Offer {
                agreement: Box::new(Terms::V1a(other_terms)),
            },
        ),
    ];
    for (index, (body, changed)) in cases.iter().enumerate() {
        assert_ne!(body.canonical(), changed.canonical(), "case {index}");
    }
}

/// The canonical form and the JSON spelling of each body are part of
/// envelope version 1. The canonical form is a kind byte, then the body's
/// fields in order; BtcFunded gives each transaction's length and its
/// output index as four bytes big-endian. These forms are written out from
/// that layout, not read back from the encoder.
#[test]
fn the_forms_of_version_1_bodies_are_pinned() {
    let signature = [0x65; 65];
    let hex = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    let cases = [
        (Body::Accept {}, vec![2], json!({"kind": "accept"})),
        (
            Body::LongFunded {
                entry_id: LONG_ID,
                pre_signature: signature,
            },
            [&[3][..], &LONG_ID, &signature].concat(),
            json!({
                "kind": "long_funded",
                "entry_id": hex(&LONG_ID),
                "pre_signature": hex(&signature),
            }),
        ),
        (
            Body::ShortFunded {
                entry_id: SHORT_ID,
                pre_signature: signature,
            },
            [&[4][..], &SHORT_ID, &signature].concat(),
            json!({
                "kind": "short_funded",
                "entry_id": hex(&SHORT_ID),
                "pre_signature": hex(&signature),
            }),
        ),
        (
            bitcoin_funded(&[0xf1, 0xf2, 0xf3], &[0x7e, 0x7f], 0x0102_0304, signature),
            [
                &[6][..],
                &[0, 0, 0, 3],
                &[0xf1, 0xf2, 0xf3],
                &[0, 0, 0, 2],
                &[0x7e, 0x7f],
                &[1, 2, 3, 4],
                &signature,
            ]
            .concat(),
            json!({
                "kind": "btc_funded",
                "funding": "f1f2f3",
                "vout": 0x0102_0304,
                "template": "7e7f",
                "pre_signature": hex(&signature),
            }),
        ),
        (
            Body::NomFunded { entry_id: LONG_ID },
            [&[7][..], &LONG_ID].concat(),
            json!({"kind": "nom_funded", "entry_id": hex(&LONG_ID)}),
        ),
    ];
    for (body, canonical, spelled) in cases {
        assert_eq!(body.canonical(), canonical, "{spelled}");
        assert_eq!(serde_json::to_value(&body).unwrap(), spelled);
    }
    for (reason, code, name) in REASONS {
        let body = Body::Abort { reason };
        assert_eq!(body.canonical(), [5, code]);
        assert_eq!(
            serde_json::to_value(&body).unwrap(),
            json!({"kind": "abort", "reason": name})
        );
    }
    for agreement in [terms(), Terms::V1b(bitcoin_swap::bitcoin_agreement())] {
        let canonical = [&[1][..], &agreement.canonical()].concat();
        let body = Body::Offer {
            agreement: Box::new(agreement),
        };
        assert_eq!(body.canonical(), canonical);
    }
}

#[test]
fn events_round_trip_through_json() {
    let events = [
        Event::Tick,
        Event::Prepared {
            intent: Intent::UnlockShort,
            hash: SHORT_ID,
            signed: vec![1, 2, 3],
        },
        Event::Entry {
            leg: LegId::Long,
            id: LONG_ID,
            entry: Some(entry(LegId::Long, LONG_ID)),
        },
        Event::Entry {
            leg: LegId::Short,
            id: SHORT_ID,
            entry: None,
        },
        Event::Received {
            body: Body::Abort {
                reason: AbortReason::InvalidEntry,
            },
        },
        Event::Lapsed {
            leg: LegId::Short,
            momentum_timestamp: 50_030,
        },
    ];
    for event in events {
        let json = serde_json::to_vec(&event).unwrap();
        assert_eq!(serde_json::from_slice::<Event>(&json).unwrap(), event);
    }
    assert_eq!(
        serde_json::to_value(Event::Revealed).unwrap(),
        json!({"event": "revealed"})
    );
}
