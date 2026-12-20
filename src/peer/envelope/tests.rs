use super::*;
use crate::session::{
    LegId,
    agreement::Terms,
    message::AbortReason,
    tests::{LONG_ID, bitcoin_swap::bitcoin_agreement, identity, pre_signature, terms},
    v1b,
};

fn long_funded() -> Body {
    Body::LongFunded {
        entry_id: LONG_ID,
        pre_signature: pre_signature(LegId::Long, &LONG_ID),
    }
}

#[test]
fn sealed_messages_open_for_their_session_and_sender() {
    let agreement = terms();
    let alice = identity(Role::Alice);
    let envelope = Envelope::seal(&alice, &agreement, Role::Alice, 3, long_funded()).unwrap();
    assert_eq!(envelope.open(&agreement, Role::Alice), Ok(&long_funded()));
    assert_eq!(
        envelope.open(&agreement, Role::Bob),
        Err(EnvelopeError::Sender)
    );

    let json = envelope.to_json().unwrap();
    let parsed = Envelope::from_json(&json).unwrap();
    assert_eq!(parsed, envelope);
    assert_eq!(parsed.open(&agreement, Role::Alice), Ok(&long_funded()));

    let bob = identity(Role::Bob);
    let accept = Envelope::seal(&bob, &agreement, Role::Bob, 0, Body::Accept).unwrap();
    assert_eq!(accept.open(&agreement, Role::Bob), Ok(&Body::Accept));
    assert_eq!(
        Envelope::seal(&bob, &agreement, Role::Alice, 0, Body::Accept),
        Err(EnvelopeError::Sender)
    );
}

#[test]
fn every_field_is_covered_by_the_signature() {
    let agreement = terms();
    let envelope = Envelope::seal(
        &identity(Role::Alice),
        &agreement,
        Role::Alice,
        3,
        long_funded(),
    )
    .unwrap();
    type Mutation = (fn(&mut Envelope), EnvelopeError);
    let mutations: &[Mutation] = &[
        (|e| e.version = 2, EnvelopeError::Version),
        (|e| e.session[0] ^= 1, EnvelopeError::Session),
        (|e| e.agreement[0] ^= 1, EnvelopeError::Agreement),
        (|e| e.sequence += 1, EnvelopeError::Signature),
        (
            |e| e.sender = identity(Role::Bob).verifying_key().to_bytes(),
            EnvelopeError::Sender,
        ),
        (
            |e| {
                e.body = Body::Abort {
                    reason: AbortReason::Timing,
                }
            },
            EnvelopeError::Signature,
        ),
        (|e| e.signature[0] ^= 1, EnvelopeError::Signature),
        (|e| e.signature[63] ^= 0x80, EnvelopeError::Signature),
    ];
    for (index, (mutate, error)) in mutations.iter().enumerate() {
        let mut changed = envelope.clone();
        mutate(&mut changed);
        assert_eq!(
            changed.open(&agreement, Role::Alice),
            Err(*error),
            "case {index}"
        );
    }

    // The same message moved to another agreement does not verify.
    let mut other = crate::session::tests::agreement();
    other.long.amount += 1;
    let other = Terms::V1a(other);
    assert_eq!(
        envelope.open(&other, Role::Alice),
        Err(EnvelopeError::Agreement)
    );
}

#[test]
fn offers_come_from_alice_and_carry_the_agreement() {
    let agreement = terms();
    let alice = identity(Role::Alice);
    let offer = Body::Offer {
        agreement: Box::new(agreement.clone()),
    };
    let envelope = Envelope::seal(&alice, &agreement, Role::Alice, 0, offer.clone()).unwrap();
    assert_eq!(envelope.open_offer(), Ok(&agreement));

    let bob = identity(Role::Bob);
    assert_eq!(
        Envelope::seal(&bob, &agreement, Role::Bob, 0, offer),
        Err(EnvelopeError::Offer)
    );
    let mut other = crate::session::tests::agreement();
    other.long.amount += 1;
    let other = Terms::V1a(other);
    assert_eq!(
        Envelope::seal(
            &alice,
            &agreement,
            Role::Alice,
            0,
            Body::Offer {
                agreement: Box::new(other)
            }
        ),
        Err(EnvelopeError::Offer)
    );

    let accept = Envelope::seal(&bob, &agreement, Role::Bob, 0, Body::Accept).unwrap();
    assert_eq!(accept.open_offer(), Err(EnvelopeError::Offer));

    let mut invalid = crate::session::tests::agreement();
    invalid.timing.confirm = 0;
    let invalid = Terms::V1a(invalid);
    let unchecked = Envelope::seal(
        &alice,
        &invalid,
        Role::Alice,
        0,
        Body::Offer {
            agreement: Box::new(invalid.clone()),
        },
    )
    .unwrap();
    assert_eq!(unchecked.open_offer(), Err(EnvelopeError::Offer));
}

#[test]
fn encodings_are_bounded_and_strict() {
    assert_eq!(
        Envelope::from_json(&vec![b' '; MAX_ENVELOPE + 1]),
        Err(EnvelopeError::Size)
    );
    assert_eq!(Envelope::from_json(b"{}"), Err(EnvelopeError::Encoding));
    let envelope =
        Envelope::seal(&identity(Role::Bob), &terms(), Role::Bob, 0, Body::Accept).unwrap();
    let mut value: serde_json::Value =
        serde_json::from_slice(&envelope.to_json().unwrap()).unwrap();
    value["extra"] = serde_json::json!(true);
    assert_eq!(
        Envelope::from_json(&serde_json::to_vec(&value).unwrap()),
        Err(EnvelopeError::Encoding)
    );
}

/// The largest `BtcFunded` a peer accepts fits in an envelope: a funding
/// transaction of `v1b::MAX_FUNDING_BYTES` and the claim template, whose
/// shape is fixed. A larger envelope is refused when it is written, so the
/// sender learns of it, not only the peer that would refuse it.
#[test]
fn the_largest_bitcoin_funding_fits_and_more_is_refused_on_write() {
    let agreement = terms();
    let alice = identity(Role::Alice);
    let template = v1b::claim_template(&bitcoin_agreement(), &[0x01; 32], 0);
    let body = |funding| Body::BtcFunded {
        funding,
        vout: 0,
        template: template.clone(),
        pre_signature: [0x02; 65],
    };
    let seal = |funding| Envelope::seal(&alice, &agreement, Role::Alice, 0, body(funding)).unwrap();
    let largest = seal(vec![0xff; v1b::MAX_FUNDING_BYTES]);
    let json = largest.to_json().unwrap();
    assert_eq!(Envelope::from_json(&json), Ok(largest));
    assert_eq!(
        seal(vec![0xff; MAX_ENVELOPE / 2]).to_json(),
        Err(EnvelopeError::Size)
    );
}
