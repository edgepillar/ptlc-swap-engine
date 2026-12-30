use super::*;
use crate::session::{
    LegId,
    agreement::Terms,
    message::AbortReason,
    tests::{LONG_ID, Rng, bitcoin_swap::bitcoin_agreement, identity, pre_signature, terms},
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
    let accept = Envelope::seal(&bob, &agreement, Role::Bob, 0, Body::Accept {}).unwrap();
    assert_eq!(accept.open(&agreement, Role::Bob), Ok(&Body::Accept {}));
    assert_eq!(
        Envelope::seal(&bob, &agreement, Role::Alice, 0, Body::Accept {}),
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

/// The signed form is part of envelope version 1: a peer that signs
/// differently cannot talk to this one. Ed25519 signatures are
/// deterministic, so these pin the domain tag, the order of the signed
/// fields, the agreement digest of each profile and the body's canonical
/// encoding. The values come from this implementation: they show a change
/// of the form, not that the form is right. For that, a script that
/// shares no code with the engine checks `fixtures/peer_v1.json`.
#[test]
fn the_signed_form_of_version_1_is_pinned() {
    let mut old = crate::session::tests::agreement();
    old.version = 1;
    for (agreement, expected) in [
        (
            terms(),
            "3246f3e44808f7639941f676824973e8db84d12b0b05837f26d5f118755f4d2d42f5f7f1e87691f398f3cdba2886d91936929b6ad99a4d8c5547167f247fae02",
        ),
        (
            Terms::V1a(old),
            "275a6a9c2a661f977b86719f4ce6a0d97008609545e26958967712c53784afc14fe030e714d74bbcd8197780e8e950b525bd585e03697b7fd92cee4dc0e05f08",
        ),
        (
            Terms::V1b(bitcoin_agreement()),
            "f748432a9d021a9e016d861f4fd4e48e3eb482bac646e6eb94692ed06d9b8667a7ba88f418eac74394fae7c85e26b177c9b0151e1f3c42cefb20d321992de706",
        ),
    ] {
        let accept = Envelope::seal(
            &identity(Role::Bob),
            &agreement,
            Role::Bob,
            7,
            Body::Accept {},
        )
        .unwrap();
        assert_eq!(crate::nom::encode::hex(&accept.signature), expected);
    }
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

    let accept = Envelope::seal(&bob, &agreement, Role::Bob, 0, Body::Accept {}).unwrap();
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
    let envelope = Envelope::seal(
        &identity(Role::Bob),
        &terms(),
        Role::Bob,
        0,
        Body::Accept {},
    )
    .unwrap();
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

/// Bytes that were changed on their way, or put together from two messages,
/// open only as what the peer sealed. Whatever they are, reading them does not
/// stop the program.
#[test]
fn damaged_bytes_open_only_as_what_was_sealed() {
    const LETTERS: &[u8] = b"0123456789abcdef\"{}[]:,\\ -.eE";
    let agreement = terms();
    let alice = identity(Role::Alice);
    let entry_id = LONG_ID;
    let bodies = [
        long_funded(),
        Body::Abort {
            reason: AbortReason::Timing,
        },
        Body::Offer {
            agreement: Box::new(agreement.clone()),
        },
        Body::NomFunded { entry_id },
    ];
    let mut sealed = Vec::new();
    for (sequence, body) in bodies.into_iter().enumerate() {
        let sequence = sequence as u64;
        sealed.push(Envelope::seal(&alice, &agreement, Role::Alice, sequence, body).unwrap());
    }
    let texts: Vec<_> = sealed.iter().map(|one| one.to_json().unwrap()).collect();
    let (mut unread, mut refused, mut opened) = (0, 0, 0);
    for seed in 1..=20_000 {
        let mut rng = Rng::new(seed);
        let mut pick = |of: usize| (rng.next() % of as u64) as usize;
        let mut bytes = texts[pick(texts.len())].clone();
        for _ in 0..=pick(3) {
            let (from, to) = (pick(bytes.len()), pick(bytes.len()));
            let part = from.min(to)..from.max(to);
            match pick(7) {
                0 => bytes[from] = pick(256) as u8,
                1 => bytes[from] = LETTERS[pick(LETTERS.len())],
                2 => bytes.insert(from, LETTERS[pick(LETTERS.len())]),
                3 => drop(bytes.remove(from)),
                4 => bytes.truncate(from + 1),
                // A part of another message, or the same part once more.
                5 => {
                    let other = &texts[pick(texts.len())];
                    let end = part.end.min(other.len());
                    let start = part.start.min(end);
                    bytes.splice(part, other[start..end].iter().copied());
                }
                _ => {
                    let again = bytes[part.clone()].to_vec();
                    bytes.splice(part.start..part.start, again);
                }
            }
        }
        let Ok(read) = Envelope::from_json(&bytes) else {
            unread += 1;
            continue;
        };
        // It has one meaning, whatever its spelling.
        assert_eq!(
            Envelope::from_json(&read.to_json().unwrap()),
            Ok(read.clone())
        );
        let _ = read.open_offer();
        match read.open(&agreement, Role::Alice) {
            Ok(_) => {
                assert!(sealed.contains(&read), "seed {seed}");
                opened += 1;
            }
            Err(_) => refused += 1,
        }
    }
    let ends = [unread, refused, opened];
    assert!(ends.iter().all(|end| *end > 100), "{ends:?}");
}
