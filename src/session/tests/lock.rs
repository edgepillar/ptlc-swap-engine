//! The lock of a v1a entry.

use super::{bitcoin_swap::x_only, *};
use crate::session::lock::{lock, signer};

const LEGS: [(LegId, Role); 2] = [(LegId::Long, Role::Alice), (LegId::Short, Role::Bob)];

/// The values come from a Python calculation of its own.
#[test]
fn the_locks_of_version_2_are_pinned() {
    let agreement = agreement();
    assert_eq!(
        crate::nom::encode::hex(&agreement.digest()),
        "0a7b33892bb8267a4eb77e2d6b13bc700df55cc69974a8e6f7e8f9e3e2dac158"
    );
    for (leg, expected) in [
        (
            LegId::Long,
            "a16734e485824bae3f7cd0e9a661a01e32d1420d7c3f072565d667cdc49c8508",
        ),
        (
            LegId::Short,
            "4a04f384f2af15561b1b2b82cd6702dd13e86d9b8766975b501a9cda83bb732e",
        ),
    ] {
        let lock = lock(&agreement, leg).unwrap();
        assert_eq!(crate::nom::encode::hex(&lock), expected);
    }
}

/// One of the two keys has an odd y and the other an even one, so the signer
/// has to turn the secret of one before it adds to it.
#[test]
fn the_funder_signs_for_the_lock_and_nobody_else_does() {
    let odd = LEGS.map(|(_, role)| {
        let secret = SecretKey::from_slice(&lock_secret(role)).unwrap();
        PublicKey::from_secret_key(&Secp256k1::signing_only(), &secret).serialize()[0] == 3
    });
    assert_eq!(odd, [true, false]);
    for version in [1, 2] {
        let mut agreement = agreement();
        agreement.version = version;
        for (leg, role) in LEGS {
            let key = signer(&agreement, leg, &lock_secret(role)).unwrap();
            let lock = lock(&agreement, leg).unwrap();
            assert_eq!(key.verification_key().to_bytes(), lock);
            assert_eq!(lock == agreement.leg(leg).lock_key, version == 1);
            assert!(signer(&agreement, leg, &lock_secret(role.peer())).is_none());
        }
    }
}

/// Whatever the peer changes in one of two agreements, the entries of the other
/// do not fit it. The party has another identity in each, and the peer chooses
/// all the rest.
#[test]
fn a_lock_fits_one_agreement_and_one_leg() {
    let changes: [fn(&mut Agreement); 8] = [
        |a| a.session[0] ^= 1,
        |a| a.alice.identity = [0x5a; 32],
        |a| a.bob.identity = [0x5a; 32],
        |a| a.adaptor = [2; 33],
        |a| a.long.amount += 1,
        |a| a.short.expiry += 1,
        |a| a.short.lock_key = x_only(&[0x77; 32]),
        |a| a.timing.skew += 1,
    ];
    let original = agreement();
    let locks = LEGS.map(|(leg, _)| lock(&original, leg).unwrap());
    for (index, change) in changes.into_iter().enumerate() {
        let mut other = original.clone();
        change(&mut other);
        // The peer's one entry could be the long leg of one swap and the short
        // leg of the other.
        for leg in LEGS.map(|(leg, _)| leg) {
            assert!(!locks.contains(&lock(&other, leg).unwrap()), "{index}");
        }
    }
    let mut same = original.clone();
    same.short.lock_key = same.long.lock_key;
    let [long, short] = LEGS.map(|(leg, _)| lock(&same, leg).unwrap());
    assert_ne!(long, short);

    // With version 1, the entries of an agreement fit any with the same keys.
    let mut old = original;
    old.version = 1;
    let locks = LEGS.map(|(leg, _)| lock(&old, leg).unwrap());
    old.session[0] ^= 1;
    assert_eq!(LEGS.map(|(leg, _)| lock(&old, leg).unwrap()), locks);
}

/// The entry on the chain has to have the lock of the agreement, and the
/// pre-signature is for that key.
#[test]
fn an_entry_with_the_key_of_the_card_does_not_match() {
    let agreement = agreement();
    for (leg, role) in LEGS {
        let mut shown = entry(leg, LONG_ID);
        assert!(v1a::entry_matches(&agreement, leg, &LONG_ID, &shown));
        shown.point_lock = agreement.leg(leg).lock_key.to_vec();
        assert!(!v1a::entry_matches(&agreement, leg, &LONG_ID, &shown));

        let mut old = agreement.clone();
        old.version = 1;
        assert!(v1a::entry_matches(&old, leg, &LONG_ID, &shown));
        let secret = lock_secret(role);
        for (made, other) in [(&agreement, &old), (&old, &agreement)] {
            let pre = v1a::pre_sign(made, leg, &LONG_ID, &secret, &[7; 32]).unwrap();
            assert!(v1a::verify_pre_signature(made, leg, &LONG_ID, &pre));
            assert!(!v1a::verify_pre_signature(other, leg, &LONG_ID, &pre));
        }
        assert_eq!(
            v1a::pre_sign(
                &agreement,
                leg,
                &LONG_ID,
                &lock_secret(role.peer()),
                &[7; 32]
            ),
            Err(v1a::SignError::Key)
        );
    }
}
