use serde_json::Value;

use super::*;
use crate::{funding::Deposit, payout::Asset, tests::{fixed_hex, fixtures}};

#[test]
fn canonical_storage_write_matches_all_agreement_fields() {
    let mut terms = fixtures().terms;
    let mut funder = [0; 20];
    funder[19] = 9;
    let funding = Opening {
        context_root: [4; 32],
        short: Deposit { funder, expires_at: 1000 },
        long: Deposit { funder, expires_at: 0x1234 },
        minimum_gap_seconds: 900,
    };
    let asset = Asset { token: [59; 10], amount: [99; 32] };
    let assets = AssetOpening { context_digest: funding.context_digest(), short: asset, long: asset };
    terms.agreement_digest = assets.agreement_digest();
    let terms = PreparedTerms::new(&terms).unwrap();
    assert!(funding.is_bound_to(&terms, &assets));

    let value: [u8; 288] = fixed_hex(&Value::from(concat!(
        "0000000000000000000000000000000000000000000000000000000000000009",
        "000000000000000000000000000000000000000000003b3b3b3b3b3b3b3b3b3b",
        "6363636363636363636363636363636363636363636363636363636363636363",
        "0000000000000000000000000000000000000000000000000000000000001234",
        "0000000000000000000000000000000000000000000000000000000000000001",
        "00000000000000000000000000000000000000000000000000000000000000e0",
        "00000000000000000000000000a307fb31c7585b6ccb5dc3ddc844e22b14b7aa",
        "0000000000000000000000000000000000000000000000000000000000000020",
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    )));
    let momentum = MomentumId { height: 42, hash: [5; 32] };
    let assess = |value: &[u8]| match_long_change(KeyChange::Written { momentum, value }, &terms, &funding, &assets);
    assert_eq!(assess(&value), Ok(Observation::MatchedTerms { written_at: momentum }));
    for offset in [12, 54, 64, 127, 159, 191, 204, 255, 256, 0] {
        let mut changed = value;
        changed[offset] ^= 1;
        assert_eq!(assess(&changed), Err(Error::TermsMismatch), "offset {offset}");
    }
    assert_eq!(assess(&value[..287]), Err(Error::TermsMismatch));
    assert_eq!(assess(&[]), Err(Error::TermsMismatch));
    let mut extended = value.to_vec();
    extended.push(0);
    assert_eq!(assess(&extended), Err(Error::TermsMismatch));
}

#[test]
fn distinguishes_reclaim_lock_types_and_preserves_observation_provenance() {
    let anchor = MomentumId { height: 40, hash: [3; 32] };
    let momentum = MomentumId { height: 41, hash: [4; 32] };
    let mut value = [0; 128];
    value[63] = 64;
    value[95] = 32;
    value[96..].fill(7);
    assert_eq!(reclaim_lock_value(&value), ReclaimLockState::Ed25519);
    value[31] = 1;
    assert_eq!(reclaim_lock_value(&value), ReclaimLockState::Bip340);

    let at_anchor = Some((anchor, ReclaimLockState::Ed25519));
    assert_eq!(reclaim_observation(KeyChange::Unobserved, None), ReclaimLockObservation::Unobserved);
    assert_eq!(reclaim_observation(KeyChange::Unobserved, at_anchor),
        ReclaimLockObservation::Anchor { momentum: anchor, state: ReclaimLockState::Ed25519 });
    assert_eq!(reclaim_observation(KeyChange::Written { momentum, value: &value }, at_anchor),
        ReclaimLockObservation::SignedPatch { momentum, state: ReclaimLockState::Bip340 });
    assert_eq!(reclaim_observation(KeyChange::Deleted { momentum }, at_anchor),
        ReclaimLockObservation::SignedPatch { momentum, state: ReclaimLockState::Absent });

    for offset in [0, 31, 32, 63, 64, 95] {
        let mut changed = value;
        changed[offset] ^= 2;
        assert_eq!(reclaim_lock_value(&changed), ReclaimLockState::NonCanonicalValue, "offset {offset}");
    }
    assert_eq!(reclaim_lock_value(&value[..127]), ReclaimLockState::NonCanonicalValue);
    assert_eq!(reclaim_lock_value(&[0; 160]), ReclaimLockState::NonCanonicalValue);
    assert_eq!(reclaim_observation(KeyChange::Written { momentum, value: b"" }, at_anchor),
        ReclaimLockObservation::SignedPatch { momentum, state: ReclaimLockState::NonCanonicalValue });
}
