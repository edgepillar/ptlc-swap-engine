use serde_json::Value;
use sha2::{Digest, Sha256};
use sha3::Sha3_256;

use super::*;
use crate::{
    funding::{Deposit, verify_receive, verify_send},
    payout::Asset,
    rpc::as_amount,
    tests::{fixed_hex, fixture, fixtures},
    view::patch::read_record,
};

#[test]
fn retained_native_create_write_matches_the_expected_entry_and_an_unbound_account_field() {
    let data = fixture(
        include_bytes!("../../../../fixtures/nom_long_create_native_patch_v1.json"),
        "4bbaea07151c564c06ce0b39d8e43912bc47485af0c2a26533f75d6e59e9ae1a",
    );
    let vector: Value =
        serde_json::from_slice(include_bytes!("../../../../fixtures/nom_exchange_v1.json"))
            .unwrap();
    let long = &vector["long"];
    let deposit = |leg: &Value| Deposit {
        funder: fixed_hex(&leg["funder"]),
        expires_at: leg["expires_at"].as_u64().unwrap(),
    };
    let asset = |leg: &Value| Asset {
        token: fixed_hex(&leg["token"]),
        amount: as_amount(leg["amount"].as_str().unwrap()).unwrap(),
    };
    let funding = Opening {
        context_root: [4; 32],
        short: deposit(&vector["short"]),
        long: deposit(long),
        minimum_gap_seconds: 900,
    };
    let assets = AssetOpening {
        context_digest: funding.context_digest(),
        short: asset(&vector["short"]),
        long: asset(long),
    };
    let mut terms = fixtures().terms;
    terms.agreement_digest = assets.agreement_digest();
    terms.long.entry_id = fixed_hex(&long["entry_id"]);
    assert_eq!(terms.long.entry_id, fixed_hex(&data["entry_id"]));
    let terms = PreparedTerms::new(&terms).unwrap();
    assert!(funding.is_bound_to(&terms, &assets));
    let wire = serde_json::to_vec(&long["create"]).unwrap();
    let (create, _) = verify_send(
        &wire,
        terms.chain_id,
        &terms.long,
        funding.long,
        assets.long,
    )
    .unwrap();

    let mut receive = long["create_receive"].clone();
    let check_receive = |receive: &Value| {
        verify_receive(
            &serde_json::to_vec(receive).unwrap(),
            terms.chain_id,
            create.hash,
        )
        .unwrap()
    };
    let received = check_receive(&receive);
    assert_eq!(received.0.hash, fixed_hex(&data["receive_hash"]));
    receive["changesHash"] = data["archive_changes_hash"].clone();
    assert_eq!(check_receive(&receive), received);
    receive["changesHash"] = Value::from("9".repeat(64));
    assert_eq!(check_receive(&receive), received);

    let raw: [u8; 384] = fixed_hex(&data["account_patch_hex"]);
    let archive_sha: Hash = Sha3_256::digest(raw).into();
    let patch_sha: Hash = Sha256::digest(raw).into();
    assert_eq!(archive_sha, fixed_hex(&data["archive_changes_hash"]));
    assert_eq!(patch_sha, fixed_hex(&data["patch_sha256"]));
    let mut key = [0; 34];
    key[..2].copy_from_slice(&[4, 1]);
    key[2..].copy_from_slice(&terms.long.entry_id);
    let mut bytes = raw.as_slice();
    let mut values = Vec::new();
    while !bytes.is_empty() {
        let (record, value) = read_record(&mut bytes).unwrap();
        if record == key.as_slice() {
            values.push(value);
        }
    }
    let canonical = long_value(&terms, &funding, &assets);
    assert_eq!(values, [Some(canonical.as_flattened())]);
}

#[test]
fn canonical_storage_write_matches_all_agreement_fields() {
    let mut terms = fixtures().terms;
    let mut funder = [0; 20];
    funder[19] = 9;
    let funding = Opening {
        context_root: [4; 32],
        short: Deposit {
            funder,
            expires_at: 1000,
        },
        long: Deposit {
            funder,
            expires_at: 0x1234,
        },
        minimum_gap_seconds: 900,
    };
    let asset = Asset {
        token: [59; 10],
        amount: [99; 32],
    };
    let assets = AssetOpening {
        context_digest: funding.context_digest(),
        short: asset,
        long: asset,
    };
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
    let momentum = MomentumId {
        height: 42,
        hash: [5; 32],
    };
    let canonical = long_value(&terms, &funding, &assets);
    let assess = |value: &[u8]| {
        match_long_change(
            KeyChange::Written { momentum, value },
            canonical.as_flattened(),
        )
    };
    assert_eq!(
        assess(&value),
        Ok(Observation::MatchedTerms {
            written_at: momentum
        })
    );
    for offset in [12, 54, 64, 127, 159, 191, 204, 255, 256, 0] {
        let mut changed = value;
        changed[offset] ^= 1;
        assert_eq!(
            assess(&changed),
            Err(Error::TermsMismatch),
            "offset {offset}"
        );
    }
    assert_eq!(assess(&value[..287]), Err(Error::TermsMismatch));
    assert_eq!(assess(&[]), Err(Error::TermsMismatch));
    let mut extended = value.to_vec();
    extended.push(0);
    assert_eq!(assess(&extended), Err(Error::TermsMismatch));
}

#[test]
fn distinguishes_reclaim_lock_types_and_preserves_observation_provenance() {
    let anchor = MomentumId {
        height: 40,
        hash: [3; 32],
    };
    let momentum = MomentumId {
        height: 41,
        hash: [4; 32],
    };
    let mut value = [0; 128];
    value[63] = 64;
    value[95] = 32;
    value[96..].fill(7);
    assert_eq!(reclaim_lock_value(&value), ReclaimLockState::Ed25519);
    value[31] = 1;
    assert_eq!(reclaim_lock_value(&value), ReclaimLockState::Bip340);

    let at_anchor = Some((anchor, ReclaimLockState::Ed25519));
    assert_eq!(
        reclaim_observation(KeyChange::Unobserved, None),
        ReclaimLockObservation::Unobserved
    );
    assert_eq!(
        reclaim_observation(KeyChange::Unobserved, at_anchor),
        ReclaimLockObservation::Anchor {
            momentum: anchor,
            state: ReclaimLockState::Ed25519
        }
    );
    assert_eq!(
        reclaim_observation(
            KeyChange::Written {
                momentum,
                value: &value
            },
            at_anchor
        ),
        ReclaimLockObservation::SignedPatch {
            momentum,
            state: ReclaimLockState::Bip340
        }
    );
    assert_eq!(
        reclaim_observation(KeyChange::Deleted { momentum }, at_anchor),
        ReclaimLockObservation::SignedPatch {
            momentum,
            state: ReclaimLockState::Absent
        }
    );

    for offset in [0, 31, 32, 63, 64, 95] {
        let mut changed = value;
        changed[offset] ^= 2;
        assert_eq!(
            reclaim_lock_value(&changed),
            ReclaimLockState::NonCanonicalValue,
            "offset {offset}"
        );
    }
    assert_eq!(
        reclaim_lock_value(&value[..127]),
        ReclaimLockState::NonCanonicalValue
    );
    assert_eq!(
        reclaim_lock_value(&[0; 160]),
        ReclaimLockState::NonCanonicalValue
    );
    assert_eq!(
        reclaim_observation(
            KeyChange::Written {
                momentum,
                value: b""
            },
            at_anchor
        ),
        ReclaimLockObservation::SignedPatch {
            momentum,
            state: ReclaimLockState::NonCanonicalValue
        }
    );
}
