use super::{bitcoin_swap::bitcoin_agreement, *};
use crate::session::expectation::{AtLeast, AtMost, Expectation, Mismatch};

const NOW: i64 = 40_000;

/// Limits that the fixture agreement meets exactly.
fn v1a_limits() -> Expectation {
    let agreement = agreement();
    Expectation::V1a {
        receive: AtLeast {
            token: ZNN,
            amount: 150_000_000,
        },
        pay: AtMost {
            token: QSR,
            amount: 2_000_000_000,
        },
        lock_at_most: u64::try_from(E_SHORT - NOW).unwrap(),
        answer_at_least: u64::try_from(E_LONG - agreement.alice_unlock_deadline()).unwrap(),
    }
}

#[test]
fn bob_accepts_only_v1a_offers_within_his_limits() {
    let terms = Terms::V1a(agreement());
    assert_eq!(v1a_limits().check(&terms, NOW), Ok(()));
    let Expectation::V1a {
        receive,
        pay,
        lock_at_most,
        answer_at_least,
    } = v1a_limits()
    else {
        unreachable!()
    };
    let changed = |change: fn(&mut AtLeast, &mut AtMost, &mut u64, &mut u64)| {
        let (mut receive, mut pay, mut lock, mut answer) =
            (receive, pay, lock_at_most, answer_at_least);
        change(&mut receive, &mut pay, &mut lock, &mut answer);
        Expectation::V1a {
            receive,
            pay,
            lock_at_most: lock,
            answer_at_least: answer,
        }
        .check(&terms, NOW)
    };
    assert_eq!(changed(|r, _, _, _| r.amount += 1), Err(Mismatch::Receive));
    assert_eq!(changed(|r, _, _, _| r.token = QSR), Err(Mismatch::Receive));
    assert_eq!(changed(|_, p, _, _| p.amount -= 1), Err(Mismatch::Pay));
    assert_eq!(changed(|_, p, _, _| p.token = ZNN), Err(Mismatch::Pay));
    assert_eq!(changed(|_, _, l, _| *l -= 1), Err(Mismatch::Lock));
    assert_eq!(changed(|_, _, _, a| *a += 1), Err(Mismatch::Answer));
    // Looser limits accept the same Offer.
    assert_eq!(
        changed(|r, p, l, a| {
            r.amount -= 1;
            p.amount += 1;
            *l += 1;
            *a -= 1;
        }),
        Ok(())
    );
    // The same limits refuse the Offer later, when the lock runs longer.
    assert_eq!(v1a_limits().check(&terms, NOW - 1), Err(Mismatch::Lock));
}

#[test]
fn bob_accepts_only_v1b_offers_within_his_limits() {
    let agreement = bitcoin_agreement();
    let limits = |receive_sat, pay, lock_at_most, answer_at_least, depth| Expectation::V1b {
        receive_sat,
        pay,
        lock_at_most,
        answer_at_least,
        bitcoin_confirmations_at_least: depth,
    };
    let now = agreement.nom.expiry - 900;
    let pay = AtMost {
        token: agreement.nom.token,
        amount: agreement.nom.amount,
    };
    let answer =
        u64::try_from(i64::from(agreement.bitcoin.locktime) - agreement.alice_unlock_deadline())
            .unwrap();
    let sat = agreement.bitcoin.amount_sat;
    let depth = agreement.bitcoin.confirmations;
    let terms = Terms::V1b(agreement.clone());
    assert_eq!(
        limits(sat, pay, 900, answer, depth).check(&terms, now),
        Ok(())
    );
    assert_eq!(
        limits(sat + 1, pay, 900, answer, depth).check(&terms, now),
        Err(Mismatch::Receive)
    );
    let less = AtMost {
        amount: pay.amount - 1,
        ..pay
    };
    assert_eq!(
        limits(sat, less, 900, answer, depth).check(&terms, now),
        Err(Mismatch::Pay)
    );
    assert_eq!(
        limits(sat, pay, 899, answer, depth).check(&terms, now),
        Err(Mismatch::Lock)
    );
    assert_eq!(
        limits(sat, pay, 900, answer + 1, depth).check(&terms, now),
        Err(Mismatch::Answer)
    );
    assert_eq!(
        limits(sat, pay, 900, answer, depth + 1).check(&terms, now),
        Err(Mismatch::Confirmations)
    );
    // Limits for one profile refuse an Offer for the other.
    assert_eq!(
        limits(sat, pay, 900, answer, depth).check(&Terms::V1a(super::agreement()), now),
        Err(Mismatch::Profile)
    );
    assert_eq!(v1a_limits().check(&terms, now), Err(Mismatch::Profile));
}

#[test]
fn limits_read_from_strict_json() {
    let text = r#"{"profile": "v1a",
        "receive": {"token": "14e66318c6318c6318c6", "amount": "150000000"},
        "pay": {"token": "04066318c6318c6318c6", "amount": "2000000000"},
        "lock_at_most": 10000, "answer_at_least": 50090}"#;
    let limits: Expectation = serde_json::from_str(text).unwrap();
    assert_eq!(limits, v1a_limits());
    let unknown = text.replace("\"lock_at_most\"", "\"extra\": 1, \"lock_at_most\"");
    assert!(serde_json::from_str::<Expectation>(&unknown).is_err());
    let v1b = r#"{"profile": "v1b", "receive_sat": 100000,
        "pay": {"token": "04066318c6318c6318c6", "amount": "5000000000"},
        "lock_at_most": 900, "answer_at_least": 3000, "bitcoin_confirmations_at_least": 2}"#;
    assert!(matches!(
        serde_json::from_str::<Expectation>(v1b),
        Ok(Expectation::V1b {
            receive_sat: 100_000,
            ..
        })
    ));
}
