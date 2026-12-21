use super::{
    bitcoin_swap::{bitcoin_agreement, signet_agreement},
    *,
};
use crate::session::{
    agreement::BitcoinAgreement,
    expectation::{AtLeast, AtMost, Expectation, Mismatch},
};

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
        lock_at_most: u64::try_from(agreement.reclaim_from(LegId::Short) - NOW).unwrap(),
        answer_at_least: u64::try_from(E_LONG - E_SHORT).unwrap(),
        confirmations_at_least: 2,
    }
}

#[test]
fn bob_accepts_only_v1a_offers_within_his_limits() {
    let terms = Terms::V1a(agreement());
    assert_eq!(v1a_limits().check(&terms, NOW), Ok(()));
    let changed = |change: fn(&mut Expectation)| {
        let mut limits = v1a_limits();
        change(&mut limits);
        limits.check(&terms, NOW)
    };
    macro_rules! field {
        ($limits:ident, $name:ident) => {
            match $limits {
                Expectation::V1a { $name, .. } => $name,
                Expectation::V1b { .. } => unreachable!(),
            }
        };
    }
    assert_eq!(
        changed(|l| field!(l, receive).amount += 1),
        Err(Mismatch::Receive)
    );
    assert_eq!(
        changed(|l| field!(l, receive).token = QSR),
        Err(Mismatch::Receive)
    );
    assert_eq!(changed(|l| field!(l, pay).amount -= 1), Err(Mismatch::Pay));
    assert_eq!(changed(|l| field!(l, pay).token = ZNN), Err(Mismatch::Pay));
    assert_eq!(
        changed(|l| *field!(l, lock_at_most) -= 1),
        Err(Mismatch::Lock)
    );
    assert_eq!(
        changed(|l| *field!(l, answer_at_least) += 1),
        Err(Mismatch::Answer)
    );
    assert_eq!(
        changed(|l| *field!(l, confirmations_at_least) += 1),
        Err(Mismatch::Confirmations)
    );
    // Looser limits accept the same Offer.
    assert_eq!(
        changed(|l| {
            field!(l, receive).amount -= 1;
            field!(l, pay).amount += 1;
            *field!(l, lock_at_most) += 1;
            *field!(l, answer_at_least) -= 1;
            *field!(l, confirmations_at_least) -= 1;
        }),
        Ok(())
    );
    // The same limits refuse the Offer later, when the lock runs longer.
    assert_eq!(v1a_limits().check(&terms, NOW - 1), Err(Mismatch::Lock));
    // An Offer is taken only before Bob's own funding deadline, however
    // short the lock has become by then.
    let deadline = agreement().bob_fund_deadline();
    assert_eq!(v1a_limits().check(&terms, deadline - 1), Ok(()));
    assert_eq!(v1a_limits().check(&terms, deadline), Err(Mismatch::Late));
}

/// Alice's honest deadline is `E_short - confirm - skew`, but the contract
/// takes her Unlock until `E_short`. An Alice who inflates `confirm` and
/// `skew` must not shrink Bob's real answer window, nor delay his reclaim,
/// past his limits.
#[test]
fn inflated_margins_cannot_shrink_bob_s_window() {
    let honest = agreement();
    let limits = v1a_limits();
    let mut inflated = honest.clone();
    inflated.timing.skew = 5_000;
    inflated.timing.confirm = 5_000;
    inflated.timing.alice_window = 10_001;
    inflated.timing.bob_window = 5_001;
    // The answer window is unchanged, so only the later reclaim breaks a limit.
    assert_eq!(
        limits.check(&Terms::V1a(inflated.clone()), NOW),
        Err(Mismatch::Lock)
    );
    // An Offer that moves E_long closer to E_short is refused outright.
    let mut closer = honest;
    closer.long.expiry = E_SHORT + 1_000;
    assert_eq!(
        limits.check(&Terms::V1a(closer), NOW),
        Err(Mismatch::Answer)
    );
}

/// Limits that the v1b fixture meets exactly, at `now`.
fn v1b_limits(agreement: &BitcoinAgreement, now: i64) -> Expectation {
    Expectation::V1b {
        receive_sat: agreement.bitcoin.amount_sat - agreement.bitcoin.fee_sat,
        fee_sat_at_least: agreement.bitcoin.fee_sat,
        fee_sat_at_most: agreement.bitcoin.fee_sat,
        pay: AtMost {
            token: agreement.nom.token,
            amount: agreement.nom.amount,
        },
        lock_at_most: u64::try_from(agreement.reclaim_from() - now).unwrap(),
        answer_at_least: u64::try_from(agreement.earliest_refund() - agreement.nom.expiry).unwrap(),
        confirmations_at_least: agreement.confirmations,
        bitcoin_confirmations_at_least: agreement.bitcoin.confirmations,
    }
}

#[test]
fn bob_accepts_only_v1b_offers_within_his_limits() {
    let agreement = bitcoin_agreement();
    let now = agreement.nom.expiry - 900;
    let terms = Terms::V1b(agreement.clone());
    assert_eq!(v1b_limits(&agreement, now).check(&terms, now), Ok(()));
    let changed = |change: &dyn Fn(&mut Expectation)| {
        let mut limits = v1b_limits(&agreement, now);
        change(&mut limits);
        limits.check(&terms, now)
    };
    macro_rules! field {
        ($limits:ident, $name:ident) => {
            match $limits {
                Expectation::V1b { $name, .. } => $name,
                Expectation::V1a { .. } => unreachable!(),
            }
        };
    }
    assert_eq!(
        changed(&|l| *field!(l, receive_sat) += 1),
        Err(Mismatch::Receive)
    );
    assert_eq!(
        changed(&|l| *field!(l, fee_sat_at_least) += 1),
        Err(Mismatch::Fee)
    );
    assert_eq!(
        changed(&|l| *field!(l, fee_sat_at_most) -= 1),
        Err(Mismatch::Fee)
    );
    assert_eq!(changed(&|l| field!(l, pay).amount -= 1), Err(Mismatch::Pay));
    assert_eq!(changed(&|l| field!(l, pay).token = ZNN), Err(Mismatch::Pay));
    assert_eq!(
        changed(&|l| *field!(l, lock_at_most) -= 1),
        Err(Mismatch::Lock)
    );
    assert_eq!(
        changed(&|l| *field!(l, answer_at_least) += 1),
        Err(Mismatch::Answer)
    );
    assert_eq!(
        changed(&|l| *field!(l, confirmations_at_least) += 1),
        Err(Mismatch::Confirmations)
    );
    assert_eq!(
        changed(&|l| *field!(l, bitcoin_confirmations_at_least) += 1),
        Err(Mismatch::BitcoinConfirmations)
    );
    // Limits for one profile refuse an Offer for the other.
    assert_eq!(
        v1b_limits(&agreement, now).check(&Terms::V1a(super::agreement()), now),
        Err(Mismatch::Profile)
    );
    assert_eq!(v1a_limits().check(&terms, now), Err(Mismatch::Profile));
    let deadline = agreement.bob_fund_deadline();
    let limits = v1b_limits(&agreement, now);
    assert_eq!(limits.check(&terms, deadline - 1), Ok(()));
    assert_eq!(limits.check(&terms, deadline), Err(Mismatch::Late));
}

/// Bob's limit is the time he has at worst: up to the refund locktime on
/// regtest, and two hours less on signet, whose clock may run that far ahead.
#[test]
fn bob_s_answer_time_leaves_out_signet_s_clock_lead() {
    for (agreement, answer) in [(bitcoin_agreement(), 3_600), (signet_agreement(), 3_600)] {
        let now = agreement.nom.expiry - 900;
        let mut limits = v1b_limits(&agreement, now);
        let mut check = |least| {
            if let Expectation::V1b {
                answer_at_least, ..
            } = &mut limits
            {
                *answer_at_least = least;
            }
            limits.check(&Terms::V1b(agreement.clone()), now)
        };
        assert_eq!(check(answer), Ok(()));
        assert_eq!(check(answer + 1), Err(Mismatch::Answer));
    }
}

/// Bob receives the output less the fee. An Alice who keeps the gross
/// amount but raises the fee would hand the difference to miners.
#[test]
fn a_fee_that_burns_bob_s_output_is_refused() {
    let honest = bitcoin_agreement();
    let now = honest.nom.expiry - 900;
    let mut limits = v1b_limits(&honest, now);
    if let Expectation::V1b {
        fee_sat_at_most, ..
    } = &mut limits
    {
        *fee_sat_at_most = 10_000;
    }
    let mut burning = honest.clone();
    burning.bitcoin.fee_sat = burning.bitcoin.amount_sat - 330;
    assert_eq!(
        limits.check(&Terms::V1b(burning.clone()), now),
        Err(Mismatch::Fee)
    );
    // Within the fee range, the net amount still decides.
    burning.bitcoin.fee_sat = honest.bitcoin.fee_sat + 1;
    assert_eq!(
        limits.check(&Terms::V1b(burning), now),
        Err(Mismatch::Receive)
    );
}

#[test]
fn limits_read_from_strict_json() {
    let text = r#"{"profile": "v1a",
        "receive": {"token": "14e66318c6318c6318c6", "amount": "150000000"},
        "pay": {"token": "04066318c6318c6318c6", "amount": "2000000000"},
        "lock_at_most": 10030, "answer_at_least": 50000, "confirmations_at_least": 2}"#;
    let limits: Expectation = serde_json::from_str(text).unwrap();
    assert_eq!(limits, v1a_limits());
    let unknown = text.replace("\"lock_at_most\"", "\"extra\": 1, \"lock_at_most\"");
    assert!(serde_json::from_str::<Expectation>(&unknown).is_err());
    let missing = text.replace(", \"confirmations_at_least\": 2", "");
    assert!(serde_json::from_str::<Expectation>(&missing).is_err());
    let v1b = r#"{"profile": "v1b", "receive_sat": 99000,
        "fee_sat_at_least": 500, "fee_sat_at_most": 2000,
        "pay": {"token": "04066318c6318c6318c6", "amount": "5000000000"},
        "lock_at_most": 930, "answer_at_least": 3600,
        "confirmations_at_least": 1, "bitcoin_confirmations_at_least": 2}"#;
    assert!(matches!(
        serde_json::from_str::<Expectation>(v1b),
        Ok(Expectation::V1b {
            receive_sat: 99_000,
            ..
        })
    ));
}
