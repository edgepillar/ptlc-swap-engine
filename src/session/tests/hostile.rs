//! Terms from a hostile Alice, with any number in any of their fields.
//!
//! She signs whatever she likes. No number of hers may stop Bob's program, and
//! what his engine takes keeps to his limits and leaves every step its time. A
//! debug build also stops at a sum that would wrap.

use serde_json::{Value, json};

use super::{
    bitcoin_swap::{bitcoin_agreement, signet_agreement},
    *,
};
use crate::session::{
    Action, Event, Session,
    agreement::BitcoinAgreement,
    expectation::{AtLeast, AtMost, Expectation},
    journal::SessionView,
    status::report,
};

const YEAR: i64 = 365 * 24 * 60 * 60;

/// How many random Offers a test reads.
fn runs() -> u64 {
    let runs = std::env::var("PTLC_TERMS_RUNS").ok();
    runs.and_then(|runs| runs.parse().ok()).unwrap_or(3_000)
}

fn pick<T: Copy>(rng: &mut Rng, of: &[T]) -> T {
    of[(rng.next() % of.len() as u64) as usize]
}

/// Where the numbers in `value` are. An amount is a number in a string.
fn numbers(value: &Value, at: String, found: &mut Vec<String>) {
    match value {
        Value::Number(_) => found.push(at),
        Value::String(_) if at.ends_with("/amount") => found.push(at),
        Value::Object(fields) => {
            for (name, field) in fields {
                numbers(field, format!("{at}/{name}"), found);
            }
        }
        _ => {}
    }
}

/// A number that was spoilt before may be none of an integer type.
fn number(value: &Value) -> i128 {
    let text = value.as_str().map_or(value.to_string(), str::to_owned);
    text.parse().unwrap_or(i128::MAX)
}

/// Put another number in the place of one: a little more or less, that of
/// another field, or one at the edge of what a type or a rule holds.
fn spoil(terms: &mut Value, rng: &mut Rng) {
    let mut places = Vec::new();
    numbers(terms, String::new(), &mut places);
    let place = &places[(rng.next() % places.len() as u64) as usize];
    let old = number(terms.pointer(place).unwrap());
    let other = &places[(rng.next() % places.len() as u64) as usize];
    let new = match rng.range(0, 5) {
        0 => old.saturating_add(pick(rng, &[-1, 1])),
        1 => old.saturating_add(rng.range(-600, 600).into()),
        2 => old.saturating_add(rng.range(-YEAR, YEAR).into()),
        3 => number(terms.pointer(other).unwrap()),
        _ => {
            let power = pick(rng, &[16, 31, 32, 40, 53, 63, 64]);
            let edges = [0, YEAR.into(), 1 << power, i128::MAX];
            pick(rng, &edges).saturating_add(rng.range(-1, 1).into())
        }
    };
    let field = terms.pointer_mut(place).unwrap();
    *field = match field {
        Value::String(_) => json!(new.to_string()),
        _ => match (u64::try_from(new), i64::try_from(new)) {
            (Ok(new), _) => json!(new),
            (_, Ok(new)) => json!(new),
            _ => json!(new as f64),
        },
    };
}

/// Every step has its time, and a refund leaves the peer room to answer.
fn keeps_the_order(terms: &Terms) {
    let confirm = i64::try_from(terms.confirm()).unwrap();
    assert!(confirm >= 10 * i64::try_from(terms.confirmations()).unwrap());
    let (deadlines, answer, skew) = match terms {
        Terms::V1a(agreement) => (
            vec![
                agreement.alice_fund_deadline(),
                agreement.bob_fund_deadline(),
                agreement.alice_unlock_deadline(),
                agreement.short.expiry,
                agreement.long.expiry,
            ],
            agreement.long.expiry - agreement.short.expiry,
            agreement.timing.skew,
        ),
        Terms::V1b(agreement) => (
            vec![
                agreement.alice_fund_deadline(),
                agreement.bob_fund_deadline(),
                agreement.alice_unlock_deadline(),
                agreement.nom.expiry,
                agreement.earliest_refund(),
            ],
            agreement.earliest_refund() - agreement.nom.expiry,
            agreement.timing.skew,
        ),
    };
    assert!(deadlines.is_sorted_by(|a, b| a < b), "{deadlines:?}");
    let skew = i64::try_from(skew).unwrap();
    // The peer's last Unlock can be confirmed right before the first expiry.
    assert!(answer > confirm + skew, "{answer}");
    let (back, anyway) = match terms {
        Terms::V1a(agreement) => (
            agreement.reclaim_from(LegId::Short),
            agreement.bob_reclaims_anyway_from(),
        ),
        Terms::V1b(agreement) => (
            agreement.reclaim_from(),
            agreement.bob_reclaims_anyway_from(),
        ),
    };
    assert_eq!(back, deadlines[3] + skew);
    assert_eq!(anyway, back + confirm);
    assert!(anyway < deadlines[4]);
}

/// Both parties' sessions, and what `status` says of them, at any time.
fn runs_at_any_time(terms: &Terms, rng: &mut Rng) {
    let (first, last) = match terms {
        Terms::V1a(agreement) => (agreement.short.expiry, agreement.long.expiry),
        Terms::V1b(agreement) => (agreement.nom.expiry, agreement.earliest_refund()),
    };
    for role in [Role::Alice, Role::Bob] {
        let mut session = Session::new(role, terms.clone()).unwrap();
        for at in [0, first - YEAR, first, last, i64::MAX] {
            let at = at.saturating_add(rng.range(-3, 3));
            session.apply(&Event::Tick, at).unwrap();
            let view = SessionView {
                session: session.clone(),
                prepared_sends: Vec::new(),
                held: false,
            };
            assert!(!report(&view, at).is_empty());
            // It has not even said a word yet, so it funds nothing.
            let mut actions = session.actions().into_iter();
            assert!(!actions.any(|action| matches!(action, Action::Publish(_))));
        }
    }
}

fn some_limits(terms: &Terms, now: i64, rng: &mut Rng) -> Expectation {
    let mut wide = |exact: i64| {
        let exact = u64::try_from(exact).unwrap();
        exact + pick(rng, &[0, 0, 500, 1 << 20, u64::MAX - exact])
    };
    let least = |exact: i64| u64::try_from(exact).unwrap() / 2;
    match terms {
        Terms::V1a(agreement) => Expectation::V1a {
            receive: AtLeast {
                token: agreement.long.token,
                amount: agreement.long.amount,
            },
            pay: AtMost {
                token: agreement.short.token,
                amount: agreement.short.amount,
            },
            lock_at_most: wide(agreement.reclaim_from(LegId::Short) - now),
            answer_at_least: least(agreement.long.expiry - agreement.short.expiry),
            confirmations_at_least: 1,
        },
        Terms::V1b(agreement) => Expectation::V1b {
            receive_sat: agreement.bitcoin.amount_sat - agreement.bitcoin.fee_sat,
            fee_sat_at_least: 1,
            fee_sat_at_most: 2 * agreement.bitcoin.fee_sat,
            pay: AtMost {
                token: agreement.nom.token,
                amount: agreement.nom.amount,
            },
            lock_at_most: wide(agreement.reclaim_from() - now),
            answer_at_least: least(agreement.earliest_refund() - agreement.nom.expiry),
            confirmations_at_least: 1,
            bitcoin_confirmations_at_least: 1,
        },
    }
}

/// Bob's limits against the numbers as she wrote them.
fn keeps_to_the_limits(limits: &Expectation, terms: &Value, now: i64) {
    let of = |place: &str| number(terms.pointer(place).unwrap());
    let (now, skew) = (i128::from(now), of("/timing/skew"));
    let (confirm, window) = (of("/timing/confirm"), of("/timing/alice_window"));
    let (end, lock, answer, least) = match limits {
        Expectation::V1a {
            receive,
            pay,
            lock_at_most,
            answer_at_least,
            confirmations_at_least,
        } => {
            assert!(of("/long/amount") >= receive.amount.try_into().unwrap());
            assert!(of("/short/amount") <= pay.amount.try_into().unwrap());
            let end = of("/short/expiry");
            assert!(of("/long/expiry") - end >= i128::from(*answer_at_least));
            (end, *lock_at_most, *answer_at_least, confirmations_at_least)
        }
        Expectation::V1b {
            receive_sat,
            fee_sat_at_least,
            fee_sat_at_most,
            pay,
            lock_at_most,
            answer_at_least,
            confirmations_at_least,
            bitcoin_confirmations_at_least,
        } => {
            let fee = of("/bitcoin/fee_sat");
            assert!(of("/bitcoin/amount_sat") - fee >= i128::from(*receive_sat));
            assert!((i128::from(*fee_sat_at_least)..=i128::from(*fee_sat_at_most)).contains(&fee));
            assert!(of("/nom/amount") <= pay.amount.try_into().unwrap());
            let depth = i128::from(*bitcoin_confirmations_at_least);
            assert!(of("/bitcoin/confirmations") >= depth);
            let end = of("/nom/expiry");
            let lead = match terms["bitcoin"]["network"].as_str() {
                Some("signet") => 7_200,
                _ => 0,
            };
            let refund = of("/bitcoin/locktime") - lead;
            assert!(refund - end >= i128::from(*answer_at_least));
            (end, *lock_at_most, *answer_at_least, confirmations_at_least)
        }
    };
    assert!(answer > 0);
    assert!(end + skew - now <= i128::from(lock));
    assert!(end - confirm - window > now);
    assert!(of("/confirmations") >= i128::from(*least));
}

#[test]
fn no_number_in_an_offer_stops_bob_or_passes_his_limits() {
    // In CI each kind of end comes hundreds of times.
    let (mut unread, mut broken, mut refused, mut taken) = (0, 0, 0, 0);
    let agreements: [fn() -> Terms; 3] = [
        || Terms::V1a(agreement()),
        || Terms::V1b(bitcoin_agreement()),
        || Terms::V1b(signet_agreement()),
    ];
    for seed in 1..=runs() {
        let mut rng = Rng::new(seed);
        let honest = agreements[(seed % 3) as usize]();
        let until = match &honest {
            Terms::V1a(agreement) => agreement.bob_fund_deadline(),
            Terms::V1b(agreement) => BitcoinAgreement::bob_fund_deadline(agreement),
        };
        let now = until - rng.range(1, 3_000);
        let limits = some_limits(&honest, now, &mut rng);
        let mut offered = serde_json::to_value(&honest).unwrap();
        for _ in 0..rng.range(1, 3) {
            spoil(&mut offered, &mut rng);
        }
        let Ok(terms) = serde_json::from_value::<Terms>(offered.clone()) else {
            unread += 1;
            continue;
        };
        assert_eq!(serde_json::to_value(&terms).unwrap(), offered);
        // The envelope's signature covers these.
        assert_eq!(terms.canonical().len(), honest.canonical().len());
        if terms.validate_new().is_err() {
            broken += 1;
            continue;
        }
        keeps_the_order(&terms);
        runs_at_any_time(&terms, &mut rng);
        if limits.check(&terms, now).is_err() {
            refused += 1;
            continue;
        }
        keeps_to_the_limits(&limits, &offered, now);
        taken += 1;
    }
    let ends = [unread, broken, refused, taken];
    let least = runs() / 100;
    assert!(ends.iter().all(|end| *end > least), "{ends:?}");
}
