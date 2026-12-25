//! What a rogue Alice writes into her Offer, and whether Bob takes it.
//!
//! Bob has written his limits before the Offer comes. Within these, she
//! chooses what suits her: margins that leave no margin, an expiry that comes
//! soon, as little time to answer as he allows. What his limits do not name
//! must not cost him anything, whatever she writes there.

use super::{
    v1a::{CONFIRM, SKEW},
    *,
};
use crate::session::{
    agreement::{Agreement, BitcoinAgreement, BitcoinTiming, MOMENTUM, Timing},
    expectation::{AtLeast, AtMost, Expectation},
};

const HOUR: i64 = 3_600;

/// The least time in which Bob gets his answer into a momentum, or into a
/// block, whatever goes wrong in this world.
const ANSWER: i64 = CONFIRM + SKEW + 60;
const BITCOIN_ANSWER: i64 = CONFIRM + 3 * HOUR;

/// What Bob writes down when he expects `asked`.
fn limits(asked: &Terms) -> Expectation {
    match asked {
        Terms::V1a(asked) => Expectation::V1a {
            receive: AtLeast {
                token: asked.long.token,
                amount: asked.long.amount,
            },
            pay: AtMost {
                token: asked.short.token,
                amount: asked.short.amount,
            },
            lock_at_most: HOUR as u64,
            answer_at_least: ANSWER as u64,
            confirmations_at_least: asked.confirmations,
        },
        Terms::V1b(asked) => Expectation::V1b {
            receive_sat: asked.bitcoin.amount_sat - asked.bitcoin.fee_sat,
            fee_sat_at_least: asked.bitcoin.fee_sat,
            fee_sat_at_most: asked.bitcoin.fee_sat,
            pay: AtMost {
                token: asked.nom.token,
                amount: asked.nom.amount,
            },
            lock_at_most: 4 * HOUR as u64,
            answer_at_least: BITCOIN_ANSWER as u64,
            confirmations_at_least: asked.confirmations,
            bitcoin_confirmations_at_least: asked.bitcoin.confirmations,
        },
    }
}

/// Mostly the first of these, or a number up to `most`, or one that no rule
/// allows.
fn little(rng: &mut Rng, least: i64, most: i64) -> i64 {
    match rng.range(0, 9) {
        0..=5 => least,
        6..=8 => rng.range(least, most),
        _ => least - 1,
    }
}

/// `confirmations`, `confirm`, `skew`, `alice_window` and Bob's window.
fn margins(rng: &mut Rng, confirmations: u64) -> (u64, [i64; 4]) {
    let confirmations = match rng.range(0, 9) {
        0..=6 => confirmations,
        7 => confirmations + rng.range(1, 4) as u64,
        // So many that hours pass until anything is final.
        8 => confirmations + rng.range(10, 90) as u64,
        _ => rng.range(1, confirmations as i64) as u64,
    };
    let least = MOMENTUM as i64 * confirmations as i64;
    let confirm = little(rng, least, least.max(600) + 300);
    let skew = little(rng, 0, 1_500).max(0);
    let alice = little(rng, confirm + skew + 1, confirm + skew + 900);
    let answers = little(rng, skew + 1, skew + 900);
    (confirmations, [confirm, skew, alice, answers])
}

fn twist(rng: &mut Rng, agreement: &mut Agreement) {
    let (confirmations, [confirm, skew, alice, bob]) = margins(rng, agreement.confirmations);
    agreement.confirmations = confirmations;
    agreement.timing = Timing {
        confirm: confirm as u64,
        skew: skew as u64,
        alice_window: alice as u64,
        bob_window: bob as u64,
    };
    let short = START + confirm + alice + rng.range(1, 1_500);
    // She would like it best if he had no time at all.
    let answer = match rng.one_in(2) {
        true => confirm + bob,
        // Her own entry can expire many hours later: that is no concern of his.
        false if rng.one_in(4) => rng.range(3 * HOUR, 9 * HOUR),
        false => little(rng, ANSWER, 2 * HOUR),
    };
    (agreement.short.expiry, agreement.long.expiry) = (short, short + answer);
    match rng.range(0, 19) {
        0 => agreement.long.amount -= 1,
        1 => agreement.long.amount += 1,
        2 => agreement.short.amount += 1,
        3 => agreement.short.amount -= 1,
        _ => {}
    }
}

fn twist_bitcoin(rng: &mut Rng, agreement: &mut BitcoinAgreement) {
    let (confirmations, [confirm, skew, alice, bob]) = margins(rng, agreement.confirmations);
    agreement.confirmations = confirmations;
    agreement.timing = BitcoinTiming {
        confirm: confirm as u64,
        skew: skew as u64,
        alice_window: alice as u64,
        btc_confirm: rng.range(1, HOUR) as u64,
        btc_window: bob as u64,
    };
    let expiry = START + confirm + alice + rng.range(1_200, 3 * HOUR);
    let answer = match rng.one_in(2) {
        true => confirm + bob,
        false => little(rng, BITCOIN_ANSWER, 6 * HOUR),
    };
    agreement.nom.expiry = expiry;
    let lead = agreement.bitcoin.network.median_time_lead();
    agreement.bitcoin.locktime = (expiry + answer + lead) as u32;
    match rng.range(0, 19) {
        0 => agreement.bitcoin.amount_sat -= 1,
        1 => agreement.bitcoin.fee_sat += 1,
        2 => agreement.nom.amount += 1,
        3 => agreement.nom.amount -= 1,
        4 => agreement.bitcoin.confirmations -= 1,
        5..=6 => agreement.bitcoin.confirmations += rng.range(1, 6) as u32,
        _ => {}
    }
}

/// Alice offers something else than `asked` until Bob takes it, or she has
/// tried enough. Returns the terms of the swap, and why he refused others.
pub(super) fn haggle(rng: &mut Rng, asked: &Terms) -> (Terms, Vec<String>) {
    let limits = limits(asked);
    assert_eq!(limits.check(asked, START), Ok(()));
    let mut refused = Vec::new();
    for _ in 0..20 {
        let mut offered = asked.clone();
        match &mut offered {
            Terms::V1a(agreement) => twist(rng, agreement),
            Terms::V1b(agreement) => twist_bitcoin(rng, agreement),
        }
        // As `accept` does.
        if let Err(broken) = offered.validate_new() {
            refused.push(format!("Bob refused an Offer: {broken:?}"));
        } else if let Err(mismatch) = limits.check(&offered, START) {
            refused.push(format!("Bob refused an Offer: {mismatch:?}"));
        } else {
            return (offered, refused);
        }
    }
    (asked.clone(), refused)
}
