//! What Bob agrees to before he accepts an Offer.
//!
//! Alice writes the agreement, so on its own it would let her choose what
//! Bob pays, what he receives, how long his funds stay locked and how little
//! time he has to answer her Unlock. Bob therefore states his limits first,
//! and `accept` refuses an Offer outside them. The runtime still checks the
//! chain identifier, the genesis and the keys when the session runs.

use serde::Deserialize;

use super::{
    LegId,
    agreement::{Agreement, BitcoinAgreement, Terms},
    wire::{decimal, hex},
};
use crate::nom::TokenStandard;

/// A token and the least amount of it, in base units.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AtLeast {
    #[serde(with = "hex")]
    pub token: TokenStandard,
    #[serde(with = "decimal")]
    pub amount: u128,
}

/// A token and the most of it, in base units.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AtMost {
    #[serde(with = "hex")]
    pub token: TokenStandard,
    #[serde(with = "decimal")]
    pub amount: u128,
}

/// Bob's limits for one profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize)]
#[serde(tag = "profile", deny_unknown_fields)]
pub enum Expectation {
    #[serde(rename = "v1a")]
    V1a {
        /// The long leg, which Bob receives.
        receive: AtLeast,
        /// The short leg, which Bob funds.
        pay: AtMost,
        /// The short leg must expire within this many seconds of `accept`:
        /// the longest Bob's funds stay locked if Alice never unlocks.
        lock_at_most: u64,
        /// Seconds from Alice's last possible Unlock to the long expiry:
        /// the least time Bob may have to unlock the long leg.
        answer_at_least: u64,
    },
    #[serde(rename = "v1b")]
    V1b {
        /// The Bitcoin output, which Bob receives, in satoshis.
        receive_sat: u64,
        /// The NoM entry, which Bob funds.
        pay: AtMost,
        /// The NoM entry must expire within this many seconds of `accept`.
        lock_at_most: u64,
        /// Seconds from Alice's last possible NoM Unlock to the refund
        /// locktime `L`: the least time Bob may have to get his claim
        /// confirmed.
        answer_at_least: u64,
        /// The least depth of Alice's funding before Bob funds.
        bitcoin_confirmations_at_least: u32,
    },
}

/// The first way an Offer falls outside Bob's limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mismatch {
    /// The Offer is for the other profile.
    Profile,
    /// Bob would receive another token, or less of it.
    Receive,
    /// Bob would pay another token, or more of it.
    Pay,
    /// Bob's funds could stay locked for longer.
    Lock,
    /// Bob could have less time to answer Alice's Unlock.
    Answer,
    /// Alice's Bitcoin funding would need fewer confirmations.
    Confirmations,
}

impl std::fmt::Display for Mismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Profile => "the Offer is for the other profile",
            Self::Receive => "Bob would receive another token, or less than his limit",
            Self::Pay => "Bob would pay another token, or more than his limit",
            Self::Lock => "Bob's funds could stay locked for longer than his limit",
            Self::Answer => "Bob could have less time than his limit to answer Alice's Unlock",
            Self::Confirmations => {
                "Alice's Bitcoin funding would need fewer confirmations than his limit"
            }
        })
    }
}

fn within(seconds: u64, from: i64, until: i64) -> bool {
    i64::try_from(seconds).is_ok_and(|seconds| until.saturating_sub(from) <= seconds)
}

fn at_least(seconds: u64, from: i64, until: i64) -> bool {
    i64::try_from(seconds).is_ok_and(|seconds| until.saturating_sub(from) >= seconds)
}

impl Expectation {
    /// Whether the Offer's `terms` keep within these limits at time `now`.
    pub fn check(&self, terms: &Terms, now: i64) -> Result<(), Mismatch> {
        match (self, terms) {
            (
                Self::V1a {
                    receive,
                    pay,
                    lock_at_most,
                    answer_at_least,
                },
                Terms::V1a(agreement),
            ) => check_v1a(
                agreement,
                now,
                receive,
                pay,
                *lock_at_most,
                *answer_at_least,
            ),
            (
                Self::V1b {
                    receive_sat,
                    pay,
                    lock_at_most,
                    answer_at_least,
                    bitcoin_confirmations_at_least,
                },
                Terms::V1b(agreement),
            ) => {
                check_v1b(
                    agreement,
                    now,
                    *receive_sat,
                    pay,
                    *lock_at_most,
                    *answer_at_least,
                )?;
                if agreement.bitcoin.confirmations < *bitcoin_confirmations_at_least {
                    return Err(Mismatch::Confirmations);
                }
                Ok(())
            }
            _ => Err(Mismatch::Profile),
        }
    }
}

fn check_v1a(
    agreement: &Agreement,
    now: i64,
    receive: &AtLeast,
    pay: &AtMost,
    lock_at_most: u64,
    answer_at_least: u64,
) -> Result<(), Mismatch> {
    let long = agreement.leg(LegId::Long);
    let short = agreement.leg(LegId::Short);
    if long.token != receive.token || long.amount < receive.amount {
        return Err(Mismatch::Receive);
    }
    if short.token != pay.token || short.amount > pay.amount {
        return Err(Mismatch::Pay);
    }
    if !within(lock_at_most, now, short.expiry) {
        return Err(Mismatch::Lock);
    }
    if !at_least(
        answer_at_least,
        agreement.alice_unlock_deadline(),
        long.expiry,
    ) {
        return Err(Mismatch::Answer);
    }
    Ok(())
}

fn check_v1b(
    agreement: &BitcoinAgreement,
    now: i64,
    receive_sat: u64,
    pay: &AtMost,
    lock_at_most: u64,
    answer_at_least: u64,
) -> Result<(), Mismatch> {
    if agreement.bitcoin.amount_sat < receive_sat {
        return Err(Mismatch::Receive);
    }
    if agreement.nom.token != pay.token || agreement.nom.amount > pay.amount {
        return Err(Mismatch::Pay);
    }
    if !within(lock_at_most, now, agreement.nom.expiry) {
        return Err(Mismatch::Lock);
    }
    if !at_least(
        answer_at_least,
        agreement.alice_unlock_deadline(),
        i64::from(agreement.bitcoin.locktime),
    ) {
        return Err(Mismatch::Answer);
    }
    Ok(())
}
