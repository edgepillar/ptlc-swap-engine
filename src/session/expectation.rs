//! What Bob agrees to before he accepts an Offer.
//!
//! Alice writes the agreement. On its own, the agreement would let her
//! choose what Bob pays and receives, how long his funds stay locked and how
//! little time he has to answer her Unlock. Bob therefore states his limits
//! first, and `accept` refuses an Offer outside them. The runtime still
//! checks the chain identifier, the genesis and the keys when the session
//! runs.
//!
//! Every limit is measured against what the chain allows, not against what
//! an honest Alice's engine would do:
//! - The contract accepts Alice's Unlock until the momentum before the short
//!   expiry (v1a) or the NoM expiry (v1b), whatever her own deadline says.
//! - Bob can reclaim only once `skew` has passed after an expiry.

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
        /// The longest Bob's funds may stay locked if Alice never unlocks:
        /// seconds from `accept` until Bob may reclaim the short leg, at
        /// `E_short + skew`.
        lock_at_most: u64,
        /// The least time Bob may have to unlock the long leg after Alice's
        /// last possible Unlock, in seconds from `E_short` to `E_long`.
        answer_at_least: u64,
        /// The least NoM confirmations the agreement requires.
        confirmations_at_least: u64,
    },
    #[serde(rename = "v1b")]
    V1b {
        /// The satoshis Bob's claim pays him: the output less the fee.
        receive_sat: u64,
        /// The claim fee, which Bob pays from the output. The least keeps
        /// the claim relayable; the most limits what goes to miners. The
        /// runtime broadcasts the claim without the RPC's fee-rate ceiling,
        /// so a high fee in this range is not refused for its rate.
        fee_sat_at_least: u64,
        fee_sat_at_most: u64,
        /// The NoM entry, which Bob funds.
        pay: AtMost,
        /// The longest Bob's funds may stay locked if Alice never unlocks:
        /// seconds from `accept` until Bob may reclaim, at `E + skew`.
        lock_at_most: u64,
        /// The least time Bob may have to get his claim confirmed after
        /// Alice's last possible Unlock, in seconds from `E` to the earliest
        /// time her refund can become valid. That is the refund locktime `L`
        /// on regtest, and 7,200 seconds before it on signet, whose median
        /// time past may run that far ahead of the clocks.
        answer_at_least: u64,
        /// The least NoM confirmations the agreement requires.
        confirmations_at_least: u64,
        /// The least depth of Alice's funding before Bob funds.
        bitcoin_confirmations_at_least: u32,
    },
}

/// The first way an Offer falls outside Bob's limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mismatch {
    /// The Offer is for the other profile.
    Profile,
    /// Bob would receive another token, or less than his limit.
    Receive,
    /// The claim fee is outside Bob's range.
    Fee,
    /// Bob would pay another token, or more than his limit.
    Pay,
    /// Bob's funds could stay locked for longer.
    Lock,
    /// Bob's own funding deadline has passed, so the swap cannot go on.
    Late,
    /// Bob could have less time to answer Alice's Unlock.
    Answer,
    /// The agreement would need fewer NoM confirmations.
    Confirmations,
    /// Alice's Bitcoin funding would need fewer confirmations.
    BitcoinConfirmations,
}

impl std::fmt::Display for Mismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Profile => "the Offer is for the other profile",
            Self::Receive => "Bob would receive another token, or less than his limit",
            Self::Fee => {
                "the claim fee is outside Bob's range, `fee_sat_at_least` to `fee_sat_at_most`"
            }
            Self::Pay => "Bob would pay another token, or more than his limit",
            Self::Lock => {
                "Bob's funds could stay locked for longer than his limit, `lock_at_most`. Both \
                 parties need the same --start-within and --confirm, and he has to write his \
                 limits no earlier than she writes the terms"
            }
            Self::Late => "the time for Bob to fund has already passed",
            Self::Answer => {
                "Bob could have less time than his limit, `answer_at_least`, to answer Alice's \
                 Unlock. Both parties need the same --confirm"
            }
            Self::Confirmations => {
                "the agreement would need fewer NoM confirmations than his limit"
            }
            Self::BitcoinConfirmations => {
                "Alice's Bitcoin funding would need fewer confirmations than his limit"
            }
        })
    }
}

/// Whether `until` is at most `seconds` after `from`.
fn within(seconds: u64, from: i64, until: i64) -> bool {
    i64::try_from(seconds).is_ok_and(|seconds| until.saturating_sub(from) <= seconds)
}

/// Whether `until` is at least `seconds` after `from`.
fn at_least(seconds: u64, from: i64, until: i64) -> bool {
    i64::try_from(seconds).is_ok_and(|seconds| until.saturating_sub(from) >= seconds)
}

impl Expectation {
    /// Whether the Offer's `terms` keep within these limits at time `now`.
    pub fn check(&self, terms: &Terms, now: i64) -> Result<(), Mismatch> {
        match (self, terms) {
            (Self::V1a { .. }, Terms::V1a(agreement)) => self.check_v1a(agreement, now),
            (Self::V1b { .. }, Terms::V1b(agreement)) => self.check_v1b(agreement, now),
            _ => Err(Mismatch::Profile),
        }
    }

    fn check_v1a(&self, agreement: &Agreement, now: i64) -> Result<(), Mismatch> {
        let Self::V1a {
            receive,
            pay,
            lock_at_most,
            answer_at_least,
            confirmations_at_least,
        } = self
        else {
            return Err(Mismatch::Profile);
        };
        let long = agreement.leg(LegId::Long);
        let short = agreement.leg(LegId::Short);
        if long.token != receive.token || long.amount < receive.amount {
            return Err(Mismatch::Receive);
        }
        if short.token != pay.token || short.amount > pay.amount {
            return Err(Mismatch::Pay);
        }
        if !within(*lock_at_most, now, agreement.reclaim_from(LegId::Short)) {
            return Err(Mismatch::Lock);
        }
        if agreement.bob_fund_deadline() <= now {
            return Err(Mismatch::Late);
        }
        if !at_least(*answer_at_least, short.expiry, long.expiry) {
            return Err(Mismatch::Answer);
        }
        if agreement.confirmations < *confirmations_at_least {
            return Err(Mismatch::Confirmations);
        }
        Ok(())
    }

    fn check_v1b(&self, agreement: &BitcoinAgreement, now: i64) -> Result<(), Mismatch> {
        let Self::V1b {
            receive_sat,
            fee_sat_at_least,
            fee_sat_at_most,
            pay,
            lock_at_most,
            answer_at_least,
            confirmations_at_least,
            bitcoin_confirmations_at_least,
        } = self
        else {
            return Err(Mismatch::Profile);
        };
        let leg = &agreement.bitcoin;
        if !(*fee_sat_at_least..=*fee_sat_at_most).contains(&leg.fee_sat) {
            return Err(Mismatch::Fee);
        }
        if leg.amount_sat.saturating_sub(leg.fee_sat) < *receive_sat {
            return Err(Mismatch::Receive);
        }
        if agreement.nom.token != pay.token || agreement.nom.amount > pay.amount {
            return Err(Mismatch::Pay);
        }
        if !within(*lock_at_most, now, agreement.reclaim_from()) {
            return Err(Mismatch::Lock);
        }
        if agreement.bob_fund_deadline() <= now {
            return Err(Mismatch::Late);
        }
        if !at_least(
            *answer_at_least,
            agreement.nom.expiry,
            agreement.earliest_refund(),
        ) {
            return Err(Mismatch::Answer);
        }
        if agreement.confirmations < *confirmations_at_least {
            return Err(Mismatch::Confirmations);
        }
        if leg.confirmations < *bitcoin_confirmations_at_least {
            return Err(Mismatch::BitcoinConfirmations);
        }
        Ok(())
    }
}
