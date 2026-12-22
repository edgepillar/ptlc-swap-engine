//! What an account block pays with, and what outbids it.
//!
//! go-zenon prices plasma like this once its dynamic plasma is active
//! ([`dp.go`](https://github.com/zenon-network/go-zenon/blob/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254/dp/dp.go)
//! and [`content_selector.go`](https://github.com/zenon-network/go-zenon/blob/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254/pillar/content_selector.go)
//! at e4d3b59):
//!
//! - Each momentum sets a price for fused plasma and one for the plasma of
//!   proof of work. A momentum that holds more than its target raises the
//!   price for the next one, by a tenth at most.
//! - A block below the price stays out of the momentums. It waits in the
//!   pools of the nodes that have it.
//! - A pillar takes the blocks that pay the most for their size first, until
//!   its momentum is full.
//! - In place of a block that waits, a node takes another one for the same
//!   height of the account only if that pays more for its size.
//!
//! So whoever fills the momentums decides what a block has to pay, also one
//! that was published before.

use super::pow::{DIFFICULTY_PER_PLASMA, NODE_LIMIT};

/// The plasma that an account has for each QSR fused for it.
pub const PLASMA_PER_QSR: u64 = 2100;

/// The scale of the prices, and the least price: one unit of plasma for each
/// unit of a block's base plasma.
const SCALE: u64 = 1000;

/// What the next momentum asks for a unit of base plasma, in thousandths:
/// of fused plasma, and of plasma from proof of work.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Prices {
    fusion: u64,
    work: u64,
}

impl Prices {
    pub const LEAST: Self = Self {
        fusion: SCALE,
        work: SCALE,
    };

    /// The prices a momentum names. One from before dynamic plasma names
    /// none, which reads as zero, and the least price holds.
    pub fn new(fusion: u64, work: u64) -> Self {
        Self {
            fusion: fusion.max(SCALE),
            work: work.max(SCALE),
        }
    }

    /// Whether they are above the least. A full momentum raises them, and some
    /// empty ones have to follow before they are back.
    pub fn risen(&self) -> bool {
        *self != Self::LEAST
    }

    /// What a block with base plasma `base` has to be worth.
    fn of(&self, base: u64) -> Option<u128> {
        let price = u128::from(base)
            .checked_mul(self.fusion.into())?
            .checked_mul(self.work.into())?;
        Some(price.div_ceil(SCALE.into()))
    }
}

/// What a block pays with: fused plasma, and proof of work unless its
/// `difficulty` is zero.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Payment {
    pub fused: u64,
    pub difficulty: u64,
}

impl Payment {
    /// The plasma in all, which counts alike at the least price.
    pub fn plasma(&self) -> u64 {
        let work = self.difficulty / DIFFICULTY_PER_PLASMA;
        self.fused.saturating_add(work)
    }

    /// What the payment is worth at `prices`. Plasma counts at the price of
    /// the other kind, so that both kinds are worth the same where each buys
    /// the same share of a momentum.
    fn worth(&self, prices: Prices) -> Option<u128> {
        let fused = u128::from(self.fused).checked_mul(prices.work.into())?;
        let work = u128::from(self.difficulty / DIFFICULTY_PER_PLASMA);
        fused.checked_add(work.checked_mul(prices.fusion.into())?)
    }
}

/// A block that waits in the node's pool.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rival {
    pub payment: Payment,
    /// Its base plasma: what it has to pay at the least price.
    pub base: u64,
}

impl Rival {
    /// The same block as if it paid a twentieth more for its size. A bid that
    /// gains less is not worth another block.
    pub fn with_gain(self) -> Self {
        let base = self.base - self.base / 21;
        Self { base, ..self }
    }
}

/// The payment of a block with base plasma `base` that is to take the place
/// of `rival`, from an account with `available` fused plasma. It pays twice
/// as much for its size as `rival` does, and at least twice the price: a
/// momentum may be full of blocks that pay more than the price. Fused plasma
/// comes first, since the account has it back once the block is confirmed.
/// Where that and work of difficulty `most` fall short, it pays both in full.
///
/// `None` if the account cannot pay more than `rival` does, or not the
/// price, even so.
pub fn outbid(
    prices: Prices,
    base: u64,
    available: u64,
    most: u64,
    rival: Rival,
) -> Option<Payment> {
    if base == 0 || rival.base == 0 {
        return None;
    }
    let rival_worth = rival.payment.worth(prices)?.checked_mul(base.into())?;
    let level = rival_worth.div_ceil(rival.base.into());
    let target = level.max(prices.of(base)?).checked_mul(2)?;

    let fused = fused_for(prices, available, target);
    let rest = target.saturating_sub(u128::from(fused).checked_mul(prices.work.into())?);
    let work = rest.div_ceil(prices.fusion.into());
    let most = most / DIFFICULTY_PER_PLASMA;
    let work = u64::try_from(work).map_or(most, |work| work.min(most));
    let payment = Payment {
        fused,
        difficulty: work * DIFFICULTY_PER_PLASMA,
    };
    let least = least_work(prices, base, fused, Some(rival))?;
    (payment.difficulty >= least).then_some(payment)
}

/// As [`outbid`], but it pays only a little more than `rival`: the least that
/// takes its place and pays the price.
pub fn just_above(prices: Prices, base: u64, available: u64, rival: Rival) -> Option<Payment> {
    let fused = fused_for(prices, available, least_worth(prices, base, Some(rival))?);
    let difficulty = least_work(prices, base, fused, Some(rival))?;
    Some(Payment { fused, difficulty })
}

/// The fused plasma that is worth `target`, or all that is `available`.
fn fused_for(prices: Prices, available: u64, target: u128) -> u64 {
    let needed = target.div_ceil(prices.work.into());
    u64::try_from(needed).map_or(available, |needed| needed.min(available))
}

/// The least that a block with base plasma `base` has to be worth: the price,
/// and more for its size than `rival` if it takes the place of that one.
fn least_worth(prices: Prices, base: u64, rival: Option<Rival>) -> Option<u128> {
    let price = prices.of(base)?;
    let Some(rival) = rival else {
        return Some(price);
    };
    let worth = rival.payment.worth(prices)?.checked_mul(base.into())?;
    let more = worth.checked_div(rival.base.into())?.checked_add(1)?;
    Some(price.max(more))
}

/// The least difficulty with which a block that also pays `fused` plasma pays
/// the price, and more for its size than `rival` if it takes the place of
/// that one. `None` if no node takes that much.
pub fn least_work(prices: Prices, base: u64, fused: u64, rival: Option<Rival>) -> Option<u64> {
    let least = least_worth(prices, base, rival)?;
    let rest = least.saturating_sub(u128::from(fused).checked_mul(prices.work.into())?);
    let work = u64::try_from(rest.div_ceil(prices.fusion.into())).ok()?;
    let difficulty = work.checked_mul(DIFFICULTY_PER_PLASMA)?;
    (difficulty <= NODE_LIMIT).then_some(difficulty)
}

/// As [`outbid`], for a block that takes no other block's place: it pays
/// twice the price.
pub fn twice_the_price(prices: Prices, base: u64, available: u64, most: u64) -> Option<Payment> {
    let nothing = Rival {
        payment: Payment {
            fused: 0,
            difficulty: 0,
        },
        base,
    };
    outbid(prices, base, available, most, nothing)
}

#[cfg(test)]
mod tests {
    use super::{super::pow::MAX_DIFFICULTY, *};

    const LEAST: Prices = Prices::LEAST;

    fn fused(fused: u64) -> Payment {
        Payment {
            fused,
            difficulty: 0,
        }
    }

    fn work(plasma: u64) -> Payment {
        Payment {
            fused: 0,
            difficulty: plasma * DIFFICULTY_PER_PLASMA,
        }
    }

    /// [`super::outbid`] with the engine's own limit for the work.
    fn outbid(prices: Prices, base: u64, available: u64, rival: Rival) -> Option<Payment> {
        super::outbid(prices, base, available, MAX_DIFFICULTY, rival)
    }

    fn rival(payment: Payment, base: u64) -> Rival {
        Rival { payment, base }
    }

    #[test]
    fn a_momentum_without_prices_asks_the_least() {
        assert_eq!(Prices::new(0, 0), LEAST);
        assert_eq!(
            Prices::new(1_100, 999),
            Prices {
                fusion: 1_100,
                work: 1_000
            }
        );
    }

    /// Twice what the waiting block pays for its size, or twice the price if
    /// that is more.
    #[test]
    fn a_block_pays_twice_as_much_as_the_one_it_replaces() {
        let plenty = 1_000_000_000;
        // The same call again.
        let paid = rival(fused(140_000), 70_000);
        assert_eq!(outbid(LEAST, 70_000, plenty, paid), Some(fused(280_000)));
        // One of another size: the rate counts, and it is rounded up.
        let small = rival(fused(42_001), 21_000);
        assert_eq!(outbid(LEAST, 70_000, plenty, small), Some(fused(280_007)));
        // The price has risen to three times the least.
        let dear = Prices::new(3_000, 1_000);
        assert_eq!(outbid(dear, 70_000, plenty, paid), Some(fused(420_000)));
        // It has risen, but not that far.
        let raised = Prices::new(1_500, 1_000);
        assert_eq!(outbid(raised, 70_000, plenty, paid), Some(fused(280_000)));
    }

    /// The account's fused plasma goes first, and work pays the rest at its
    /// own price.
    #[test]
    fn work_pays_what_fused_plasma_does_not() {
        let paid = rival(fused(140_000), 70_000);
        assert_eq!(
            outbid(LEAST, 70_000, 200_000, paid),
            Some(Payment {
                fused: 200_000,
                difficulty: 80_000 * DIFFICULTY_PER_PLASMA
            })
        );
        assert_eq!(
            outbid(LEAST, 70_000, 0, rival(work(140_000), 70_000)),
            Some(work(280_000))
        );
        // Fused plasma costs three times as much as work. So 210,000 of it
        // is worth 70,000 of work, and 140,000 of work the double.
        let dear = Prices::new(3_000, 1_000);
        assert_eq!(
            outbid(dear, 70_000, 0, rival(fused(210_000), 70_000)),
            Some(work(140_000))
        );
        assert_eq!(
            outbid(dear, 70_000, 210_000, rival(fused(210_000), 70_000)),
            Some(Payment {
                fused: 210_000,
                difficulty: 70_000 * DIFFICULTY_PER_PLASMA
            })
        );
    }

    /// Work has a limit. Up to it, a block that pays only a little more than
    /// the waiting one still takes its place.
    #[test]
    fn an_account_that_cannot_pay_more_does_not_bid() {
        let most = MAX_DIFFICULTY / DIFFICULTY_PER_PLASMA;
        let bid = |paid| outbid(LEAST, 70_000, 0, rival(work(paid), 70_000));
        assert_eq!(bid(most - 1), Some(work(most)));
        assert_eq!(bid(most), None);
        assert_eq!(bid(most + 1), None);
        // More than the waiting block, but less than the price.
        let dear = Prices::new(1_000, 20_000);
        let low = rival(work(140_000), 70_000);
        assert_eq!(outbid(dear, 70_000, 0, low), None);
        let fair = Prices::new(1_000, 9_000);
        assert_eq!(outbid(fair, 70_000, 0, low), Some(work(most)));
    }

    /// The work that the price asks for besides fused plasma, to the unit, and
    /// that it takes to pay more for the size than the block in the place.
    #[test]
    fn the_least_work_pays_the_price_and_more_than_the_rival() {
        let prices = Prices::new(3_000, 1_500);
        let least = |plasma, rival| {
            let difficulty = least_work(prices, 70_000, plasma, rival)?;
            assert_eq!(difficulty % DIFFICULTY_PER_PLASMA, 0);
            Some(difficulty / DIFFICULTY_PER_PLASMA)
        };
        for (plasma, needs) in [(210_000, 0), (209_999, 1), (105_000, 52_500), (0, 105_000)] {
            assert_eq!(least(plasma, None), Some(needs));
            // This one pays less than the price.
            assert_eq!(least(plasma, Some(rival(work(1), 70_000))), Some(needs));
        }
        // It pays 1.5 times the price, and so does the same for its size.
        for paid in [
            rival(fused(315_000), 70_000),
            rival(fused(94_500), 21_000),
            rival(work(157_500), 70_000),
        ] {
            assert_eq!(least(315_000, Some(paid)), Some(1));
            assert_eq!(least(315_001, Some(paid)), Some(0));
            assert_eq!(least(0, Some(paid)), Some(157_501));
        }
        // The same for a twentieth more.
        let gain = rival(fused(315_000), 70_000).with_gain();
        assert_eq!(least(330_748, Some(gain)), Some(1));
        assert_eq!(least(330_749, Some(gain)), Some(0));
        // One unit of fused plasma does it where the account has one, and one
        // of work otherwise.
        let paid = rival(fused(315_000), 70_000);
        let above = |available| just_above(prices, 70_000, available, paid);
        assert_eq!(above(1_000_000), Some(fused(315_001)));
        assert_eq!(
            above(315_000),
            Some(Payment {
                fused: 315_000,
                difficulty: DIFFICULTY_PER_PLASMA
            })
        );
        let most = NODE_LIMIT / DIFFICULTY_PER_PLASMA;
        let dear = |base| least_work(LEAST, base, 0, None);
        assert_eq!(dear(most), Some(most * DIFFICULTY_PER_PLASMA));
        assert_eq!(dear(most + 1), None);
        assert_eq!(least(0, Some(rival(fused(1), 0))), None);
        let huge = Prices::new(u64::MAX, u64::MAX);
        assert_eq!(least_work(huge, u64::MAX, u64::MAX, None), None);
    }

    /// Numbers that only a broken node reports give no bid, and no overflow.
    #[test]
    fn absurd_numbers_give_no_bid() {
        let most = u64::MAX;
        let huge = Prices::new(most, most);
        let paid = Payment {
            fused: most,
            difficulty: most,
        };
        assert_eq!(outbid(huge, most, most, rival(paid, most)), None);
        assert_eq!(outbid(huge, 70_000, most, rival(paid, 1)), None);
        assert_eq!(outbid(LEAST, 0, most, rival(fused(1), 21_000)), None);
        assert_eq!(outbid(LEAST, 21_000, most, rival(fused(1), 0)), None);
    }
}
