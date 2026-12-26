//! Child-pays-for-parent for a party's own Bitcoin spend (v1b): Bob's claim
//! or Alice's refund.
//!
//! Alice's pre-signature fixes the claim's fee, so Bob cannot raise it by
//! replacing the claim. Each spend pays its party's own output key, though.
//! When the spend waits in the mempool too long, the party spends that
//! output with a child that pays for both: miners select the pair at its
//! package feerate. A later child offers twice as much and replaces the last.
//!
//! The climb goes by what was tried, and not by the time that has passed. An
//! offer has failed once a block came that did not take the spend. While no
//! block comes, or the node is away or the wallet locked, the climb stays
//! where it is. Otherwise a slow block or an outage would cost doublings that
//! no miner ever saw.
//!
//! The claim must be confirmed before Alice may refund, once the median time
//! past exceeds `L`. From then on, a refund that pays more than the claim
//! and its child can replace them. A slow refund costs Alice only time.

use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
    absolute::LockTime, transaction::Version,
};

/// The P2TR dust limit: the child's output must keep at least this much.
pub const DUST_SAT: u64 = 330;

/// How long, in seconds, a node is watched before a bump relies on it.
pub const SETTLE: i64 = 300;

/// A newest block no older than this, in seconds, shows a node that has
/// caught up. Signet has one every ten minutes on average.
pub const TIP_AGE: i64 = 3_600;

/// What this process has seen of its Bitcoin node's newest block, on a
/// network whose blocks come on their own.
///
/// A node that was stopped may still hold in its mempool a spend that the
/// network has confirmed since. A child of it would be valid, and its fee
/// lost for nothing. So a bump waits until the node has had time to catch
/// up. It does not wait for a recent block alone: a child that a slow block
/// is to confirm must be in the mempool before that block.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TipWatch {
    hash: String,
    /// The time in the block's header.
    time: i64,
    /// When this block was first seen as the newest.
    since: i64,
    /// When the watch began.
    began: i64,
    /// The first of the failed answers since the last good one.
    failing: Option<i64>,
    /// When the node was last asked, by the clock and by the process's own
    /// time.
    asked: i64,
    asked_up: i64,
}

impl TipWatch {
    /// Note the node's newest block and its time, or that it gave no answer.
    /// `now` is the clock, and `up` the seconds this process has run, which
    /// stand still while the machine sleeps.
    ///
    /// The watch begins anew once the node has failed for longer than
    /// [`SETTLE`], or the two times differ by more than that since the last
    /// call: the machine slept and the node with it, or the clock was set.
    pub fn note(watch: &mut Option<Self>, tip: Option<(String, i64)>, now: i64, up: i64) {
        let seen = watch.take().filter(|seen| {
            let away = seen.failing.map_or(0, |since| now - since);
            let slept = (now - seen.asked) - (up - seen.asked_up);
            away <= SETTLE && slept.abs() <= SETTLE
        });
        *watch = match (tip, seen) {
            (None, seen) => seen.map(|seen| Self {
                failing: seen.failing.or(Some(now)),
                asked: now,
                asked_up: up,
                ..seen
            }),
            (Some((hash, time)), seen) => Some(Self {
                since: seen
                    .as_ref()
                    .filter(|seen| seen.hash == hash)
                    .map_or(now, |seen| seen.since),
                began: seen.map_or(now, |seen| seen.began),
                hash,
                time,
                failing: None,
                asked: now,
                asked_up: up,
            }),
        };
    }

    /// Whether the node has caught up as far as this process can tell: it
    /// answers, it has been watched for a while, and its newest block is
    /// recent or has stayed the same. A node that is catching up gets one
    /// old block after another.
    pub fn settled(&self, now: i64) -> bool {
        self.failing.is_none()
            && now - self.began >= SETTLE
            && (now - self.time <= TIP_AGE || now - self.since >= SETTLE)
    }
}

/// How long a block takes on average, in seconds.
pub const BLOCK: i64 = 600;

/// How many of the newest headers give the median time past.
pub const MEDIAN_OF: usize = 11;

/// When and how far a party bumps its own claim or refund while it waits
/// unconfirmed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Bump {
    /// Seconds the spend waits alone before the first step, and at least at
    /// each step.
    pub after: i64,
    /// The least package feerate of a step, in sat/vB.
    pub feerate: u64,
    /// The most a child may pay.
    pub max_fee_sat: u64,
}

/// Where the climb stands: what the spend offers, alone or with a child.
/// Feerates are in sat/vB.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Step {
    pub offer: u64,
    /// Whether a child lifts the spend to the offer.
    pub child: bool,
    /// When the offer was first made.
    pub since: i64,
    /// The height of the chain then. `None` for one that the node refused:
    /// it has failed without a block.
    pub height: Option<u64>,
}

/// What the next step goes by.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct View {
    pub now: i64,
    /// The height of the chain.
    pub height: u64,
    /// The least package feerate that the policy, the estimate and the node
    /// leave worth trying.
    pub base: u64,
    /// The highest one that the policy allows.
    pub most: u64,
    /// How many more blocks can take the spend before the other party can
    /// take the output back ([`blocks_left`]). `None` if it never can.
    pub blocks: Option<u64>,
}

/// How often `from` has to double to reach `to`.
fn doublings(from: u64, to: u64) -> u64 {
    let times = to.div_ceil(from.max(1)).max(1);
    u64::from(times.checked_next_power_of_two().map_or(64, u64::ilog2))
}

/// About how many more blocks can take a spend before another one that is
/// locked until `locktime` can be in a block. `times` are those in the
/// headers, the newest first, of which the first [`MEDIAN_OF`] count. A block
/// takes `spacing` seconds.
///
/// The other spend can be in the block after the one that takes the median of
/// these times over the locktime. So many blocks have to come with a later
/// time, and before them those until the locktime itself. These count from the
/// latest of the times: a block can say that it is up to two hours later than it
/// is, and the next one can too, whatever the newest says. Its miner's clock may
/// be late.
pub fn blocks_left(times: &[i64], locktime: i64, spacing: i64) -> u64 {
    let times = &times[..times.len().min(MEDIAN_OF)];
    let over = times.iter().filter(|time| **time > locktime).count();
    let missing = (times.len() / 2 + 1).saturating_sub(over).max(1);
    let latest = times.iter().copied().max().unwrap_or(i64::MAX);
    let before = locktime.saturating_sub(latest).max(0) / spacing.max(1);
    missing as u64 + u64::try_from(before).unwrap_or(0)
}

impl Bump {
    /// The step to be on after `last`: that one still, or one that offers
    /// more.
    ///
    /// An offer has failed once a block came that did not take it, or the node
    /// refused it. The next one is twice as high. If the blocks that are left
    /// are too few for that, they share the way to [`View::most`], so that the
    /// last of them is offered that much. Without such a sign, only a higher
    /// [`View::base`] raises an offer.
    pub fn step(&self, last: Step, view: &View) -> Step {
        let ripe = view.now - last.since >= self.after;
        // Every block counts. An offer has no time then to prove itself.
        let tight = view
            .blocks
            .is_some_and(|blocks| doublings(last.offer, view.most) >= blocks);
        let failed = last.height != Some(view.height) && (ripe || tight);
        let mut least = if failed {
            last.offer.saturating_mul(2)
        } else {
            last.offer
        };
        // The spend alone has its time before the policy's price applies.
        if last.child || ripe || tight {
            least = least.max(view.base);
        }
        // An offer that stands has had its share of the way. After a restart,
        // it would get another one.
        let last_block = view.blocks.is_some_and(|blocks| blocks <= 1);
        if last.child && least == last.offer && !last_block {
            return last;
        }
        // This offer is the first of those that are left.
        let share = match view.blocks {
            Some(blocks) => (doublings(least, view.most) + 1).div_ceil(blocks.max(1)),
            None => 1,
        };
        let offer = least.saturating_mul(1 << (share - 1).min(63));
        if offer <= last.offer {
            return last;
        }
        // A `base` that rises a little with every block must not keep an offer
        // from ever failing.
        let same = last.child && !failed && offer < last.offer.saturating_mul(2);
        Step {
            offer,
            child: true,
            since: if same { last.since } else { view.now },
            height: if same { last.height } else { Some(view.height) },
        }
    }
}

/// A feerate in sat/vB, rounded up, from Bitcoin Core's estimate in BTC per
/// kvB. `None` for no estimate or an unusable one. An estimate is not an
/// amount, so a float is precise enough here.
pub fn sat_per_vbyte(btc_per_kvb: f64) -> Option<u64> {
    // Whole satoshis per kvB first, as the node rounds them, so that a
    // whole feerate such as 0.00051 is not rounded up to 52 by the float.
    let sat_per_kvb = (btc_per_kvb * 100_000_000.0).round();
    let feerate = (sat_per_kvb / 1000.0).ceil();
    (1.0..=1_000_000.0)
        .contains(&feerate)
        .then_some(feerate as u64)
}

/// The fee a child of `child_vsize` must pay to lift the package with a
/// parent of `parent_vsize` that pays `parent_fee` to `feerate`. A child
/// pays at least one sat per vbyte of its own, the default relay minimum.
pub fn child_fee(parent_vsize: u64, parent_fee: u64, child_vsize: u64, feerate: u64) -> u64 {
    feerate
        .saturating_mul(parent_vsize.saturating_add(child_vsize))
        .saturating_sub(parent_fee)
        .max(child_vsize)
}

/// The package feerate of a parent and its child, rounded down.
pub fn package_feerate(
    parent_vsize: u64,
    parent_fee: u64,
    child_vsize: u64,
    child_fee: u64,
) -> u64 {
    parent_fee.saturating_add(child_fee) / parent_vsize.saturating_add(child_vsize).max(1)
}

/// `signed` as a transaction, if the wallet added to `unsigned` only the
/// witness that a child has: one key-path signature. Anything else changes the
/// txid, or the size that the fee was set for.
pub fn signed_child(unsigned: &Transaction, signed: &[u8]) -> Option<Transaction> {
    let child: Transaction = bitcoin::consensus::deserialize(signed).ok()?;
    let [input] = child.input.as_slice() else {
        return None;
    };
    let key_path = input.witness.len() == 1 && input.witness.nth(0).map(<[u8]>::len) == Some(64);
    (key_path && child.compute_txid() == unsigned.compute_txid()).then_some(child)
}

/// The unsigned child that spends `parent:vout`, worth `value`, to `script`
/// and pays `fee`. `None` when the output would fall below the dust limit.
pub fn child(
    parent: Txid,
    vout: u32,
    value: u64,
    script: ScriptBuf,
    fee: u64,
) -> Option<Transaction> {
    let kept = value.checked_sub(fee).filter(|kept| *kept >= DUST_SAT)?;
    Some(Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid: parent, vout },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(kept),
            script_pubkey: script,
        }],
    })
}

/// The virtual size of `unsigned` once a P2TR key-path signature fills its
/// one input.
pub fn signed_vsize(unsigned: &Transaction) -> u64 {
    let mut signed = unsigned.clone();
    for input in &mut signed.input {
        input.witness = Witness::from_slice(&[[0u8; 64]]);
    }
    signed.vsize() as u64
}

/// The fee of a child that spends only `parent:vout`, worth `value`: the
/// value it does not pass on. `None` for any other transaction.
pub fn fee_of_child(child: &Transaction, parent: Txid, vout: u32, value: u64) -> Option<u64> {
    let [input] = child.input.as_slice() else {
        return None;
    };
    if input.previous_output != (OutPoint { txid: parent, vout }) {
        return None;
    }
    let passed = child
        .output
        .iter()
        .try_fold(0u64, |sum, output| sum.checked_add(output.value.to_sat()))?;
    value.checked_sub(passed)
}

/// The child's fee for `target`, within the policy's cap and the dust limit.
/// `None` when even the smallest child cannot be built.
pub fn capped_fee(
    policy: &Bump,
    parent_vsize: u64,
    parent_fee: u64,
    child_vsize: u64,
    value: u64,
    target: u64,
) -> Option<u64> {
    let most = policy.max_fee_sat.min(value.checked_sub(DUST_SAT)?);
    let fee = child_fee(parent_vsize, parent_fee, child_vsize, target).min(most);
    (fee >= child_vsize).then_some(fee)
}

#[cfg(test)]
mod tests {
    use bitcoin::hashes::Hash as _;

    use super::*;

    const POLICY: Bump = Bump {
        after: 60,
        feerate: 5,
        max_fee_sat: 20_000,
    };

    fn script() -> ScriptBuf {
        ScriptBuf::from_bytes([[0x51, 0x20].as_slice(), &[7; 32]].concat())
    }

    /// A block of the tests: a name and a time.
    type Tip = Option<(&'static str, i64)>;

    /// A watch that notes `(at, tip)` in turn, in a process that never slept.
    fn watched(notes: &[(i64, Tip)]) -> Option<TipWatch> {
        let mut watch = None;
        for (at, tip) in notes {
            let tip = tip.map(|(hash, time)| (hash.to_owned(), time));
            TipWatch::note(&mut watch, tip, *at, *at);
        }
        watch
    }

    fn settled(notes: &[(i64, Tip)], now: i64) -> bool {
        watched(notes).is_some_and(|watch| watch.settled(now))
    }

    #[test]
    fn a_node_settles_once_it_can_have_caught_up() {
        let at = 1_000_000;
        // A recent block says little right after a start.
        let recent = [(at, Some(("a", at - 60)))];
        assert!(!settled(&recent, at + SETTLE - 1));
        assert!(settled(&recent, at + SETTLE));

        // One old block after another: the node is catching up. The last of
        // them must be recent, or stay for a while.
        let old = at - 9_000;
        let behind = [
            (at, Some(("a", old))),
            (at + 200, Some(("b", old + 600))),
            (at + 400, Some(("c", old + 1_200))),
        ];
        assert!(!settled(&behind, at + 400));
        assert!(!settled(&behind, at + 400 + SETTLE - 1));
        assert!(settled(&behind, at + 400 + SETTLE));
        let limit = at + 400 - TIP_AGE;
        let caught_up = |time| [(at, Some(("a", old))), (at + 400, Some(("d", time)))];
        assert!(settled(&caught_up(limit), at + 400));
        assert!(!settled(&caught_up(limit - 1), at + 400));

        // Neither a slow block nor slow rounds hold up a node watched all
        // along.
        let slow = [(at, Some(("a", at))), (at + 5_000, Some(("a", at)))];
        assert!(settled(&slow, at + 5_000));
    }

    #[test]
    fn a_node_that_was_away_is_watched_anew() {
        let at = 1_000_000;
        let tip = Some(("a", at));
        // It fails from `at + 400` on, and is back after `away` seconds.
        let back = |away: i64| [(at, tip), (at + 400, None), (at + 400 + away, tip)];
        assert!(settled(&back(SETTLE), at + 400 + SETTLE));
        let returned = at + 401 + SETTLE;
        assert!(!settled(&back(SETTLE + 1), returned));
        assert!(!settled(&back(SETTLE + 1), returned + SETTLE - 1));
        assert!(settled(&back(SETTLE + 1), returned + SETTLE));

        // The first failure counts, not the last, and one before a good
        // answer no longer does.
        let failures = [
            (at, tip),
            (at + 400, None),
            (at + 600, None),
            (at + 800, tip),
        ];
        assert!(!settled(&failures, at + 800));
        let flapping = [
            (at, tip),
            (at + 200, None),
            (at + 400, tip),
            (at + 600, None),
            (at + 800, tip),
        ];
        assert!(settled(&flapping, at + 800));
        // While it fails, nothing goes out.
        assert!(!settled(&flapping[..4], at + 600));
        // Nothing is known of a node that never answered.
        assert_eq!(watched(&[(at, None)]), None);
    }

    /// The machine slept, and the node with it, or someone set the clock.
    #[test]
    fn a_gap_that_the_process_did_not_live_through_starts_the_watch_anew() {
        let at = 1_000_000;
        // The clock moves by `clock` seconds while the process runs for 10.
        let after = |clock: i64| {
            let mut watch = None;
            let mut note = |now, up| {
                TipWatch::note(&mut watch, Some(("a".to_owned(), at)), now, up);
            };
            note(at, 0);
            note(at + 400, 400);
            note(at + 400 + clock, 410);
            watch.unwrap()
        };
        let at = at + 410;
        assert!(after(SETTLE + 10).settled(at + SETTLE));
        assert!(!after(SETTLE + 11).settled(at + SETTLE + 1));
        assert!(after(SETTLE + 11).settled(at + 2 * SETTLE + 1));
        // Set back by an hour, it does not wait for that hour to pass again.
        assert!(after(-3_600).settled(at - 3_610 + SETTLE));
    }

    /// A child that has offered 20 sat/vB since second 1,000 and height 100.
    const LAST: Step = Step {
        offer: 20,
        child: true,
        since: 1_000,
        height: Some(100),
    };
    /// A minute later, without a new block, for a spend that has no deadline.
    const VIEW: View = View {
        now: 1_060,
        height: 100,
        base: 5,
        most: 400,
        blocks: None,
    };

    /// The spend alone, which pays `offer` and has waited since second 1,000.
    const fn alone(offer: u64) -> Step {
        Step {
            offer,
            child: false,
            since: 1_000,
            height: Some(100),
        }
    }

    /// An offer doubles once it has had its time and a block came that did not
    /// take it. An outage, or a slow block, makes it no more than that.
    #[test]
    fn an_offer_doubles_once_it_has_failed() {
        let at = |last, now, height| {
            POLICY.step(
                last,
                &View {
                    now,
                    height,
                    ..VIEW
                },
            )
        };
        let doubled = |now, height| Step {
            offer: 40,
            since: now,
            height: Some(height),
            ..LAST
        };
        assert_eq!(at(LAST, 1_059, 101), LAST);
        assert_eq!(at(LAST, 1_000_000, 100), LAST);
        assert_eq!(at(LAST, 1_060, 101), doubled(1_060, 101));
        assert_eq!(at(LAST, 1_000_000, 900), doubled(1_000_000, 900));
        // The node refused it.
        let refused = Step {
            height: None,
            ..LAST
        };
        assert_eq!(at(refused, 1_059, 101), refused);
        assert_eq!(at(refused, 1_060, 100), doubled(1_060, 100));
        let huge = Step {
            offer: u64::MAX - 1,
            ..LAST
        };
        assert_eq!(at(huge, 1_060, 101).offer, u64::MAX);
        // So does its share of the way, two doublings from here.
        let high = Step {
            offer: 1 << 62,
            ..LAST
        };
        let last_block = View {
            blocks: Some(1),
            most: u64::MAX,
            ..VIEW
        };
        assert_eq!(POLICY.step(high, &last_block).offer, u64::MAX);
    }

    /// The spend alone waits for its time. Then it offers what the policy and
    /// the node say. If it pays that much already, only a block that passes it
    /// over makes a child worth its fee.
    #[test]
    fn a_spend_that_pays_enough_alone_waits_for_a_block() {
        let step = |offer, now, height, base| {
            let view = View {
                now,
                height,
                base,
                ..VIEW
            };
            let step = POLICY.step(alone(offer), &view);
            step.child.then_some(step.offer)
        };
        for (offer, base, without_a_block, passed_over) in [
            (6, 10, Some(10), Some(12)),
            (6, 5, None, Some(12)),
            (6, 6, None, Some(12)),
            (31, 10, None, Some(62)),
            (4, 13, Some(13), Some(13)),
        ] {
            let context = format!("{offer} {base}");
            assert_eq!(step(offer, 1_059, 101, base), None, "{context}");
            assert_eq!(step(offer, 1_060, 100, base), without_a_block, "{context}");
            assert_eq!(step(offer, 9_000, 100, base), without_a_block, "{context}");
            assert_eq!(step(offer, 1_060, 101, base), passed_over, "{context}");
        }
    }

    /// A higher `base` raises an offer at once. One that rises a little with
    /// every block, as an estimate does, does not keep the offer from failing.
    #[test]
    fn a_higher_estimate_moves_an_offer_at_once() {
        let at = |last, now, height, base| {
            let view = View {
                now,
                height,
                base,
                ..VIEW
            };
            POLICY.step(last, &view)
        };
        assert_eq!(at(LAST, 1_001, 101, 20), LAST);
        let moved = at(LAST, 1_001, 101, 39);
        let since = (moved.since, moved.height);
        assert_eq!((moved.offer, since), (39, (1_000, Some(100))));
        // One that is twice as high was never tried.
        let new = at(LAST, 1_001, 101, 40);
        assert_eq!((new.offer, new.since, new.height), (40, 1_001, Some(101)));
        assert_eq!(at(LAST, 1_060, 101, 41).offer, 41);

        let mut last = LAST;
        for block in 1..=5_u8 {
            let (now, height) = (1_000 + 60 * i64::from(block), 100 + u64::from(block));
            last = at(last, now, height, 20 + u64::from(block));
        }
        assert_eq!(last.offer, 20 << 5);
    }

    /// From 20 to 400 sat/vB is a way of five doublings. With few blocks left,
    /// they share it once an offer has failed. One that stands has its share
    /// already, however often it is looked at. Only the last block is offered
    /// everything at once.
    #[test]
    fn the_blocks_that_are_left_share_the_way_to_the_most() {
        let next = |last, now, height, blocks| {
            let view = View {
                now,
                height,
                blocks: Some(blocks),
                ..VIEW
            };
            POLICY.step(last, &view).offer
        };
        for (blocks, stands, passed_over) in [
            (100, 20, 40),
            (6, 20, 40),
            (5, 20, 40),
            (3, 20, 80),
            (2, 20, 160),
            (1, 640, 640),
            (0, 640, 640),
        ] {
            assert_eq!(next(LAST, 1_001, 100, blocks), stands, "{blocks}");
            assert_eq!(next(LAST, 9_000, 100, blocks), stands, "{blocks}");
            assert_eq!(next(LAST, 1_060, 101, blocks), passed_over, "{blocks}");
            // Every block counts from here on, however short its offer stood.
            let at_once = if blocks <= 5 { passed_over } else { 20 };
            assert_eq!(next(LAST, 1_001, 101, blocks), at_once, "{blocks}");
        }
        // The spend alone: seven doublings to 400, from 4 as from 5.
        for (blocks, offer) in [(9, 4), (8, 4), (7, 10), (4, 10), (2, 40), (1, 640)] {
            assert_eq!(next(alone(4), 1_001, 100, blocks), offer, "{blocks}");
        }
        // A higher price is where the way begins anew.
        let base = View {
            now: 1_001,
            base: 30,
            blocks: Some(3),
            ..VIEW
        };
        assert_eq!(POLICY.step(LAST, &base).offer, 60);
        // At the most already.
        let most = Step { offer: 400, ..LAST };
        assert_eq!(next(most, 9_000, 100, 1), 400);
    }

    /// The refund can be in the block after the one that takes the median over
    /// the locktime: the sixth of the eleven newest headers with a later time.
    #[test]
    fn the_blocks_before_a_refund_are_counted_by_their_headers() {
        // The newest first, ten minutes apart, the newest at 6,000.
        let times: Vec<i64> = (0..11).map(|block| 6_000 - 600 * block).collect();
        for (locktime, blocks) in [
            (i64::MIN, 1),
            (2_999, 1),
            (3_000, 1),
            (3_599, 1),
            (3_600, 2),
            (5_400, 5),
            (5_999, 5),
            (6_000, 6),
            (6_599, 6),
            (6_600, 7),
            (12_000, 16),
        ] {
            assert_eq!(blocks_left(&times, locktime, BLOCK), blocks, "{locktime}");
            // Counted out: with a block every ten minutes from here on.
            let mut times = times.clone();
            let mut counted = 0;
            loop {
                let mut sorted = times[..MEDIAN_OF].to_vec();
                sorted.sort_unstable();
                if sorted[5] > locktime {
                    break;
                }
                times.insert(0, times[0] + BLOCK);
                counted += 1;
            }
            assert_eq!(counted.max(1), blocks, "{locktime}");
        }
        // Five are over the locktime, and the newest is not: its miner's clock
        // is late. The next block takes the median over all the same.
        let late = [
            350, 1_400, 1_260, 1_200, 1_090, 1_030, 300, -300, -900, -1_500, -2_100,
        ];
        assert_eq!(blocks_left(&late, 1_000, BLOCK), 1);
        // Four are over it, two hours ahead of the honest clocks. Two more like
        // them are enough, although the newest is ten blocks away from it.
        let ahead = [
            3_600, 10_200, 10_200, 10_200, 10_200, 2_400, 1_800, 1_200, 600, 0, -600,
        ];
        assert_eq!(blocks_left(&ahead, 10_000, BLOCK), 2);
        // The newest is late, and none is over it.
        let behind = [
            2_000, 6_000, 5_400, 4_800, 4_200, 3_600, 3_000, 2_400, 1_800, 1_200, 600,
        ];
        assert_eq!(blocks_left(&behind, 6_600, BLOCK), 7);
        // Two seconds apart, as on regtest, and with a chain that is young.
        assert_eq!(blocks_left(&times, 6_100, 2), 56);
        assert_eq!(blocks_left(&[6_000, 5_400, 4_800], 5_000, BLOCK), 1);
        assert_eq!(blocks_left(&[6_000, 5_400, 4_800], 6_000, BLOCK), 2);
        assert_eq!(blocks_left(&[6_000], 7_200, BLOCK), 3);
        // No header at all, and a spacing of nothing.
        assert_eq!(blocks_left(&[], 6_000, 0), 1);
    }

    /// Blocks come at random, one every ten minutes on average, and none takes
    /// the claim. However late the climb begins, and however the blocks fall,
    /// the last one before the refund is offered all that Bob allows, and an
    /// offer that is higher than before comes only with a reason.
    #[test]
    fn the_last_block_is_offered_all_that_bob_allows() {
        let mut random = 0x9e37_79b9_7f4a_7c15_u64;
        let mut gap = || {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            let uniform = (random >> 11) as f64 / (1_u64 << 53) as f64;
            (-600.0 * (1.0 - uniform).ln()).max(1.0) as i64
        };
        for most in [369, 183_823] {
            for window in [-3_600, 0, 1_800, 3_600, 7_200] {
                for _ in 0..200 {
                    let start = 1_000_000;
                    let locktime = start + window;
                    let mut times = vec![start - gap()];
                    for _ in 1..MEDIAN_OF {
                        times.push(times.last().unwrap() - gap());
                    }
                    let median = |times: &[i64]| {
                        let mut newest = times[..MEDIAN_OF].to_vec();
                        newest.sort_unstable();
                        newest[MEDIAN_OF / 2]
                    };
                    if median(&times) > locktime {
                        continue;
                    }
                    let mut last = Step {
                        since: start,
                        height: Some(0),
                        ..alone(6)
                    };
                    let (mut now, mut next, mut height) = (start, start + gap(), 0);
                    loop {
                        let view = View {
                            now,
                            height,
                            base: 10,
                            most,
                            blocks: Some(blocks_left(&times, locktime, BLOCK)),
                        };
                        let step = Bump {
                            after: 600,
                            ..POLICY
                        }
                        .step(last, &view);
                        assert!(step.offer >= last.offer);
                        last = step;
                        now += 10;
                        if now < next {
                            continue;
                        }
                        // The block passes the claim over.
                        times.insert(0, next);
                        height += 1;
                        next += gap();
                        if median(&times) > locktime {
                            break;
                        }
                    }
                    assert!(last.offer >= most, "{most} {window}: {last:?}");
                }
            }
        }
    }

    /// Only a wallet's key-path signature of the same child is taken.
    #[test]
    fn a_child_is_signed_by_its_key_alone() {
        use bitcoin::consensus::serialize;

        let unsigned = child(Txid::from_byte_array([9; 32]), 0, 100_000, script(), 2_460).unwrap();
        let signed = |change: fn(&mut Transaction)| {
            let mut signed = unsigned.clone();
            signed.input[0].witness = Witness::from_slice(&[[7; 64]]);
            change(&mut signed);
            signed_child(&unsigned, &serialize(&signed)).is_some()
        };
        assert!(signed(|_| ()));
        assert!(!signed(|child| child.input[0].witness = Witness::new()));
        // A signature of a script leaf, with the script and its proof.
        assert!(!signed(|child| {
            child.input[0].witness = Witness::from_slice(&[&[7; 64][..], &[1; 34], &[2; 33]]);
        }));
        // With a hash type that is not the default.
        assert!(!signed(
            |child| child.input[0].witness = Witness::from_slice(&[[7; 65]])
        ));
        assert!(!signed(|child| child.output[0].value -= Amount::from_sat(1)));
        assert!(!signed(|child| child.input.push(child.input[0].clone())));
        assert!(signed_child(&unsigned, b"no transaction").is_none());
    }

    #[test]
    fn estimates_convert_to_whole_sats_per_vbyte() {
        assert_eq!(sat_per_vbyte(0.00001), Some(1));
        assert_eq!(sat_per_vbyte(0.000_123_45), Some(13));
        assert_eq!(sat_per_vbyte(0.0002), Some(20));
        // Whole feerates stay whole.
        for whole in 1..2000_u64 {
            assert_eq!(
                sat_per_vbyte(whole as f64 / 100_000.0),
                Some(whole),
                "{whole}"
            );
        }
        // Below one sat per vbyte rounds up to the relay minimum.
        assert_eq!(sat_per_vbyte(0.000_000_01), Some(1));
        for unusable in [0.0, -0.0001, f64::NAN, f64::INFINITY, 100.0] {
            assert_eq!(sat_per_vbyte(unusable), None, "{unusable}");
        }
        // An estimate of a million sat per vbyte is the most one is taken.
        assert_eq!(sat_per_vbyte(10.0), Some(1_000_000));
        assert_eq!(sat_per_vbyte(10.000_01), None);
    }

    /// The child pays for the parent's share of the package feerate as well
    /// as its own, and never less than one sat per vbyte of its own.
    #[test]
    fn the_child_lifts_the_package_to_the_target() {
        // A claim of 150 vB that pays 150 sat, and a child of 111 vB.
        let fee = child_fee(150, 150, 111, 10);
        assert_eq!(fee, 10 * 261 - 150);
        assert_eq!(package_feerate(150, 150, 111, fee), 10);
        // A parent that already pays enough still needs a relayable child.
        assert_eq!(child_fee(150, 10_000, 111, 2), 111);
        // Sizes and feerates beyond any real transaction saturate.
        assert_eq!(child_fee(u64::MAX, 1, 111, u64::MAX), u64::MAX - 1);
    }

    #[test]
    fn the_fee_stays_within_the_cap_and_above_dust() {
        let fee = |value, target| capped_fee(&POLICY, 150, 150, 111, value, target);
        assert_eq!(fee(100_000, 10), Some(2_460));
        assert_eq!(fee(100_000, 1_000), Some(20_000));
        // The output keeps at least the dust limit.
        assert_eq!(fee(5_000, 1_000), Some(5_000 - DUST_SAT));
        // A child that can pay just one sat per vbyte of its own.
        assert_eq!(fee(DUST_SAT + 111, 10), Some(111));
        // Too small to pay a relayable child at all.
        assert_eq!(fee(DUST_SAT + 100, 10), None);
        assert_eq!(fee(100, 10), None);
    }

    #[test]
    fn a_child_spends_only_the_claim_output() {
        let parent = Txid::from_byte_array([9; 32]);
        let unsigned = child(parent, 0, 100_000, script(), 2_460).unwrap();
        assert_eq!(unsigned.input.len(), 1);
        assert_eq!(
            unsigned.input[0].previous_output,
            OutPoint {
                txid: parent,
                vout: 0
            }
        );
        assert!(unsigned.input[0].sequence.is_rbf());
        assert_eq!(unsigned.output.len(), 1);
        assert_eq!(unsigned.output[0].value.to_sat(), 100_000 - 2_460);
        // One P2TR key-path input and one P2TR output.
        assert_eq!(signed_vsize(&unsigned), 111);
        assert_eq!(fee_of_child(&unsigned, parent, 0, 100_000), Some(2_460));
        // Not a child of this output.
        assert_eq!(fee_of_child(&unsigned, parent, 1, 100_000), None);
        let other = Txid::from_byte_array([8; 32]);
        assert_eq!(fee_of_child(&unsigned, other, 0, 100_000), None);
        // A second input, or outputs worth more than the claim output, is
        // no child of it.
        let mut two = unsigned.clone();
        two.input.push(TxIn {
            previous_output: OutPoint {
                txid: other,
                vout: 0,
            },
            ..unsigned.input[0].clone()
        });
        assert_eq!(fee_of_child(&two, parent, 0, 100_000), None);
        assert_eq!(fee_of_child(&unsigned, parent, 0, 90_000), None);
        // The output may keep exactly the dust limit, and no less.
        let smallest = child(parent, 0, 1_000, script(), 1_000 - DUST_SAT).unwrap();
        assert_eq!(smallest.output[0].value.to_sat(), DUST_SAT);
        assert_eq!(
            child(parent, 0, 1_000, script(), 1_000 - DUST_SAT + 1),
            None
        );
    }
}
