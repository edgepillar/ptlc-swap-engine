//! Child-pays-for-parent for a party's own Bitcoin spend (v1b): Bob's claim
//! or Alice's refund.
//!
//! Alice's pre-signature fixes the claim's fee, so Bob cannot raise it by
//! replacing the claim. Each spend pays its party's own output key, though.
//! When the spend waits in the mempool too long, the party spends that
//! output with a child that pays for both: miners select the pair at its
//! package feerate. Each later step doubles what the last one paid, and a new
//! child replaces the last.
//!
//! The climb goes by what was tried, and not by the time that has passed. A
//! step has failed once a block came that did not take the spend. While no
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

/// When and how far a party bumps its own claim or refund while it waits
/// unconfirmed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Bump {
    /// Seconds the spend waits alone before the first step, and at least at
    /// each step.
    pub after: i64,
    /// The package feerate of the first step, in sat/vB. Later steps double
    /// it.
    pub feerate: u64,
    /// The most a child may pay.
    pub max_fee_sat: u64,
}

/// A step of the climb.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Step {
    /// The package feerate that it asks for, in sat/vB.
    pub feerate: u64,
    /// When it was first tried.
    pub since: i64,
    /// The height of the chain then. `None` once the step has failed without
    /// a later block: the node refused it.
    pub height: Option<u64>,
}

/// What the next step goes by.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct View {
    pub now: i64,
    /// The height of the chain.
    pub height: u64,
    /// Whether the first step is due: the spend has waited for
    /// [`Bump::after`], or the node refuses it on its own.
    pub first_due: bool,
    /// The feerate that the spend pays without a child, in sat/vB.
    pub alone: u64,
    /// The least package feerate that is worth trying now.
    pub base: u64,
    /// The highest one that the policy allows.
    pub most: u64,
    /// About how many more blocks can take the spend before the other party
    /// can take the output back. `None` if it never can.
    pub chances: Option<u64>,
}

impl View {
    /// How often a step doubles `feerate`, if `most` is to be reached: once,
    /// or more often if single steps would not get there in the blocks that
    /// are left.
    fn doublings(&self, feerate: u64, most: u64) -> u32 {
        let Some(chances) = self.chances else {
            return 1;
        };
        let missing = most.div_ceil(feerate.max(1)).max(1);
        let needed = missing.checked_next_power_of_two().map_or(64, u64::ilog2);
        let each = u64::from(needed).div_ceil(chances.max(1));
        u32::try_from(each).unwrap_or(64).max(1)
    }

    /// A step that begins now, at `feerate` doubled so often.
    fn step(&self, feerate: u64, doublings: u32) -> Step {
        let times = 1_u64 << doublings.min(63);
        Step {
            feerate: self.base.max(feerate.saturating_mul(times)),
            since: self.now,
            height: Some(self.height),
        }
    }
}

impl Bump {
    /// About how many blocks can still take a spend if the other party can
    /// take the output back in `left` seconds, and a block takes `block`
    /// seconds. The next one always can.
    pub fn chances(&self, left: i64, block: i64) -> u64 {
        let each = self.after.max(block).max(1);
        u64::try_from(left / each).unwrap_or(0) + 1
    }

    /// The step to be on after `last`, if there was one. `None` while the
    /// spend still waits alone.
    ///
    /// The first step asks for [`View::base`], or for twice what the spend
    /// has waited at in vain. A later one doubles the last, once that has had
    /// its time and a block has come that did not take the spend. Without
    /// such a block, nothing says that the price was too low. Only when few
    /// blocks are left does the climb not wait for one.
    pub fn step(&self, last: Option<Step>, view: &View) -> Option<Step> {
        let Some(last) = last else {
            let first = match view.base > view.alone {
                true => view.base,
                false => view.alone.saturating_mul(2),
            };
            // As if it doubled half of `first`: this step is a chance too.
            let more = view.doublings(first, view.most.saturating_mul(2)) - 1;
            return (view.first_due || more > 0).then(|| view.step(first, more));
        };
        let doublings = view.doublings(last.feerate, view.most);
        let passed_over = last.height != Some(view.height);
        if view.now - last.since >= self.after && (passed_over || doublings > 1) {
            return Some(view.step(last.feerate, doublings));
        }
        // Until then only a higher `base` moves the step. One that is twice
        // as high is a step of its own: no block has judged it yet.
        if view.base >= last.feerate.saturating_mul(2) {
            return Some(view.step(view.base, 0));
        }
        // A clock that was set back does not stretch a step.
        Some(Step {
            feerate: view.base.max(last.feerate),
            since: last.since.min(view.now),
            ..last
        })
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

    /// At height 100, for a spend that pays 2 sat/vB alone and has no
    /// deadline.
    const VIEW: View = View {
        now: 1_000,
        height: 100,
        first_due: true,
        alone: 2,
        base: 5,
        most: 400,
        chances: None,
    };

    const fn step(feerate: u64, since: i64, height: Option<u64>) -> Step {
        Step {
            feerate,
            since,
            height,
        }
    }

    /// The first step waits for its time. It asks for what the policy and
    /// the node say, and for more than the spend has waited at in vain.
    #[test]
    fn the_first_step_lifts_the_spend_over_what_it_pays_alone() {
        let first = |base, alone| {
            let view = View {
                base,
                alone,
                ..VIEW
            };
            let early = View {
                first_due: false,
                ..view
            };
            assert_eq!(POLICY.step(None, &early), None);
            POLICY.step(None, &view)
        };
        for (base, alone, feerate) in [(5, 2, 5), (5, 4, 5), (5, 5, 10), (5, 31, 62), (13, 0, 13)] {
            let expected = Some(step(feerate, 1_000, Some(100)));
            assert_eq!(first(base, alone), expected, "{base} {alone}");
        }
        assert_eq!(first(5, u64::MAX).unwrap().feerate, u64::MAX);
    }

    /// A step doubles once it has had its time and a block came that did not
    /// take the spend. An outage, or a slow block, makes it no more than
    /// that.
    #[test]
    fn a_step_doubles_once_a_block_has_passed_the_spend_over() {
        let after = |last, now, height| {
            let view = View {
                now,
                height,
                ..VIEW
            };
            POLICY.step(Some(last), &view).unwrap()
        };
        let last = step(20, 1_000, Some(100));
        assert_eq!(after(last, 1_059, 101), last);
        assert_eq!(after(last, 1_000_000, 100), last);
        assert_eq!(after(last, 1_060, 101), step(40, 1_060, Some(101)));
        assert_eq!(after(last, 1_000_000, 900), step(40, 1_000_000, Some(900)));
        // The node refused it.
        let refused = step(20, 1_000, None);
        assert_eq!(after(refused, 1_059, 101), refused);
        assert_eq!(after(refused, 1_060, 100), step(40, 1_060, Some(100)));
        // A clock that was set back by an hour does not stretch the step.
        let back = after(last, -2_600, 101);
        assert_eq!(back, step(20, -2_600, Some(100)));
        assert_eq!(after(back, -2_540, 101).feerate, 40);
        let most = step(u64::MAX - 1, 1_000, Some(100));
        assert_eq!(after(most, 1_060, 101).feerate, u64::MAX);
    }

    #[test]
    fn a_higher_estimate_moves_a_step_at_once() {
        let last = step(20, 1_000, Some(100));
        let at = |now, base| {
            let view = View {
                now,
                height: 101,
                base,
                ..VIEW
            };
            POLICY.step(Some(last), &view).unwrap()
        };
        assert_eq!(at(1_001, 19), last);
        assert_eq!(at(1_001, 39), step(39, 1_000, Some(100)));
        assert_eq!(at(1_001, 40), step(40, 1_001, Some(101)));
        assert_eq!(at(1_060, 39), step(40, 1_060, Some(101)));
        assert_eq!(at(1_060, 41), step(41, 1_060, Some(101)));
    }

    /// From 10 sat/vB, 365 is six doublings away. With fewer blocks left,
    /// each step takes a larger share of them, and does not wait for a block.
    #[test]
    fn the_climb_reaches_the_most_before_the_last_block() {
        let last = step(10, 1_000, Some(100));
        let next = |chances, height| {
            let view = View {
                now: 1_060,
                height,
                most: 365,
                chances: Some(chances),
                ..VIEW
            };
            POLICY.step(Some(last), &view).unwrap().feerate
        };
        for (chances, waits, passed_over) in [
            (100, 10, 20),
            (6, 10, 20),
            (5, 40, 40),
            (3, 40, 40),
            (2, 80, 80),
            (1, 640, 640),
            (0, 640, 640),
        ] {
            assert_eq!(next(chances, 100), waits, "{chances}");
            assert_eq!(next(chances, 101), passed_over, "{chances}");
        }

        // The first step goes out at once, and pays for the steps that are
        // missing: 5 to 400 takes seven.
        let first = |chances, first_due| {
            let view = View {
                first_due,
                chances: Some(chances),
                ..VIEW
            };
            POLICY.step(None, &view).map(|step| step.feerate)
        };
        assert_eq!((first(8, false), first(8, true)), (None, Some(5)));
        assert_eq!((first(7, false), first(7, true)), (Some(10), Some(10)));
        assert_eq!(first(1, false), Some(640));
        // At the most already, or past it.
        for feerate in [365, 500] {
            let last = step(feerate, 1_000, Some(100));
            let view = View {
                now: 2_000,
                most: 365,
                chances: Some(1),
                ..VIEW
            };
            assert_eq!(POLICY.step(Some(last), &view), Some(last));
        }
    }

    /// However many blocks are left when the climb begins, the child that
    /// waits for the last of them pays the most. No step takes more than its
    /// share of the way.
    #[test]
    fn no_climb_ends_below_the_most() {
        for (base, most) in [(1, 5), (5, 400), (10, 365), (10, 183_823), (400, 400)] {
            for blocks in 1..=30_u64 {
                let mut last = None;
                for block in 0..blocks {
                    let view = View {
                        now: 1_000 + 60 * i64::try_from(block).unwrap(),
                        height: 100 + block,
                        alone: 0,
                        base,
                        most,
                        chances: Some(blocks - block),
                        ..VIEW
                    };
                    let next = POLICY.step(last, &view).unwrap();
                    let share = u64::from((2 * most / base).next_power_of_two().ilog2());
                    let from = last.map_or(base, |last: Step| last.feerate);
                    let at_most = 1 << share.div_ceil(blocks);
                    assert!(next.feerate <= from * at_most, "{base} {most} {blocks}");
                    last = Some(next);
                }
                assert!(last.unwrap().feerate >= most, "{base} {most} {blocks}");
            }
        }
    }

    /// The next block is a chance in any case. Each later one takes ten
    /// minutes, or as long as a step does.
    #[test]
    fn blocks_that_are_left_are_counted_by_their_time() {
        for (left, block, chances) in [
            (-10_000, BLOCK, 1),
            (0, BLOCK, 1),
            (599, BLOCK, 1),
            (600, BLOCK, 2),
            (6_000, BLOCK, 11),
            (599, 0, 10),
            (i64::MAX, 0, 153_722_867_280_912_931),
        ] {
            assert_eq!(POLICY.chances(left, block), chances, "{left} {block}");
        }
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
