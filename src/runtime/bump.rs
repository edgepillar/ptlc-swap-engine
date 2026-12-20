//! Child-pays-for-parent for a party's own Bitcoin spend (v1b): Bob's claim
//! or Alice's refund.
//!
//! Alice's pre-signature fixes the claim's fee, so Bob cannot raise it by
//! replacing the claim. Each spend pays its party's own output key, though.
//! When the spend waits in the mempool too long, the party spends that
//! output with a child that pays for both: miners select the pair at its
//! package feerate. Each later step doubles the feerate, and a new child
//! replaces the last.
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

/// When and how far a party bumps its own claim or refund while it waits
/// unconfirmed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Bump {
    /// Seconds the spend may wait in the mempool before each step.
    pub after: i64,
    /// The package feerate of the first step, in sat/vB. Each later step
    /// doubles it.
    pub feerate: u64,
    /// The most a child may pay.
    pub max_fee_sat: u64,
}

impl Bump {
    /// The package feerate wanted once the spend has waited `waited`
    /// seconds, or `None` before the first step.
    pub fn target(&self, waited: i64) -> Option<u64> {
        self.target_from(self.feerate, waited)
    }

    /// As [`Bump::target`], with the first step at `base` instead of the
    /// configured feerate, for example the node's estimate.
    pub fn target_from(&self, base: u64, waited: i64) -> Option<u64> {
        if self.after <= 0 || waited < self.after {
            return None;
        }
        let steps = u32::try_from(waited / self.after - 1).unwrap_or(u32::MAX);
        Some(
            base.checked_shl(steps.min(63))
                .filter(|feerate| feerate >> steps.min(63) == base)
                .unwrap_or(u64::MAX),
        )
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

    #[test]
    fn each_step_doubles_the_feerate() {
        assert_eq!(POLICY.target(0), None);
        assert_eq!(POLICY.target(59), None);
        assert_eq!(POLICY.target(60), Some(5));
        assert_eq!(POLICY.target(119), Some(5));
        assert_eq!(POLICY.target(120), Some(10));
        assert_eq!(POLICY.target(240), Some(40));
        assert_eq!(POLICY.target(i64::MAX), Some(u64::MAX));
        let never = Bump { after: 0, ..POLICY };
        assert_eq!(never.target(1_000), None);
        // A higher estimate moves every step.
        assert_eq!(POLICY.target_from(13, 60), Some(13));
        assert_eq!(POLICY.target_from(13, 120), Some(26));
        assert_eq!(POLICY.target_from(13, 59), None);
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
