//! Whether a party's own Bitcoin spend (v1b), Bob's claim or Alice's refund,
//! could enter its node's mempool.
//!
//! The agreement fixes the spend's fee before any funds move. A node refuses
//! a transaction that pays less than its relay floor, which is a setting, or
//! less than its mempool's minimum, which rises while the mempool is full. A
//! child that pays for both lifts the spend over the minimum, but over the
//! floor only from Bitcoin Core 31.0 on. A party whose spend cannot go out
//! would lose what it locked, or could not get it back. So it asks its node
//! before it commits to the swap, and Bob again before he tells Alice of his
//! entry.
//!
//! The answer holds for that moment. A mempool can fill up later, and other
//! nodes can ask for more.

use bitcoin::{
    Address, ScriptBuf, Txid, address::NetworkUnchecked, consensus::serialize, hashes::Hash as _,
};

use super::{Runtime, RuntimeError, Transport, bump};
use crate::{
    btc::{LIFTS_OVER_FLOOR, RelayFees},
    session::{
        Role,
        agreement::Terms,
        status::utc,
        v1b::{self, BitcoinError},
    },
};

/// How long after the locktime a refund may still have to wait, in seconds.
/// The median time past is six blocks behind, or about an hour. In three hours,
/// fewer than six blocks come about once in 3,000 times.
const REFUND_OPENS: i64 = 3 * 60 * 60;

/// The virtual size of a bump's child: one key-path input, one P2TR output.
const CHILD_VSIZE: u64 = 111;

/// The least fee, in satoshis, of `vsize` at `sat_per_kvb`, as a node rounds
/// it.
fn least_fee(sat_per_kvb: u64, vsize: u64) -> u64 {
    sat_per_kvb.saturating_mul(vsize).div_ceil(1000)
}

/// Whether a node with these `fees` takes a spend of `vsize` that pays `fee`
/// on its own.
fn goes_alone(fees: RelayFees, vsize: u64, fee: u64) -> bool {
    fee >= least_fee(fees.least(), vsize)
}

/// Whether a node of this `version` takes such a spend together with a child
/// that pays at most `child_fee`.
fn goes_with_a_child(fees: RelayFees, version: u64, vsize: u64, fee: u64, child_fee: u64) -> bool {
    let lifted = version >= LIFTS_OVER_FLOOR || fee >= least_fee(fees.floor, vsize);
    let together = fee.saturating_add(child_fee);
    // The engine gives a child at least one sat per vbyte of its own.
    lifted && child_fee >= CHILD_VSIZE && goes_alone(fees, vsize + CHILD_VSIZE, together)
}

impl<T: Transport> Runtime<T> {
    /// The change output of the wallet that this run's bumps pay.
    pub(super) fn bump_output(&mut self) -> Result<ScriptBuf, RuntimeError> {
        if let Some(script) = &self.bump_output {
            return Ok(script.clone());
        }
        let Terms::V1b(agreement) = &self.terms else {
            return Err(RuntimeError::Keys);
        };
        let network = agreement.bitcoin.network.network();
        let address = self.nodes.bitcoin_on_chain()?.change_address()?;
        let script = address
            .parse::<Address<NetworkUnchecked>>()
            .ok()
            .and_then(|address| address.require_network(network).ok())
            .map(|address| address.script_pubkey())
            // A child's fee is set for a P2TR output.
            .filter(|script| script.is_p2tr())
            .ok_or(RuntimeError::BitcoinTransaction(BitcoinError::Review))?;
        Ok(self.bump_output.insert(script).clone())
    }

    /// Try all that a bump asks of the wallet: a change output, and a
    /// signature for a child of an output to `key`. That output does not
    /// exist.
    fn wallet_signs(&mut self, key: &[u8; 32], value: u64) -> Result<(), RuntimeError> {
        let change = self.bump_output()?;
        let script = ScriptBuf::from_bytes([&[0x51, 32][..], key].concat());
        let parent = [0x01; 32];
        let review = || RuntimeError::BitcoinTransaction(BitcoinError::Review);
        let child =
            bump::child(Txid::from_byte_array(parent), 0, value, change, 0).ok_or_else(review)?;
        let spent = [(parent, 0, script.as_bytes(), value)];
        let node = self.nodes.bitcoin_on_chain()?;
        let signed = node.sign_with_wallet(&serialize(&child), &spent)?;
        bump::signed_child(&child, &signed)
            .map(|_| ())
            .ok_or_else(review)
    }

    /// Why this party's own Bitcoin spend could not go out now, alone or
    /// with a bump's child, if it could not. A bump that this party asked
    /// for has to work in any case: its wallet has to sign for it.
    pub(super) fn spend_obstacle(&mut self) -> Result<Option<String>, RuntimeError> {
        let Terms::V1b(agreement) = &self.terms else {
            return Ok(None);
        };
        let leg = &agreement.bitcoin;
        let (fee, output) = (leg.fee_sat, leg.amount_sat - leg.fee_sat);
        let locktime = i64::from(leg.locktime);
        let fees = self.nodes.bitcoin()?.relay_fees()?;
        let (name, key, vsize, fees) = match self.role() {
            Role::Alice => (
                "refund",
                leg.alice_output_key,
                v1b::refund_vsize(leg.locktime),
                // Her refund has no deadline. It can wait for a mempool that
                // is full to empty, but not for the floor to fall.
                RelayFees {
                    minimum: fees.floor,
                    ..fees
                },
            ),
            Role::Bob => ("claim", leg.bob_output_key, v1b::CLAIM_VSIZE, fees),
        };
        let bump = self.bump.filter(|bump| bump.after > 0);
        if bump.is_some() {
            let wallet = format!("the wallet that has to sign a bump of this party's {name}");
            if let Err(error) = self.wallet_signs(&key, output) {
                return Ok(Some(format!("{wallet} does not: {error}")));
            }
            // A refund has no deadline: Alice can unlock her wallet again. A
            // claim may need a bump at any time until she can refund.
            let needed = locktime + REFUND_OPENS;
            if self.role() == Role::Bob
                && let Some(until) = self.nodes.bitcoin()?.unlocked_until()?
                && until < needed
            {
                return Ok(Some(format!(
                    "{wallet} locks itself at {}, and has to be unlocked until {} \
                     (`walletpassphrase`)",
                    utc(until),
                    utc(needed)
                )));
            }
        }
        if goes_alone(fees, vsize, fee) {
            return Ok(None);
        }
        let version = self.nodes.bitcoin()?.version()?;
        let most = output.saturating_sub(bump::DUST_SAT);
        let with = |child_fee: u64| goes_with_a_child(fees, version, vsize, fee, child_fee);
        if bump.is_some_and(|bump| with(bump.max_fee_sat.min(most))) {
            return Ok(None);
        }
        let help = match bump {
            _ if !with(most) => "",
            None => "; a bump (`--bump-feerate`) could pay the rest",
            Some(_) => "; a bump with a higher `--bump-max-sat` could pay the rest",
        };
        Ok(Some(format!(
            "this Bitcoin node takes this party's {name} only from {} sat on, and the agreed fee \
             is {fee} sat{help}",
            least_fee(fees.least(), vsize)
        )))
    }

    /// Whether this party's own Bitcoin spend could go out. It has to know
    /// before `step`, which commits it to the swap.
    pub(super) fn spend_goes_out(&mut self, step: &str) -> Result<bool, RuntimeError> {
        let Some(obstacle) = self.spend_obstacle()? else {
            return Ok(true);
        };
        self.notes.push(format!("holding {step}: {obstacle}"));
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn fees(floor: u64, minimum: u64) -> RelayFees {
        RelayFees { floor, minimum }
    }

    /// The least fees of a claim of 161 vB, at 1 sat/vB, at 0.1 sat/vB and
    /// while the mempool is full.
    #[test]
    fn a_spend_alone_pays_the_floor_and_the_minimum() {
        for (fees, least) in [
            (fees(1_000, 1_000), 161),
            (fees(100, 100), 17),
            (fees(100, 5_000), 805),
            // A node whose minimum reads as less than its floor.
            (fees(1_000, 0), 161),
            (fees(0, 0), 0),
        ] {
            assert!(goes_alone(fees, 161, least), "{fees:?}");
            assert!(least == 0 || !goes_alone(fees, 161, least - 1), "{fees:?}");
        }
    }

    /// Before 31.0, a child lifts a spend over the minimum of a full
    /// mempool, but not over the floor.
    #[test]
    fn a_child_lifts_over_the_floor_only_from_31_0_on() {
        let old = LIFTS_OVER_FLOOR - 1;
        let floor = fees(1_000, 1_000);
        assert!(!goes_with_a_child(floor, old, 161, 160, 50_000));
        assert!(goes_with_a_child(floor, old, 161, 161, 50_000));
        assert!(goes_with_a_child(floor, LIFTS_OVER_FLOOR, 161, 10, 50_000));
        // The mempool is full: 20 sat/vB, or 5,440 sat for the 272 vB.
        let full = fees(1_000, 20_000);
        for version in [old, LIFTS_OVER_FLOOR] {
            assert!(goes_with_a_child(full, version, 161, 1_000, 4_440));
            assert!(!goes_with_a_child(full, version, 161, 1_000, 4_439));
        }
        // The engine's child pays at least 1 sat/vB, also where the node
        // asks for less.
        let new = LIFTS_OVER_FLOOR;
        assert!(goes_with_a_child(fees(100, 100), new, 161, 10, 111));
        assert!(!goes_with_a_child(fees(100, 100), new, 161, 10, 110));
    }

    #[test]
    fn the_child_has_the_size_that_is_counted_for_it() {
        let script = ScriptBuf::from_bytes([&[0x51, 32][..], &[7; 32]].concat());
        let child = bump::child(Txid::from_byte_array([1; 32]), 0, 100_000, script, 500);
        assert_eq!(bump::signed_vsize(&child.unwrap()), CHILD_VSIZE);
    }
}
