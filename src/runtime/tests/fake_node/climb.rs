//! What a bump pays, on the model of a Bitcoin node in `core.rs`: after an
//! outage, a restart or a slow block, and with few blocks left.

use bitcoin::{
    Address, Amount, OutPoint, Transaction, Txid, absolute::LockTime, address::NetworkUnchecked,
    hashes::Hash as _,
};

use super::{
    core::{Core, notes, swap_on_core},
    outage::Swap,
    *,
};
use crate::{
    runtime::bump::{self, Bump, package_feerate},
    session::{
        agreement::BitcoinAgreement,
        tests::bitcoin_swap::{bitcoin_agreement, signet_agreement},
        v1b,
    },
};

/// The claim of the tests and the child of a bump, in vbytes.
const CLAIM: u64 = v1b::CLAIM_VSIZE;
const BOTH: u64 = CLAIM + 111;

/// The defaults of `run` with `--bump-feerate 10`.
fn policy(output: u64) -> Bump {
    Bump {
        after: 600,
        feerate: 10,
        max_fee_sat: output / 2,
    }
}

/// Bob from the moment he learned `t` until his bitcoin is final.
struct Claim {
    swap: Swap,
    core: Arc<Mutex<Core>>,
    /// When he learned it. The times of the tests count from here.
    at: i64,
    policy: Bump,
    /// What the claim leaves him before a bump.
    output: u64,
    /// How far the clocks of his Bitcoin node and of his own are ahead.
    node_ahead: i64,
    bob_ahead: i64,
    bob: Option<Runtime<Mailbox>>,
    notes: Vec<String>,
}

impl Claim {
    fn new(amount_sat: u64) -> Self {
        let mut agreement = signet_agreement();
        agreement.bitcoin.amount_sat = amount_sat;
        Self::with(agreement)
    }

    fn with(agreement: BitcoinAgreement) -> Self {
        let output = agreement.bitcoin.amount_sat - agreement.bitcoin.fee_sat;
        let (swap, core) = swap_on_core(agreement, true, 1_800_000_000 - 960);
        let at = swap.early();
        let id = swap.bob_creates(at);
        swap.entry_is_live(id, at + 1, at + 1);
        swap.bob_learns_t(id, at + 2);
        Self {
            swap,
            core,
            at,
            policy: policy(output),
            output,
            node_ahead: 0,
            bob_ahead: 0,
            bob: None,
            notes: Vec::new(),
        }
    }

    fn core(&self) -> std::sync::MutexGuard<'_, Core> {
        self.core.lock().unwrap()
    }

    /// Set every clock to `second`.
    fn clock(&self, second: i64) {
        self.swap.node.lock().unwrap().now = (self.at + second) as u64;
        self.core().now = self.at + second + self.node_ahead;
    }

    /// One round of Bob's, who starts if he does not run.
    fn round(&mut self, second: i64) {
        self.clock(second);
        let now = self.at + second + self.bob_ahead;
        if self.bob.is_none() {
            let mut bob = self.swap.start_at(Role::Bob, now).unwrap();
            bob.bump_spends(self.policy);
            self.bob = Some(bob);
        }
        let bob = self.bob.as_mut().unwrap();
        let _ = bob.round(now);
        for note in notes(bob) {
            self.notes.push(format!("+{second} s: {note}"));
        }
    }

    /// Rounds every 100 seconds, and a block every ten minutes, from `from`
    /// until `to` or until a block has spent the bitcoin.
    fn run(&mut self, from: i64, to: i64) {
        for second in (from..to).step_by(100) {
            self.round(second);
            if second % 600 < 100 {
                self.mine(second);
            }
            if self.spent() {
                return;
            }
        }
    }

    fn mine(&self, second: i64) {
        self.core().mine(self.at + second);
    }

    fn funding(&self) -> OutPoint {
        OutPoint::new(Txid::from_byte_array(self.swap.txid), 0)
    }

    fn spent(&self) -> bool {
        self.core().spent_in_a_block(self.funding())
    }

    /// The feerate of the claim in the mempool with its child, or alone.
    fn offers(&self) -> Option<u64> {
        let core = self.core();
        let claim = core.spender(self.funding())?;
        let fee = core.fee(&core.mempool[&claim]).unwrap();
        Some(match core.spender(OutPoint::new(claim, 0)) {
            Some(child) => {
                let child = core.fee(&core.mempool[&child]).unwrap();
                package_feerate(CLAIM, fee, BOTH - CLAIM, child)
            }
            None => package_feerate(CLAIM, fee, 0, 0),
        })
    }

    /// What Bob paid for a bump of the claim that is in the chain. `None` if
    /// the bitcoin went to Alice, or nowhere yet.
    fn paid(&self) -> Option<u64> {
        let core = self.core();
        let spender = |output| {
            let mut all = core.blocks.iter().flat_map(|block| &block.txdata);
            all.find(|tx| tx.input[0].previous_output == output)
        };
        let claim = spender(self.funding())?;
        if claim.lock_time != LockTime::ZERO {
            return None;
        }
        let child = spender(OutPoint::new(claim.compute_txid(), 0));
        Some(child.map_or(0, |child| self.output - child.output[0].value.to_sat()))
    }

    /// Alice's refund, which pays `fee` in all.
    fn refund(&self, fee: u64) -> Transaction {
        let alice = Keystore::open(&self.swap.folders[Role::Alice as usize]).unwrap();
        let mut agreement = self.swap.agreement.clone();
        agreement.bitcoin.fee_sat = fee;
        let funding = &self.swap.funding;
        let refund = v1b::sign_refund(&agreement, funding, alice.bitcoin_secret(), &[7; 32]);
        bitcoin::consensus::deserialize(&refund.unwrap()).unwrap()
    }

    /// How often the node was asked for `method`.
    fn asked(&self, method: &str) -> usize {
        let core = self.core();
        core.calls.iter().filter(|(name, _)| name == method).count()
    }

    /// When Alice's refund becomes valid if blocks come every ten minutes:
    /// the median time past is five blocks behind.
    fn deadline(&self) -> i64 {
        i64::from(self.swap.agreement.bitcoin.locktime) + 3_000 - self.at
    }
}

/// What the child pays for `feerate` in all, next to the claim's 1,000 sat.
const fn child_for(feerate: u64) -> u64 {
    feerate * BOTH - 1_000
}

/// Bob's node is away for hours, from the moment his claim is out. Nothing
/// was tried meanwhile but the claim alone, at 6 sat/vB. He pays what he would
/// have paid without the outage, whatever is at stake: 24 sat/vB, the second
/// step, for a place that costs 20.
#[test]
fn an_outage_makes_no_bump_dearer() {
    for amount_sat in [200_000, 5_000_000] {
        for outage in [0, 4_500, 7_200] {
            let mut claim = Claim::new(amount_sat);
            claim.core().market = 20;
            claim.round(3);
            claim.core().down = outage > 0;
            claim.run(100, outage);
            claim.core().down = false;
            claim.run(outage.max(100), outage + 6_000);
            assert_eq!(claim.paid(), Some(child_for(24)), "{:#?}", claim.notes);
            // Every child of a run pays the same change output.
            assert_eq!(claim.asked("getrawchangeaddress"), 1);
        }
    }
}

/// The same for Alice, whose refund has no deadline at all. The node went
/// away before it had seen her refund.
#[test]
fn an_outage_does_not_make_a_refund_dearer() {
    for outage in [0, 7_200] {
        let mut agreement = signet_agreement();
        agreement.bitcoin.amount_sat = 200_000;
        let (swap, core) = swap_on_core(agreement, true, 1_800_000_000 - 960);
        swap.alice_funds();
        let start = i64::from(swap.agreement.bitcoin.locktime) - 600;
        for index in 0..11 {
            let mut core = core.lock().unwrap();
            core.block(start - 600 * (11 - index), Vec::new());
            core.market = 15;
        }
        let mut alice = swap.start_at(Role::Alice, start).unwrap();
        alice.bump_spends(policy(199_000));
        let funding = OutPoint::new(Txid::from_byte_array(swap.txid), 0);
        let (mut away_until, mut now) = (None, start);
        while !core.lock().unwrap().spent_in_a_block(funding) {
            swap.node.lock().unwrap().now = now as u64;
            core.lock().unwrap().now = now;
            let _ = alice.round(now);
            let mut node = core.lock().unwrap();
            let sends = alice.journal.prepared_sends();
            if away_until.is_none()
                && sends
                    .iter()
                    .any(|send| send.intent == Intent::RefundBitcoin)
            {
                away_until = Some(now + outage);
                node.mempool.clear();
            }
            node.down = away_until.is_some_and(|until| now < until);
            if (now - start) % 600 == 0 {
                node.mine(now);
            }
            now += 100;
            assert!(now < start + 100_000);
        }
        let core = core.lock().unwrap();
        let mut all = core.blocks.iter().flat_map(|block| &block.txdata);
        let refund = all
            .find(|tx| tx.input[0].previous_output == funding)
            .unwrap();
        let output = OutPoint::new(refund.compute_txid(), 0);
        let mut all = core.blocks.iter().flat_map(|block| &block.txdata);
        let child = all.find(|tx| tx.input[0].previous_output == output);
        let kept = child.unwrap().output[0].value.to_sat();
        // 28 sat/vB for the refund of 138 vB and its child: the refund alone
        // pays 7, and the first child offered 14.
        assert_eq!(199_000 - kept, 28 * (138 + 111) - 1_000, "{outage}");
    }
}

/// While no block comes, nothing says that the price is too low. Only the
/// least that the policy asks for goes by time alone.
#[test]
fn a_slow_block_makes_no_bump_dearer() {
    let mut claim = Claim::new(200_000);
    claim.core().market = 25;
    for second in (3..9_000).step_by(100) {
        claim.round(second);
        let expected = if second < 600 { 6 } else { 10 };
        assert_eq!(claim.offers(), Some(expected), "{second}");
    }
    claim.mine(9_000);
    claim.round(9_001);
    assert_eq!(claim.offers(), Some(20));
    for second in (9_100..12_000).step_by(100) {
        claim.round(second);
        assert_eq!(claim.offers(), Some(20), "{second}");
    }
    claim.mine(12_000);
    claim.round(12_001);
    claim.mine(12_010);
    assert_eq!(claim.paid(), Some(child_for(40)));
}

/// The claim alone pays more than the policy asks for, and more than the next
/// block does. That block is slow, as more than every third one is.
#[test]
fn a_claim_that_pays_enough_needs_no_child() {
    for (fee_sat, market) in [(5_000, 20), (10_000, 40), (20_000, 80)] {
        for block in [500, 700, 9_000] {
            let mut agreement = signet_agreement();
            agreement.bitcoin.amount_sat = 200_000;
            agreement.bitcoin.fee_sat = fee_sat;
            let mut claim = Claim::with(agreement);
            claim.core().market = market;
            for second in (3..block).step_by(50) {
                claim.round(second);
            }
            claim.mine(block);
            assert_eq!(
                claim.paid(),
                Some(0),
                "{fee_sat} {block} {:#?}",
                claim.notes
            );
        }
    }
    // A block passes it over. Then it takes twice as much.
    let mut agreement = signet_agreement();
    agreement.bitcoin.amount_sat = 200_000;
    agreement.bitcoin.fee_sat = 5_000;
    let mut claim = Claim::with(agreement);
    claim.core().market = 1_000;
    claim.run(3, 1_000);
    assert_eq!(claim.offers(), Some(62));
}

/// Bob allows less for a bump than what lifts his claim over what it pays
/// alone. Such a child would be paid for nothing.
#[test]
fn a_child_that_lifts_nothing_is_not_sent() {
    for (most, sent) in [(3_000, false), (3_432, false), (3_704, true)] {
        let mut agreement = signet_agreement();
        agreement.bitcoin.amount_sat = 1_000_000;
        agreement.bitcoin.fee_sat = 5_000;
        let mut claim = Claim::with(agreement);
        claim.policy.max_fee_sat = most;
        claim.core().market = 1_000;
        claim.run(3, 2_000);
        // 32 sat/vB for both is 8,704 sat.
        let expected = if sent { 32 } else { 31 };
        assert_eq!(claim.offers(), Some(expected), "{most} {:#?}", claim.notes);
    }
}

/// A restart neither begins the climb again nor takes a step by itself: the
/// child in the mempool says how far it is, and since when.
#[test]
fn a_restart_goes_on_where_the_climb_stood() {
    let mut claim = Claim::new(200_000);
    claim.core().market = 1_000;
    claim.run(3, 1_200);
    assert_eq!(claim.offers(), Some(12));
    // A block has passed that over. None has come since the next offer.
    claim.round(1_203);
    assert_eq!(claim.offers(), Some(24));
    for second in [1_310, 1_600, 1_790, 2_100] {
        claim.bob = None;
        // Watched long enough to be sure that the node has caught up.
        for later in (second..second + 400).step_by(100) {
            claim.round(later);
        }
        assert_eq!(claim.offers(), Some(24), "{second}");
    }
    claim.bob = None;
    claim.mine(2_500);
    claim.round(2_510);
    assert_eq!(claim.offers(), Some(24));
    for second in [2_600, 2_700, 2_810] {
        claim.round(second);
    }
    assert_eq!(claim.offers(), Some(48), "{:#?}", claim.notes);
}

/// The clock of Bob's node is 40 minutes ahead of his own, and he starts again
/// while a child waits. Or his own clock was an hour ahead, and is set right.
/// Neither keeps the next offer back for longer than an offer stands.
#[test]
fn no_clock_holds_the_climb_up() {
    let mut confirmed = Vec::new();
    for (node_ahead, bob_ahead, restarts) in [(0, 0, true), (2_400, 0, true), (0, 3_600, false)] {
        let mut claim = Claim::new(200_000);
        (claim.node_ahead, claim.bob_ahead) = (node_ahead, bob_ahead);
        claim.core().market = 40;
        for second in (3..20_000).step_by(100) {
            if second > 1_250 {
                claim.bob_ahead = 0;
            }
            if restarts && second == 1_303 {
                claim.bob = None;
            }
            claim.round(second);
            if second % 600 < 100 {
                claim.mine(second);
            }
            if claim.spent() {
                confirmed.push(second);
                break;
            }
        }
    }
    // In the second case, how long the child has waited is not known. In the
    // third, the watch on the node begins again.
    assert!(confirmed[1] <= confirmed[0] + 600, "{confirmed:?}");
    assert!(confirmed[2] <= confirmed[0] + 600, "{confirmed:?}");
    // The same right after he journaled the claim.
    let mut claim = Claim::new(200_000);
    claim.bob_ahead = 3_600;
    claim.round(3);
    claim.bob_ahead = 0;
    claim.core().market = 1_000;
    claim.run(103, 1_300);
    assert_eq!(claim.offers(), Some(12), "{:#?}", claim.notes);
}

/// Bob's node builds its transaction index, and does not know the claim and
/// the child that a block holds. It refuses both, which says nothing about
/// their price. Then a reorganization brings them back to the mempool.
#[test]
fn a_claim_in_a_block_makes_no_bump_dearer() {
    for index in [true, false] {
        let mut claim = Claim::new(200_000);
        claim.core().index = index;
        claim.core().market = 10;
        for second in (3..703).step_by(100) {
            claim.round(second);
        }
        assert_eq!(claim.offers(), Some(10));
        claim.mine(704);
        assert!(claim.spent());
        for second in (803..3_103).step_by(100) {
            claim.round(second);
        }
        {
            let mut core = claim.core();
            core.market = 1_000;
            let tip = core.blocks.pop().unwrap();
            for tx in &tip.txdata[1..] {
                core.accept(tx, None).unwrap();
            }
            let time = core.now;
            core.block(time, Vec::new());
            core.block(time, Vec::new());
        }
        claim.round(3_103);
        claim.round(3_104);
        // One step, for the blocks that came meanwhile.
        assert_eq!(claim.offers(), Some(20), "{index} {:#?}", claim.notes);
    }
}

/// Bob pays more than his bump would, with a child of his own: one as large as
/// his bump's, or one with ten outputs. The climb goes on from there. To take
/// the place of the larger one, a child has to pay more than that in all.
#[test]
fn a_child_that_bob_sent_himself_counts() {
    for (outputs, next) in [(1_u64, 160), (10, 194)] {
        let mut claim = Claim::new(200_000);
        claim.core().market = 90;
        claim.run(3, 800);
        assert_eq!(claim.offers(), Some(12));
        let own = {
            let mut core = claim.core();
            let parent = core.spender(claim.funding()).unwrap();
            let child = core.spender(OutPoint::new(parent, 0)).unwrap();
            let mut child = core.mempool[&child].clone();
            child.output = vec![child.output[0].clone(); outputs as usize];
            let vsize = child.vsize() as u64;
            let kept = claim.output - (80 * (CLAIM + vsize) - 1_000);
            for output in &mut child.output {
                output.value = Amount::from_sat(kept / outputs);
            }
            child.output[0].value += Amount::from_sat(kept % outputs);
            assert_eq!(vsize, 111 + 43 * (outputs - 1));
            core.accept(&child, None).unwrap();
            child
        };
        // His stands until a block has passed it over.
        for second in [900, 1_100, 1_200, 1_500] {
            claim.round(second);
            assert!(claim.core().mempool.contains_key(&own.compute_txid()));
        }
        claim.mine(1_500);
        claim.run(1_600, 2_500);
        let paid = claim.paid().unwrap();
        assert_eq!((paid + 1_000) / BOTH, next, "{outputs} {:#?}", claim.notes);
    }
}

/// The mempool is full, and the node does not say from which price on it
/// takes a transaction. It refuses each step below that, which needs no block
/// to have failed. One that it takes then waits for a block as any other.
#[test]
fn a_step_that_the_node_refuses_waits_for_no_block() {
    let mut claim = Claim::new(200_000);
    claim.core().silent = Some("getmempoolinfo");
    claim.core().minimum = 35_000;
    claim.core().market = 1_000;
    let mut offers = Vec::new();
    for second in (3..4_000).step_by(100) {
        claim.round(second);
        // Refused at 10 sat/vB from second 303 on, and at 20 from 903 on.
        if second > 1_200 {
            claim.core().minimum = 15_000;
        }
        offers.push(claim.offers());
    }
    assert_eq!(offers[..13], [None; 13], "{:#?}", claim.notes);
    assert_eq!(offers[13..], [Some(20); 27], "{:#?}", claim.notes);
}

/// The claim pays more than the policy asks for, and the node refuses it all
/// the same, without a word on what it takes. Only more is left to try.
#[test]
fn a_claim_that_is_refused_at_a_good_price_offers_more() {
    let mut agreement = signet_agreement();
    agreement.bitcoin.amount_sat = 200_000;
    agreement.bitcoin.fee_sat = 2_000;
    let mut claim = Claim::with(agreement);
    claim.core().silent = Some("getmempoolinfo");
    claim.core().minimum = 20_000;
    for second in (3..503).step_by(100) {
        claim.round(second);
    }
    // 12 sat/vB alone.
    assert_eq!(claim.offers(), Some(24), "{:#?}", claim.notes);
}

/// Bob's node is away until about `blocks` before Alice can refund, and
/// nothing takes his claim. Returns when it is back.
fn late(amount_sat: u64, blocks: i64) -> (Claim, i64) {
    let mut claim = Claim::new(amount_sat);
    claim.core().market = 10_000_000;
    claim.round(3);
    claim.core().down = true;
    let back = claim.deadline() - 600 * blocks;
    let back = back - back % 600 + 100;
    claim.run(100, back);
    claim.core().down = false;
    (claim, back)
}

/// With few blocks left, an offer gets its share of the way once. Neither a
/// restart nor a minimum that stays below it gives it another one, and an
/// answer of the node's that is lost is no refusal.
#[test]
fn an_offer_that_stands_is_not_raised() {
    for (amount_sat, blocks) in [(200_000, 2), (100_000_000, 2), (100_000_000, 4)] {
        let (mut claim, back) = late(amount_sat, blocks);
        let mut second = back;
        // Watched for five minutes, then offered, and the answer is lost.
        claim.core().mute = Some("sendrawtransaction");
        for _ in 0..4 {
            claim.round(second);
            second += 100;
        }
        claim.core().mute = None;
        let offer = claim.offers().unwrap();
        assert!(offer > 10, "{:#?}", claim.notes);
        for later in [2, 4, 6] {
            claim.round(second + later);
            assert_eq!(claim.offers(), Some(offer), "lost {amount_sat} {blocks}");
        }
        for minimum in [11, 15, offer - 1] {
            second += 10;
            claim.core().minimum = 1_000 * minimum;
            claim.round(second);
            assert_eq!(
                claim.offers(),
                Some(offer),
                "{minimum} {amount_sat} {blocks}"
            );
        }
        for start in 0..3 {
            claim.bob = None;
            for _ in 0..5 {
                second += 100;
                claim.round(second);
            }
            assert_eq!(claim.offers(), Some(offer), "{start} {amount_sat} {blocks}");
        }
    }
}

/// On regtest a block comes when someone mines one, here every two seconds.
/// The few minutes until Alice can refund are many blocks then, and Bob's bump
/// does not hurry. With a block every ten minutes, there would be few.
#[test]
fn few_minutes_left_are_many_blocks_on_regtest() {
    for (apart, first) in [(2, 6), (600, 369)] {
        let mut agreement = bitcoin_agreement();
        // As `ptlc-swap terms` writes them for regtest.
        agreement.bitcoin.amount_sat = 200_000;
        agreement.timing.confirm = 40;
        agreement.timing.skew = 10;
        agreement.timing.alice_window = 90;
        agreement.timing.btc_confirm = 30;
        agreement.timing.btc_window = 60;
        agreement.bitcoin.locktime = (agreement.nom.expiry + 140) as u32;
        let mut claim = Claim::with(agreement);
        let locktime = i64::from(claim.swap.agreement.bitcoin.locktime) - claim.at;
        for block in 0..11 {
            // The newest is over the locktime where they are far apart.
            let newest = if apart == 2 { 2 } else { locktime + 5 * apart };
            claim.mine(newest - apart * (10 - block));
        }
        claim.round(3);
        assert_eq!(claim.offers(), Some(first), "{apart} {:#?}", claim.notes);
    }
}

/// A policy without a wait means no bump at all.
#[test]
fn a_bump_with_no_wait_never_comes() {
    let mut claim = Claim::new(200_000);
    claim.policy.after = 0;
    claim.core().market = 50;
    claim.run(3, 4_000);
    assert_eq!(claim.offers(), Some(6));
}

/// A child of 111 vB may pay more than the 0.1 BTC/kvB at which
/// `sendrawtransaction` stops by default: 1,110,000 sat. With enough at
/// stake, Bob's limit allows it.
#[test]
fn a_child_may_pay_more_than_the_node_s_fee_ceiling() {
    let mut claim = Claim::new(20_000_000);
    claim.policy.feerate = 5_000;
    claim.core().market = 6_000;
    claim.run(3, 6_000);
    assert_eq!(claim.paid(), Some(child_for(10_000)), "{:#?}", claim.notes);
    assert!(child_for(10_000) > 1_110_000);
    assert!(claim.core().refused.is_empty());
}

/// Bitcoin Core from 31.0 on, with `-txospenderindex`: while that index is
/// not synced, it cannot say that no child is there yet.
#[test]
fn an_index_that_is_being_built_stops_no_bump() {
    for index in [None, Some(true), Some(false)] {
        let mut claim = Claim::new(200_000);
        claim.core().market = 20;
        claim.core().spender_index = index;
        claim.run(3, 6_000);
        assert_eq!(claim.paid(), Some(child_for(24)), "{index:?}");
    }
}

/// Bob's node is away until few blocks are left before Alice can refund, and
/// a place in one costs 300 sat/vB. He takes larger steps then: single ones
/// from 10 sat/vB would come too late.
#[test]
fn a_climb_that_begins_late_takes_larger_steps() {
    for blocks in [1, 2, 3, 4] {
        let mut claim = Claim::new(200_000);
        claim.core().market = 300;
        claim.round(3);
        let refund = claim.refund(2_000);
        claim.core().down = true;
        let back = claim.deadline() - 600 * blocks;
        let back = back - back % 600 - 400;
        claim.run(100, back);
        assert!(!claim.spent());
        claim.core().down = false;
        for second in (back..claim.deadline() + 1_200).step_by(100) {
            claim.round(second);
            if second % 600 < 100 {
                let _ = claim.core().accept(&refund, None);
                claim.mine(second);
            }
        }
        let paid = claim.paid();
        assert!(paid.is_some(), "{blocks} {:#?}", claim.notes);
        assert!(paid.unwrap() >= child_for(300));
        assert!(paid.unwrap() <= claim.policy.max_fee_sat);
    }
}

/// The same with blocks that come at random, one every ten minutes on average,
/// from when Bob's node is back half an hour, an hour or an hour and a half
/// before the refund would open with regular ones. Alice refunds for all but a
/// twentieth of the bitcoin as soon as she can. `PTLC_LATE_RUNS` sets how many
/// runs there are of each.
///
/// Bob's engine watches the node for five minutes first. If the last block
/// before the refund comes by then, no bump could have helped. Nor could one
/// between two blocks that come at once, so it gets a round after each.
#[test]
fn no_late_climb_loses_the_bitcoin() {
    let runs = std::env::var("PTLC_LATE_RUNS").map_or(4, |runs| runs.parse::<u64>().unwrap());
    let mut unlucky = 0;
    for left in [1_800, 3_600, 5_400] {
        for seed in 1..=runs {
            let mut dice = Dice::new(seed);
            let mut gap = || {
                let uniform = dice.roll(1, 1 << 40) as f64 / (1_u64 << 40) as f64;
                (-600.0 * uniform.ln()).max(2.0) as i64
            };
            let mut claim = Claim::new(200_000);
            claim.core().market = 300;
            claim.round(3);
            let refund = claim.refund(190_000);
            let back = claim.deadline() - left;
            let mut next = gap();
            while next < back {
                claim.mine(next);
                next += gap();
            }
            let mut second = back;
            let mut offers = Vec::new();
            let mut last = 0;
            while !claim.spent() {
                while next <= second && !claim.spent() {
                    // Refused while the refund is not valid yet.
                    if claim.core().accept(&refund, None).is_err() {
                        offers.push(claim.offers().unwrap_or(0));
                        last = next;
                    }
                    claim.mine(next);
                    if !claim.spent() {
                        claim.round(next + 1);
                    }
                    next += gap();
                }
                if !claim.spent() {
                    claim.round(second);
                    second += 60;
                }
            }
            if claim.paid().is_none() {
                assert!(
                    last <= back + 360,
                    "{left} {seed}: back at +{back} s, the last block at +{last} s, {offers:?} {:#?}",
                    claim.notes
                );
                unlucky += 1;
            }
        }
    }
    assert!(unlucky <= runs, "{unlucky} of {}", 3 * runs);
}

/// As late as that, Bob starts again, and the clock of his node is 40 minutes
/// ahead of his own. The age of the child that he finds is no reason to wait.
#[test]
fn no_clock_costs_bob_the_bitcoin() {
    for node_ahead in [0, 2_400] {
        let mut claim = Claim::new(200_000);
        claim.node_ahead = node_ahead;
        claim.core().market = 60;
        let refund = claim.refund(190_000);
        let deadline = claim.deadline();
        let start = deadline - deadline % 600 - 2_400;
        claim.round(3);
        for second in (603..start).step_by(600) {
            claim.mine(second);
        }
        let mut restarted = false;
        for second in (start..deadline + 3_000).step_by(100) {
            claim.round(second);
            if !restarted && claim.offers().is_some_and(|offer| offer > 6) {
                restarted = true;
                claim.bob = None;
            }
            if second % 600 < 100 {
                let _ = claim.core().accept(&refund, None);
                claim.mine(second);
            }
            if claim.spent() {
                break;
            }
        }
        assert!(
            restarted && claim.paid().is_some(),
            "{node_ahead} {:#?}",
            claim.notes
        );
    }
}

/// Bob's wallet locks itself exactly when his engine allows it to. His node is
/// away until half an hour before the locktime, and a place in a block costs
/// most of what he allows. Alice can refund an hour after the locktime.
#[test]
fn a_wallet_that_is_unlocked_as_asked_stays_so_until_the_refund() {
    let mut claim = Claim::new(200_000);
    let locktime = i64::from(claim.swap.agreement.bitcoin.locktime);
    let until = locktime + 3 * 3_600;
    claim.core().unlocked_until = Some(until);
    claim.round(3);
    let bob = claim.bob.as_mut().unwrap();
    assert_eq!(bob.spend_obstacle().unwrap(), None);
    claim.core().market = 300;
    let refund = claim.refund(190_000);
    let over = locktime - claim.at;
    let back = over - over % 600 - 1_800;
    for second in (603..back).step_by(600) {
        claim.mine(second);
    }
    for second in (back..over + 8_000).step_by(100) {
        claim.core().locked = claim.at + second >= until;
        claim.round(second);
        if second % 600 < 100 {
            let _ = claim.core().accept(&refund, None);
            claim.mine(second);
        }
        if claim.spent() {
            break;
        }
    }
    assert!(claim.paid().is_some(), "{:#?}", claim.notes);
}

/// Alice's refund is in the mempool already, for more than the claim pays.
/// Together with a child, the claim takes its place, and Bob does not wait for
/// a block to tell him that the first step was not enough. The refund alone is
/// half as large as the claim with its child, and the mempool compares
/// feerates: against one of 326 sat/vB, his 371 are enough. One of 434 stays,
/// though he pays more than half as much again in all.
#[test]
fn bob_outbids_a_refund_that_is_in_the_mempool() {
    for (refunds, outbid) in [(45_000, true), (60_000, false)] {
        let mut claim = Claim::new(200_000);
        claim.round(3);
        claim.core().down = true;
        let late = claim.deadline() + 700;
        let late = late - late % 600 + 100;
        claim.core().market = 1_000;
        claim.run(100, late);
        let refund = claim.refund(refunds);
        claim.core().accept(&refund, None).unwrap();
        assert!(claim.offers().is_some());
        claim.core().down = false;
        for second in (late..late + 400).step_by(100) {
            claim.round(second);
        }
        claim.core().market = 200;
        claim.mine(late + 400);
        let paid = outbid.then_some(claim.policy.max_fee_sat);
        assert_eq!(claim.paid(), paid, "{:#?}", claim.notes);
    }
}

/// A bump asks more of the wallet than a signature: a change output, and to
/// stay unlocked until the claim has to be in a block. A party that asked
/// for a bump commits to nothing without such a wallet.
#[test]
fn a_bump_needs_a_wallet_that_can_do_all_of_it() {
    // Three hours after the locktime.
    const OPENS: i64 = 1_800_021_600;
    let locktime = i64::from(signet_agreement().bitcoin.locktime);
    assert_eq!(locktime + 3 * 3_600, OPENS);
    type Change = fn(&mut Core);
    let cases: [(&str, Change, Option<&str>); 10] = [
        ("whole", |_| (), None),
        (
            "no change output",
            |core| core.change = None,
            Some("does not: Bitcoin RPC error -4"),
        ),
        (
            "another kind of change output",
            |core| core.change = Some("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_owned()),
            Some("does not: "),
        ),
        (
            "a change output on mainnet",
            |core| {
                let address: Address<NetworkUnchecked> =
                    core.change.take().unwrap().parse().unwrap();
                let output = address.assume_checked().script_pubkey();
                let there = Address::from_script(&output, bitcoin::Network::Bitcoin);
                core.change = Some(there.unwrap().to_string());
            },
            Some("does not: "),
        ),
        (
            "locked",
            |core| core.locked = true,
            Some("does not: Bitcoin RPC error -13"),
        ),
        // No bump takes such a signature: the child would be larger.
        (
            "signs with a leaf",
            |core| core.in_a_leaf = true,
            Some("does not: "),
        ),
        (
            "locks itself too early",
            |core| core.unlocked_until = Some(OPENS - 1),
            Some("locks itself at 2027-01-15 13:59:59 UTC, and has to be unlocked until"),
        ),
        (
            "late enough",
            |core| core.unlocked_until = Some(OPENS),
            None,
        ),
        ("not loaded yet", |core| core.loaded = false, None),
        (
            "not there",
            |core| (core.loaded, core.wallet_file) = (false, false),
            Some("does not: Bitcoin RPC error -18"),
        ),
    ];
    for (wallet, change, held) in cases {
        let (swap, core) = swap_on_core(signet_agreement(), true, 1_800_000_000 - 960);
        change(&mut core.lock().unwrap());
        let at = swap.early();
        let mut bob = swap.bob_may_create(at);
        bob.bump_spends(policy(99_000));
        let _ = bob.round(at + 1);
        let notes = notes(&mut bob).join("\n");
        assert_eq!(
            swap.contract_sends(),
            usize::from(held.is_none()),
            "{wallet}: {notes}"
        );
        let what = "holding CreateShort: the wallet that has to sign a bump of this party's claim";
        let expected = held.map(|held| format!("{what} {held}"));
        assert!(
            expected.is_none_or(|expected| notes.contains(&expected)),
            "{wallet}: {notes}"
        );
    }
}

/// Alice's refund has no deadline: she can unlock her wallet again when it
/// needs a bump. Her wallet only has to be able to sign one.
#[test]
fn alice_s_wallet_need_not_stay_unlocked() {
    for locked in [false, true] {
        let (swap, core) = swap_on_core(signet_agreement(), false, 1_800_000_000 - 3_000);
        let at = swap.agreement.alice_fund_deadline() - 300;
        swap.alice_may_fund(at);
        {
            let mut core = core.lock().unwrap();
            let funding: Transaction = bitcoin::consensus::deserialize(&swap.funding).unwrap();
            core.coins.insert(funding.input[0].previous_output, 200_000);
            core.wallet_funding = Some(swap.funding.clone());
            core.unlocked_until = Some(at + 60);
            core.locked = locked;
        }
        let mut alice = swap.start_at(Role::Alice, at).unwrap();
        alice.bump_spends(policy(99_000));
        let _ = alice.round(at);
        let sent = !core.lock().unwrap().mempool.is_empty();
        assert_eq!(sent, !locked, "{:?}", notes(&mut alice));
    }
}

/// Bob's node was started again while his claim waits, and has not loaded his
/// wallet.
#[test]
fn a_bump_loads_the_wallet_that_it_needs() {
    let mut claim = Claim::new(200_000);
    claim.core().market = 20;
    claim.run(3, 1_000);
    claim.core().loaded = false;
    claim.run(1_000, 6_000);
    assert_eq!(claim.paid(), Some(child_for(24)), "{:#?}", claim.notes);
}

/// A random source for the storm.
struct Dice(u64);

impl Dice {
    fn new(seed: u64) -> Self {
        let mut dice = Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        (0..8).for_each(|_| {
            dice.roll(0, 1);
        });
        dice
    }

    fn roll(&mut self, from: u64, to: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        from + self.0 % (to - from + 1)
    }

    fn one_in(&mut self, n: u64) -> bool {
        self.roll(1, n) == 1
    }

    fn pick<const N: usize>(&mut self, of: [u64; N]) -> u64 {
        of[self.roll(0, N as u64 - 1) as usize]
    }
}

/// What a storm does to Bob's node, apart from its blocks.
struct Weather {
    /// How often it goes away, and for how long at most.
    outage: (u64, u64),
}

/// Bob from the moment he learns `t` until his claim is two blocks deep,
/// through random blocks, prices, outages, restarts, lost mempools and
/// one-block reorganizations. Alice refunds as soon as she can, for a
/// quarter of the bitcoin.
fn storm(seed: u64, weather: &Weather) {
    let mut dice = Dice::new(seed);
    let mut agreement = signet_agreement();
    agreement.bitcoin.amount_sat = dice.pick([50_000, 200_000, 2_000_000, 20_000_000]);
    agreement.bitcoin.fee_sat = dice.pick([161, 500, 1_000, 2_000]);
    let quarter = agreement.bitcoin.amount_sat / 4;
    let mut claim = Claim::with(agreement);
    claim.policy.after = dice.pick([120, 300, 600]) as i64;
    claim.policy.feerate = dice.pick([2, 5, 10, 30]);
    let refund = claim.refund(quarter);
    let (mut next, mut away, mut stopped) = (300, 0, 0);
    let mut market = dice.roll(1, 60);
    // The highest price that anything asked for while the claim waited.
    let alone = package_feerate(CLAIM, claim.swap.agreement.bitcoin.fee_sat, 0, 0);
    let mut highest = claim.policy.feerate.max(2 * alone);
    let (mut dropped, mut deep, mut second) = (0, 0, 3);
    let mut lost_at = 0;
    while deep < 2 {
        if away <= second && dice.one_in(weather.outage.0) {
            away = second + dice.roll(60, weather.outage.1) as i64;
            claim
                .notes
                .push(format!("+{second} s: away until +{away} s"));
            // Miners read this node's mempool alone. Once that is lost, a
            // block passes over a claim that it has not seen.
            if dice.one_in(2) {
                dropped += i32::from(claim.offers().is_some());
                claim.core().mempool.clear();
            }
        }
        claim.core().down = away > second;
        if stopped <= second && dice.one_in(80) {
            stopped = second + dice.roll(1, 600) as i64;
            claim
                .notes
                .push(format!("+{second} s: Bob stops until +{stopped} s"));
            claim.bob = None;
        }
        if stopped <= second {
            claim.round(second);
        }
        if next <= second {
            next = second + 60 + dice.roll(0, 600) as i64;
            if dice.one_in(3) {
                next += dice.roll(0, 1_800) as i64;
            }
            market = (market + dice.roll(0, 20)).saturating_sub(10).clamp(1, 120);
            let mut core = claim.core();
            core.market = market;
            core.minimum = 1_000 * dice.roll(1, market);
            core.evict();
            if core.blocks.last().unwrap().txdata.len() > 1 && dice.one_in(3) {
                let tip = core.blocks.pop().unwrap();
                dropped += 1;
                if dice.one_in(2) {
                    for tx in &tip.txdata[1..] {
                        let _ = core.accept(tx, None);
                    }
                }
                let time = core.now - 1;
                core.block(time, Vec::new());
                core.prune();
            }
            let _ = core.accept(&refund, None);
            drop(core);
            claim.mine(second);
            let spent = claim.spent();
            claim.notes.push(format!(
                "+{second} s: a block at {market} sat/vB, spent: {spent}"
            ));
            if !spent {
                highest = highest.max(market);
                lost_at = 0;
            } else if lost_at == 0 {
                lost_at = second;
            }
        }
        deep = claim.core().depth_of_the_spend(claim.funding());
        second += 60;
        assert!(second < 200_000, "seed {seed}: {:#?}", claim.notes);
    }
    let Some(paid) = claim.paid() else {
        // His node was away, or had just come back, or he allowed too little.
        let fee_sat = claim.swap.agreement.bitcoin.fee_sat;
        let most = package_feerate(CLAIM, fee_sat, BOTH - CLAIM, claim.policy.max_fee_sat);
        assert!(
            lost_at <= away + 420 || lost_at <= stopped + 420 || highest > most,
            "seed {seed}: lost at +{lost_at} s, {:#?}",
            claim.notes
        );
        return;
    };
    // One step above what was asked for, and one more for each time that the
    // claim got lost without a fault of its price. Near the deadline, any
    // price is due.
    let at_most = (highest * 2 * BOTH) << dropped;
    let pressed = second > claim.deadline() - 17 * bump::BLOCK;
    assert!(
        paid <= at_most || pressed,
        "seed {seed}: paid {paid}, at most {at_most}: {:#?}",
        claim.notes
    );
}

/// `PTLC_STORM_RUNS` sets how many random runs there are, and
/// `PTLC_STORM_FROM` with which seed they begin.
#[test]
fn bob_gets_his_bitcoin_through_any_storm_at_a_fair_price() {
    let number =
        |name, default| std::env::var(name).map_or(default, |value| value.parse::<u64>().unwrap());
    let runs = number("PTLC_STORM_RUNS", 12);
    let first = number("PTLC_STORM_FROM", 1);
    for seed in first..first + runs {
        // Many short outages, or few long ones.
        let outage = [(60, 900), (150, 8_000)][(seed % 2) as usize];
        storm(seed, &Weather { outage });
    }
}
