//! What a bump pays, on the model of a Bitcoin node in `core.rs`: after an
//! outage, a restart or a slow block, and with few blocks left.

use bitcoin::{
    Address, OutPoint, Transaction, Txid, absolute::LockTime, address::NetworkUnchecked,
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
        self.core().now = self.at + second;
    }

    /// One round of Bob's, who starts if he does not run.
    fn round(&mut self, second: i64) {
        self.clock(second);
        let now = self.at + second;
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
/// was tried meanwhile, so nothing has failed. He pays what he would have
/// paid without the outage, 20 sat/vB, whatever is at stake.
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
            assert_eq!(claim.paid(), Some(child_for(20)), "{:#?}", claim.notes);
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
        // 20 sat/vB for the refund of 138 vB and its child.
        assert_eq!(199_000 - kept, 20 * (138 + 111) - 1_000, "{outage}");
    }
}

/// While no block comes, nothing says that the price is too low.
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

/// A restart neither begins the climb again nor takes a step by itself: the
/// child in the mempool says how far it is, and since when.
#[test]
fn a_restart_goes_on_where_the_climb_stood() {
    let mut claim = Claim::new(200_000);
    claim.core().market = 1_000;
    claim.run(3, 1_300);
    assert_eq!(claim.offers(), Some(20));
    // The step began at the round after 1,200 seconds.
    for (second, expected) in [(1_310, 20), (1_600, 20), (1_790, 20), (2_100, 20)] {
        claim.bob = None;
        claim.round(second);
        // Watched long enough to be sure that the node has caught up.
        for later in (second..second + 400).step_by(100) {
            claim.round(later);
        }
        assert_eq!(claim.offers(), Some(expected), "{second}");
    }
    claim.bob = None;
    claim.mine(2_500);
    claim.round(2_510);
    assert_eq!(claim.offers(), Some(20));
    for second in [2_600, 2_700, 2_810] {
        claim.round(second);
    }
    assert_eq!(claim.offers(), Some(40), "{:#?}", claim.notes);
}

/// Bob pays more than his bump would, with a child of his own. The climb goes
/// on from there.
#[test]
fn a_child_that_bob_sent_himself_counts() {
    let mut claim = Claim::new(200_000);
    claim.core().market = 90;
    claim.run(3, 700);
    assert_eq!(claim.offers(), Some(10));
    let fee = child_for(80);
    {
        let mut core = claim.core();
        let parent = core.spender(claim.funding()).unwrap();
        let child = core.spender(OutPoint::new(parent, 0)).unwrap();
        let mut child = core.mempool[&child].clone();
        child.output[0].value = bitcoin::Amount::from_sat(claim.output - fee);
        core.accept(&child, None).unwrap();
    }
    claim.run(800, 1_300);
    assert_eq!(claim.offers(), Some(80));
    claim.run(1_300, 6_000);
    assert_eq!(claim.paid(), Some(child_for(160)), "{:#?}", claim.notes);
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

/// On regtest a block comes when someone mines one, so its average time says
/// nothing of how many are left.
#[test]
fn few_minutes_left_are_many_blocks_on_regtest() {
    let mut agreement = bitcoin_agreement();
    // From 10 sat/vB, all that a claim of one bitcoin may pay is sixteen
    // steps away, and Alice can refund in little more than two hours. At a
    // block every ten minutes, the first step would be 20.
    agreement.bitcoin.amount_sat = 100_000_000;
    let mut claim = Claim::with(agreement);
    claim.policy.after = 60;
    claim.core().market = 1_000;
    for second in [3, 40, 63] {
        claim.round(second);
    }
    assert_eq!(claim.offers(), Some(10));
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
        assert_eq!(claim.paid(), Some(child_for(20)), "{index:?}");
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

/// Alice's refund is in the mempool already, for more than the claim pays.
/// Together with a child that pays more than both, the claim takes its
/// place. Bob does not wait for a block to tell him that the first step was
/// not enough.
#[test]
fn bob_outbids_a_refund_that_is_in_the_mempool() {
    let mut claim = Claim::new(200_000);
    claim.round(3);
    claim.core().down = true;
    let late = claim.deadline() + 700;
    let late = late - late % 600 + 100;
    claim.core().market = 1_000;
    claim.run(100, late);
    let refund = claim.refund(60_000);
    claim.core().accept(&refund, None).unwrap();
    assert!(claim.offers().is_some());
    claim.core().down = false;
    for second in (late..late + 400).step_by(100) {
        claim.round(second);
    }
    claim.core().market = 200;
    claim.mine(late + 400);
    let paid = claim.paid();
    assert!(paid.is_some_and(|paid| paid > 59_000), "{:#?}", claim.notes);
}

/// A bump asks more of the wallet than a signature: a change output, and to
/// stay unlocked until the claim has to be in a block. A party that asked
/// for a bump commits to nothing without such a wallet.
#[test]
fn a_bump_needs_a_wallet_that_can_do_all_of_it() {
    const L: i64 = 1_800_010_800;
    assert_eq!(i64::from(signet_agreement().bitcoin.locktime), L);
    type Change = fn(&mut Core);
    let cases: [(&str, Change, Option<&str>); 9] = [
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
        (
            "locks itself too early",
            |core| core.unlocked_until = Some(L - 1),
            Some("locks itself at 2027-01-15 10:59:59 UTC, and has to be unlocked until"),
        ),
        ("late enough", |core| core.unlocked_until = Some(L), None),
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
    assert_eq!(claim.paid(), Some(child_for(20)), "{:#?}", claim.notes);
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
            }
        }
        deep = claim.core().depth_of_the_spend(claim.funding());
        second += 60;
        assert!(second < 200_000, "seed {seed}: {:#?}", claim.notes);
    }
    let paid = claim.paid();
    let paid = paid.unwrap_or_else(|| panic!("seed {seed}: lost, {:#?}", claim.notes));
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
