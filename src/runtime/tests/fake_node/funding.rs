//! Alice's funding (v1b) on the model of a Bitcoin node in `core.rs`: the
//! coins of one that fails, another transaction in its place, and a refund by
//! hand. Then a spend of it that a reorganization drops while the node
//! builds its index.

use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut, Txid, Witness, hashes::Hash as _};

use super::{
    core::{Core, notes, swap_on_core},
    outage::Swap,
    *,
};
use crate::{
    runtime::funding::{RefundError, refund_by_hand},
    session::{tests::bitcoin_swap::bitcoin_agreement, v1b},
};

/// Alice on the model node, once Bob has accepted her offer.
struct Funder {
    swap: Swap,
    core: Arc<Mutex<Core>>,
    /// When she may fund. The times of the tests count from here.
    at: i64,
    alice: Option<Runtime<Mailbox>>,
    notes: Vec<String>,
}

impl Funder {
    /// Her wallet makes a funding that pays 2,000 sat, with 3,000 sat of
    /// change, after `change`.
    fn new(change: impl FnOnce(&mut Transaction)) -> Self {
        let (mut swap, core) = swap_on_core(bitcoin_agreement(), false, 1_800_000_000 - 3_000);
        let mut funding: Transaction = bitcoin::consensus::deserialize(&swap.funding).unwrap();
        funding.output.push(TxOut {
            value: Amount::from_sat(3_000),
            script_pubkey: ScriptBuf::from_bytes([&[0x51, 32][..], &[7; 32]].concat()),
        });
        change(&mut funding);
        swap.funding = bitcoin::consensus::serialize(&funding);
        swap.txid = funding.compute_txid().to_byte_array();
        let at = swap.agreement.alice_fund_deadline() - 300;
        swap.alice_may_fund(at);
        {
            let mut core = core.lock().unwrap();
            let coin = swap.agreement.bitcoin.amount_sat + 5_000;
            core.coins.insert(funding.input[0].previous_output, coin);
            core.wallet_funding = Some(swap.funding.clone());
        }
        Self {
            swap,
            core,
            at,
            alice: None,
            notes: Vec::new(),
        }
    }

    fn core(&self) -> std::sync::MutexGuard<'_, Core> {
        self.core.lock().unwrap()
    }

    fn round(&mut self, second: i64) -> Result<(), String> {
        let now = self.at + second;
        self.swap.node.lock().unwrap().now = now as u64;
        self.core().now = now;
        if self.alice.is_none() {
            self.alice = Some(self.swap.start_at(Role::Alice, now).unwrap());
        }
        let alice = self.alice.as_mut().unwrap();
        let outcome = alice.round(now).map(|_| ());
        self.notes.extend(notes(alice));
        outcome.map_err(|error| error.to_string())
    }

    /// Mine until the median time past is over the locktime.
    fn pass_the_locktime(&self) {
        let locktime = i64::from(self.swap.agreement.bitcoin.locktime);
        let mut core = self.core();
        for block in 1..=11 {
            core.mine(locktime + block);
        }
        assert!(core.median() > locktime);
    }

    /// Alice's own refund by hand, with no process of hers on the session.
    fn refund(&mut self, funding: Option<Txid>, fee: Option<u64>) -> Result<Txid, RefundError> {
        self.alice = None;
        by_hand(&self.swap, Role::Alice, funding, fee)
    }
}

fn by_hand(
    swap: &Swap,
    role: Role,
    funding: Option<Txid>,
    fee: Option<u64>,
) -> Result<Txid, RefundError> {
    let folder = &swap.folders[role as usize];
    let journal = SessionJournal::open(folder).unwrap();
    let keys = Keystore::open(folder).unwrap();
    let funding = funding.map(Txid::to_byte_array);
    refund_by_hand(&journal, &keys, &swap.bitcoin(), funding, fee).map(Txid::from_byte_array)
}

/// The wallet locks the coins that it chooses. A funding that fails gives
/// them back, or a few rounds with a locked wallet would leave none to fund
/// with.
#[test]
fn a_funding_that_fails_gives_its_coins_back() {
    let mut alice = Funder::new(|_| ());
    alice.core().locked = true;
    for second in 0..4 {
        let error = alice.round(second).unwrap_err();
        assert!(error.contains("walletpassphrase"), "{error}");
        assert!(alice.core().reserved.is_empty());
    }
    alice.core().locked = false;
    alice.round(5).unwrap();
    // Nothing else may spend the coins of one that is out.
    let core = alice.core();
    assert_eq!((core.mempool.len(), core.reserved.len()), (1, 1));
}

/// Alice's last moment to fund passes while her wallet still chooses coins.
/// Nothing goes out, and the coins are free again.
#[test]
fn a_funding_that_comes_too_late_gives_its_coins_back() {
    for late in [false, true] {
        let mut alice = Funder::new(|_| ());
        let last = alice.swap.agreement.alice_fund_deadline() - 1 - alice.at;
        if late {
            alice.core().wallet_takes = Duration::from_millis(2_100);
        }
        let _ = alice.round(last);
        let core = alice.core();
        let left = usize::from(!late);
        assert_eq!((core.mempool.len(), core.reserved.len()), (left, left));
        let said = alice.notes.join("\n");
        assert_eq!(said.contains("dropped FundBitcoin"), late, "{said}");
    }
}

/// Bob could not receive a funding of more than 30,000 bytes.
#[test]
fn a_funding_that_no_message_holds_gives_its_coins_back() {
    let mut alice = Funder::new(|funding| {
        funding.input[0].witness = Witness::from_slice(&[vec![1; v1b::MAX_FUNDING_BYTES]]);
    });
    let _ = alice.round(0);
    let core = alice.core();
    assert_eq!((core.mempool.len(), core.reserved.len()), (0, 0));
}

/// Anybody can give the signature of a legacy input its other form, and the
/// transaction with it another txid. Alice funds from no such coin.
#[test]
fn alice_funds_from_no_coin_whose_signature_the_txid_covers() {
    let mut alice = Funder::new(|funding| {
        funding.input[0].witness = Witness::new();
        funding.input[0].script_sig = ScriptBuf::from_bytes(vec![0x51]);
    });
    for second in 0..3 {
        let error = alice.round(second).unwrap_err();
        assert!(error.contains("a coin at a legacy address"), "{error}");
        assert!(alice.core().reserved.is_empty());
    }
    assert!(alice.core().mempool.is_empty());
    let journal = SessionJournal::view(&alice.swap.folders[Role::Alice as usize]).unwrap();
    assert!(journal.prepared_sends.is_empty());
}

/// Alice pays more for a slow funding with her wallet's `bumpfee`. Her output
/// comes on the chain under another txid, which neither Bob's claim nor her
/// session's refund spends. Her process says so, and she takes the bitcoin
/// back by hand once a refund is valid.
#[test]
fn a_funding_that_the_wallet_replaced_is_refunded_by_hand() {
    let mut alice = Funder::new(|_| ());
    alice.round(0).unwrap();
    let old = Txid::from_byte_array(alice.swap.txid);
    let new = {
        let mut core = alice.core();
        let mut other = core.mempool[&old].clone();
        other.output[1].value = Amount::from_sat(1_000);
        core.accept(&other, None).unwrap();
        assert!(!core.mempool.contains_key(&old));
        other.compute_txid()
    };
    for second in [100, 200, 300] {
        alice.notes.clear();
        let _ = alice.round(second);
        let said = alice.notes.join("\n");
        let short = &old.to_string()[..12];
        let expected = format!(
            "the wallet has put {new} in the place of the funding transaction {short}. This swap \
             cannot go on, and nobody else can take the bitcoin. After 2027-01-15 09:00:00 UTC, \
             stop this process and run `ptlc-swap refund --funding` with that txid"
        );
        assert!(said.contains(&expected), "{said}");
        assert!(!said.contains("broadcasting it again"), "{said}");
        let at = alice.at + second;
        alice.core().mine(at);
    }

    let early = alice.refund(Some(new), None).unwrap_err();
    assert!(matches!(early, RefundError::TooEarly(..)), "{early}");
    // Valid once the median time is over the locktime, not at it.
    let locktime = i64::from(alice.swap.agreement.bitcoin.locktime);
    for _ in 0..6 {
        alice.core().mine(locktime);
    }
    assert_eq!(alice.core().median(), locktime);
    let early = alice.refund(Some(new), None).unwrap_err();
    assert!(matches!(early, RefundError::TooEarly(..)), "{early}");
    alice.pass_the_locktime();
    // Without its index, the node does not know the transaction any more.
    alice.core().index = false;
    let refund = alice.refund(Some(new), None).unwrap();
    let output = |alice: &Funder, refund| alice.core().mempool[&refund].output[0].clone();
    let leg = alice.swap.agreement.bitcoin.clone();
    let paid = output(&alice, refund);
    assert_eq!(paid.value.to_sat(), leg.amount_sat - leg.fee_sat);
    assert_eq!(paid.script_pubkey.as_bytes()[2..], leg.alice_output_key);

    // It waits too long: she pays more, and that takes its place.
    let dearer = alice.refund(Some(new), Some(9_000)).unwrap();
    assert_eq!(
        output(&alice, dearer).value.to_sat(),
        leg.amount_sat - 9_000
    );
    assert_eq!(alice.core().mempool.len(), 1);
    alice.pass_the_locktime();
    assert!(alice.core().mined(&dearer).is_some());
    let spent = alice.refund(Some(new), None).unwrap_err();
    assert!(matches!(spent, RefundError::NotUnspent(_)), "{spent}");
}

/// The wallet spent the coins of the funding for something else.
#[test]
fn a_funding_that_was_replaced_by_none_locks_nothing() {
    let mut alice = Funder::new(|_| ());
    alice.round(0).unwrap();
    let other = {
        let mut core = alice.core();
        let mut other = core.mempool.values().next().unwrap().clone();
        other.output.remove(0);
        core.accept(&other, None).unwrap();
        other.compute_txid()
    };
    alice.notes.clear();
    let _ = alice.round(100);
    let said = alice.notes.join("\n");
    assert!(
        said.contains(&format!(
            "in {other}, which does not pay this swap: none of"
        )),
        "{said}"
    );
    alice.pass_the_locktime();
    let error = alice.refund(Some(other), None).unwrap_err();
    assert!(matches!(error, RefundError::NotThisSwap(_)), "{error}");
}

/// By hand, Alice can also refund the funding that her session knows.
#[test]
fn a_refund_by_hand_takes_the_session_s_own_funding() {
    let mut alice = Funder::new(|_| ());
    let nothing = alice.refund(None, None).unwrap_err();
    assert!(matches!(nothing, RefundError::NoFunding), "{nothing}");
    alice.round(0).unwrap();
    let at = alice.at;
    alice.core().mine(at + 60);
    alice.pass_the_locktime();
    for (fee, fits) in [(137, false), (138, true), (99_670, true), (99_671, false)] {
        let refund = alice.refund(None, Some(fee));
        match refund {
            Ok(_) => assert!(fits, "{fee}"),
            Err(error) => assert!(
                !fits && matches!(error, RefundError::Fee(_)),
                "{fee} {error}"
            ),
        }
    }
    // The session's own refund would have the same txid at the agreed fee.
    alice.core().mempool.clear();
    let by_hand = alice.refund(None, None).unwrap();
    alice.core().mempool.clear();
    let _ = alice.round(20_000);
    let sent: Vec<Txid> = alice.core().mempool.keys().copied().collect();
    assert_eq!(sent, [by_hand]);
}

#[test]
fn a_refund_by_hand_is_refused_where_none_can_be() {
    let mut alice = Funder::new(|_| ());
    alice.round(0).unwrap();
    alice.pass_the_locktime();
    let unknown = Txid::from_byte_array([0x42; 32]);
    let error = alice.refund(Some(unknown), None).unwrap_err();
    assert!(matches!(error, RefundError::Unknown(_)), "{error}");
    let error = by_hand(&alice.swap, Role::Bob, None, None).unwrap_err();
    assert!(matches!(error, RefundError::NotAlice), "{error}");
    // Another chain than the one of the agreement.
    alice.core().chain = "main";
    let error = alice.refund(None, None).unwrap_err();
    let network = RefundError::Runtime(RuntimeError::Network);
    assert_eq!(error.to_string(), network.to_string());
}

/// A block held a party's spend, and a reorganization dropped it. The node
/// was started again without its mempool, and builds its transaction index
/// anew, which can take hours. The spend goes out again all the same: that
/// no block spends the funding is known without the index.
#[test]
fn a_dropped_spend_does_not_wait_for_the_index() {
    for party in [Role::Alice, Role::Bob] {
        for index in [true, false] {
            let (swap, core) = swap_on_core(bitcoin_agreement(), true, 1_800_000_000 - 960);
            let at = match party {
                Role::Bob => {
                    let at = swap.early();
                    let id = swap.bob_creates(at);
                    swap.entry_is_live(id, at + 1, at + 1);
                    swap.bob_learns_t(id, at + 2);
                    at
                }
                Role::Alice => {
                    swap.alice_funds();
                    let after = i64::from(swap.agreement.bitcoin.locktime) + 60;
                    let mut core = core.lock().unwrap();
                    (0..11).for_each(|block| core.block(after + block, Vec::new()));
                    after + 20
                }
            };
            let mut runtime = swap.start_at(party, at + 3).unwrap();
            for second in [3, 4, 5] {
                let _ = runtime.round(at + second);
            }
            core.lock().unwrap().mine(at + 10);
            for second in [11, 12] {
                let _ = runtime.round(at + second);
            }
            drop(runtime);
            // While the block stands, nothing goes out again: without the
            // index, the node cannot say who spent the output.
            core.lock().unwrap().index = index;
            let sent = |core: &Mutex<Core>| {
                let core = core.lock().unwrap();
                let sends = core.calls.iter();
                sends
                    .filter(|(name, _)| name == "sendrawtransaction")
                    .count()
            };
            let before = sent(&core);
            let mut runtime = swap.start_at(party, at + 13).unwrap();
            for second in 13..18 {
                let _ = runtime.round(at + second);
            }
            assert_eq!(sent(&core), before, "{party:?} {index}");
            drop(runtime);
            {
                let mut core = core.lock().unwrap();
                assert_eq!(core.blocks.pop().unwrap().txdata.len(), 2, "{party:?}");
                core.block(at + 20, Vec::new());
                core.block(at + 30, Vec::new());
            }
            let mut runtime = swap.start_at(party, at + 40).unwrap();
            for second in 40..45 {
                let _ = runtime.round(at + second);
            }
            let core = core.lock().unwrap();
            let funding = OutPoint::new(Txid::from_byte_array(swap.txid), 0);
            assert!(core.spender(funding).is_some(), "{party:?} {index}");
        }
    }
}
