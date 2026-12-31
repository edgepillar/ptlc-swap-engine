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
    runtime::{
        bump::Bump,
        funding::{RefundError, funding_address, output_address, refund_by_hand},
        keystore::BitcoinOutput,
    },
    session::{agreement::BitcoinNetwork, tests::bitcoin_swap::bitcoin_agreement, v1b},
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
    /// Her wallet makes a funding that pays 2,000 sat, with 30,000 sat of
    /// change, after `change`.
    fn new(change: impl FnOnce(&mut Transaction)) -> Self {
        let (mut swap, core) = swap_on_core(bitcoin_agreement(), false, 1_800_000_000 - 3_000);
        let mut funding: Transaction = bitcoin::consensus::deserialize(&swap.funding).unwrap();
        funding.output.push(TxOut {
            value: Amount::from_sat(30_000),
            script_pubkey: ScriptBuf::from_bytes([&[0x51, 32][..], &[7; 32]].concat()),
        });
        change(&mut funding);
        swap.funding = bitcoin::consensus::serialize(&funding);
        swap.txid = funding.compute_txid().to_byte_array();
        let at = swap.agreement.alice_fund_deadline() - 300;
        swap.alice_may_fund(at);
        {
            let mut core = core.lock().unwrap();
            let coin = swap.agreement.bitcoin.amount_sat + 32_000;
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

    /// The wallet puts another transaction in the place of the one that it has
    /// in the mempool, as `change` makes it.
    fn replace(&self, change: impl FnOnce(&mut Transaction)) -> Txid {
        let mut core = self.core();
        let mut other = core.mempool.values().next().unwrap().clone();
        let old = other.compute_txid();
        change(&mut other);
        core.accept(&other, None).unwrap();
        assert!(!core.mempool.contains_key(&old));
        other.compute_txid()
    }

    /// What her process says in a round at `second`.
    fn says(&mut self, second: i64) -> String {
        self.notes.clear();
        let _ = self.round(second);
        self.notes.join("\n")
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
    let session = journal.session();
    refund_by_hand(session, &keys, &swap.bitcoin(), funding, fee, None).map(Txid::from_byte_array)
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

/// The answer to the lock is lost, and then it is too late for another funding.
/// Her wallet has its coin back all the same.
#[test]
fn a_lock_without_an_answer_is_undone_after_the_deadline_too() {
    let mut alice = Funder::new(|_| ());
    let last = alice.swap.agreement.alice_fund_deadline() - 1 - alice.at;
    alice.core().mute = Some("lockunspent");
    alice.round(last).unwrap_err();
    alice.core().mute = None;
    let _ = alice.round(last + 1);
    let core = alice.core();
    assert_eq!((core.mempool.len(), core.reserved.len()), (0, 0));
}

/// Something else locks the coin between her wallet's choice and hers. Her
/// funding does not go out, and the lock of the other stays.
#[test]
fn a_funding_leaves_a_coin_that_something_else_has_locked() {
    let mut alice = Funder::new(|_| ());
    alice.core().others_lock = true;
    let error = alice.round(0).unwrap_err();
    assert!(error.contains("already locked"), "{error}");
    alice.core().others_lock = false;
    let error = alice.round(1).unwrap_err();
    assert!(error.contains("Insufficient funds"), "{error}");
    {
        let mut core = alice.core();
        assert_eq!((core.mempool.len(), core.reserved.len()), (0, 1));
        core.reserved.clear();
    }
    alice.round(2).unwrap();
    assert_eq!(alice.core().mempool.len(), 1);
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
    let new = alice.replace(|other| other.output[1].value = Amount::from_sat(1_000));
    for second in [100, 200, 300] {
        let said = alice.says(second);
        let short = &old.to_string()[..12];
        let expected = format!(
            "the wallet has put {new} in the place of the funding transaction {short}. This swap \
             cannot go on, and nobody else can take the bitcoin. After 2027-01-15 09:00:00 UTC, \
             stop this process and run `ptlc-swap refund --funding` with that txid, and with \
             --bitcoin-wallet"
        );
        assert!(said.contains(&expected), "{said}");
        // She does not send the old one again, which the node would refuse.
        assert!(!said.contains("broadcast"), "{said}");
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

/// The wallet spent the coins of the funding for something else. That nothing
/// is locked is so once a reorganization cannot bring the funding back.
#[test]
fn a_funding_that_was_replaced_by_none_locks_nothing() {
    let mut alice = Funder::new(|_| ());
    alice.round(0).unwrap();
    let other = alice.replace(|other| {
        other.output.remove(0);
    });
    let what = format!("in {other}, which locks nothing in this swap. ");
    let locked = "one of this party's bitcoin is locked";
    // In the mempool, in a block, and two deep, as the agreement asks.
    for (second, says) in [
        (100, format!("Once that is 2 blocks deep, n{locked}")),
        (200, format!("Once that is 2 blocks deep, n{locked}")),
        (300, format!("N{locked}")),
    ] {
        let said = alice.says(second);
        assert!(said.contains(&format!("{what}{says}")), "{second} {said}");
        let at = alice.at + second;
        alice.core().mine(at);
    }
    alice.pass_the_locktime();
    let error = alice.refund(Some(other), None).unwrap_err();
    assert!(matches!(error, RefundError::NotThisSwap(_)), "{error}");
}

/// The wallet names every transaction that ever spent the funding's coins.
/// Only one that the node has counts. Here Alice bumps her funding twice.
#[test]
fn a_funding_that_was_bumped_twice_is_named_right() {
    // Which of the two the wallet lists first is a matter of luck.
    let mut orders = [false; 2];
    for run in 0..64 {
        if orders == [true; 2] {
            break;
        }
        let mut alice = Funder::new(|_| ());
        alice.round(0).unwrap();
        let less =
            |by| move |other: &mut Transaction| other.output[1].value -= Amount::from_sat(by);
        let first = alice.replace(less(2_000 + run));
        let second = alice.replace(less(5_000));
        // The wallet lists the two by their txids.
        orders[usize::from(first < second)] = true;
        let at = alice.at + 200;
        for confirmed in [false, true] {
            if confirmed {
                alice.core().mine(at);
            }
            let said = alice.says(300);
            assert!(said.contains(&format!("has put {second} in")), "{said}");
            assert!(!said.contains(&first.to_string()), "{said}");
        }
        alice.pass_the_locktime();
        alice.refund(Some(second), None).unwrap();
    }
    assert_eq!(orders, [true; 2]);
}

/// Before the swap, the wallet gave up a payment (`abandontransaction`), and
/// the funding spends the same coin. Then the node's mempool fills up, and the
/// funding leaves it. Other nodes keep it, and a miner can still take it.
#[test]
fn a_payment_that_was_given_up_takes_no_place() {
    let mut alice = Funder::new(|_| ());
    alice.round(0).unwrap();
    {
        let mut core = alice.core();
        let mut given_up = core.mempool.values().next().unwrap().clone();
        given_up.output.remove(0);
        core.wallet_transactions
            .insert(given_up.compute_txid(), given_up);
        core.minimum = 100_000;
        core.evict();
        assert!(core.mempool.is_empty());
    }
    let said = alice.says(100);
    assert!(!said.contains("is locked"), "{said}");
    // She goes on sending it.
    alice.core().minimum = 1_000;
    let _ = alice.round(200);
    let funding = Txid::from_byte_array(alice.swap.txid);
    assert!(alice.core().mempool.contains_key(&funding));
}

/// What her wallet put in the funding's place may lock another amount, more
/// than one, or be larger than a message to Bob. It is Alice's all the same:
/// the largest output first.
#[test]
fn whatever_is_locked_in_the_swap_can_be_refunded() {
    fn twice(other: &mut Transaction, first: u64, second: u64) {
        other.output[1] = other.output[0].clone();
        other.output[0].value = Amount::from_sat(first);
        other.output[1].value = Amount::from_sat(second);
    }
    type Change = fn(&mut Transaction);
    let cases: [(Change, &[u64]); 5] = [
        (
            |other| other.output[0].value -= Amount::from_sat(4_000),
            &[96_000],
        ),
        (
            |other| {
                other.output[1].value -= Amount::from_sat(20_000);
                other.input[0].witness = Witness::from_slice(&[vec![1; v1b::MAX_FUNDING_BYTES]]);
            },
            &[100_000],
        ),
        (|other| twice(other, 100_000, 20_000), &[100_000, 20_000]),
        (|other| twice(other, 20_000, 100_000), &[100_000, 20_000]),
        // The first is too small to pay for a refund.
        (|other| twice(other, 400, 99_000), &[99_000]),
    ];
    for (change, locked) in cases {
        // The first one pays little, so that a large one can pay more for each
        // of its bytes too.
        let mut alice = Funder::new(|funding| {
            funding.output[1].value += Amount::from_sat(1_800);
        });
        alice.round(0).unwrap();
        let new = alice.replace(change);
        let at = alice.at + 200;
        alice.core().mine(at);
        let said = alice.says(300);
        assert!(said.contains(&format!("has put {new} in")), "{said}");
        alice.pass_the_locktime();
        let at = i64::from(alice.swap.agreement.bitcoin.locktime) + 100;
        for amount in locked {
            let refund = alice.refund(Some(new), None).unwrap();
            let paid = alice.core().mempool[&refund].output[0].value.to_sat();
            assert_eq!(paid, amount - 1_000);
            alice.core().mine(at);
        }
        let error = alice.refund(Some(new), None).unwrap_err();
        assert!(
            matches!(error, RefundError::NotUnspent(_) | RefundError::Fee(_)),
            "{error}"
        );
    }
}

/// Alice asked for a bump of her refund, and her wallet is locked again after
/// it replaced the funding. She reads about that all the same.
#[test]
fn a_locked_wallet_hides_no_replacement() {
    let mut alice = Funder::new(|_| ());
    alice.round(0).unwrap();
    alice.alice.as_mut().unwrap().bump_spends(Bump {
        after: 600,
        feerate: 10,
        max_fee_sat: 49_500,
    });
    let new = alice.replace(|other| other.output[1].value -= Amount::from_sat(5_000));
    alice.core().locked = true;
    let said = alice.says(100);
    assert!(said.contains(&format!("has put {new} in")), "{said}");
}

/// By hand, Alice can also refund the funding that her session knows.
#[test]
fn a_refund_by_hand_takes_the_session_s_own_funding() {
    let mut alice = Funder::new(|_| ());
    let nothing = alice.refund(None, None).unwrap_err();
    // It names the address that a node can look for by itself.
    let address = funding_address(&alice.swap.agreement).unwrap();
    assert!(
        matches!(&nothing, RefundError::NoFunding(to) if *to == address),
        "{nothing}"
    );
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

/// The end of her journal is damaged, so `run` refuses it. Its beginning has the
/// agreement, and her keys are there: she takes her bitcoin back by hand, out of
/// the funding that the journal still names or that she names.
#[test]
fn a_refund_by_hand_works_from_a_damaged_journal() {
    for named in [false, true] {
        let mut alice = Funder::new(|_| ());
        let folder = alice.swap.folders[Role::Alice as usize].clone();
        let journal = folder.join("session-v1.journal");
        let before = std::fs::read(&journal).unwrap().len();
        alice.round(0).unwrap();
        let at = alice.at;
        alice.core().mine(at + 60);
        alice.pass_the_locktime();
        let _ = alice.round(20_000);
        alice.alice = None;
        alice.core().mempool.clear();
        // Either the last event is damaged, or the funding itself.
        let mut bytes = std::fs::read(&journal).unwrap();
        let position = if named { before + 40 } else { bytes.len() - 1 };
        bytes[position] ^= 1;
        std::fs::write(&journal, bytes).unwrap();
        assert!(SessionJournal::open(&folder).is_err());
        let session = SessionJournal::beginning(&folder).unwrap();
        let keys = Keystore::open(&folder).unwrap();
        let node = alice.swap.bitcoin();
        let refund = |funding| refund_by_hand(&session, &keys, &node, funding, None, None);
        // Her journal names it no more in the second case, and her wallet does.
        assert_eq!(session.bitcoin_funding().is_none(), named);
        refund(None).unwrap();
        if named {
            alice.core().mempool.clear();
            refund(Some(alice.swap.txid)).unwrap();
        }
        let core = alice.core();
        let spent = core.mempool.values().next().unwrap().input[0].previous_output;
        assert_eq!(spent.txid, Txid::from_byte_array(alice.swap.txid));
    }
}

/// Alice has nothing left but a copy of her directory from before the
/// funding. `run` ends with its name, and by hand she takes it back with that.
#[test]
fn a_refund_by_hand_works_from_an_older_copy() {
    let mut alice = Funder::new(|_| ());
    let journal = alice.swap.folders[Role::Alice as usize].join("session-v1.journal");
    let older = std::fs::read(&journal).unwrap();
    alice.round(0).unwrap();
    alice.alice = None;
    std::fs::write(&journal, older).unwrap();
    let funding = Txid::from_byte_array(alice.swap.txid);
    // Her node has dropped it from its mempool, and another may still have it.
    let dropped = std::mem::take(&mut alice.core().mempool);
    let error = alice.round(10).unwrap_err();
    assert!(
        error.starts_with(&format!("transaction {funding} was made")),
        "{error}"
    );
    alice.core().mempool = dropped;
    let at = alice.at;
    alice.core().mine(at + 60);
    alice.alice = None;
    let error = alice.round(70).unwrap_err();
    assert!(
        error.starts_with(&format!("transaction {funding} was made")),
        "{error}"
    );
    alice.pass_the_locktime();
    // Her wallet knows what it paid, so she need not name it. It is the same if
    // it has paid the address again since, and that one is spent.
    for named in [Some(funding), None] {
        alice.core().mempool.clear();
        let refund = alice.refund(named, None).unwrap();
        let core = alice.core();
        let spent = core.mempool[&refund].input[0].previous_output;
        assert_eq!(spent.txid, funding, "{named:?}");
    }
}

/// A copy of her session that did not know of the funding made a second one. Both
/// come back one after the other, and she need not know either id.
#[test]
fn a_refund_by_hand_takes_every_payment_of_her_wallet() {
    let mut alice = Funder::new(|_| ());
    let journal = alice.swap.folders[Role::Alice as usize].join("session-v1.journal");
    let older = std::fs::read(&journal).unwrap();
    alice.round(0).unwrap();
    let first = Txid::from_byte_array(alice.swap.txid);
    let at = alice.at;
    let second = {
        let mut core = alice.core();
        let mut second = core.mempool[&first].clone();
        // It spends another coin.
        second.input[0].previous_output.vout += 1;
        let txid = second.compute_txid();
        core.wallet_transactions.insert(txid, second.clone());
        core.mine(at + 60);
        core.block(at + 120, vec![second]);
        txid
    };
    alice.alice = None;
    std::fs::write(&journal, older).unwrap();
    alice.pass_the_locktime();
    let mut back = Vec::new();
    for _ in 0..2 {
        let refund = alice.refund(None, None).unwrap();
        let mut core = alice.core();
        back.push(core.mempool[&refund].input[0].previous_output.txid);
        let median = core.median();
        core.mine(median + 600);
    }
    assert_eq!(back, [second, first]);
    let nothing = alice.refund(None, None).unwrap_err();
    let newest = second.to_byte_array();
    assert!(
        matches!(nothing, RefundError::NotUnspent(txid) if txid == newest),
        "{nothing}"
    );
}

/// Her disk is gone, and with it her wallet and the address that she gave `keygen`. A
/// refund to that address would be lost too. So a wallet that does not have it stops the
/// refund, before the time for it has come, and she names an address that she has.
#[test]
fn a_refund_by_hand_does_not_go_to_a_lost_wallet() {
    let mut alice = Funder::new(|_| ());
    alice.round(0).unwrap();
    let at = alice.at;
    alice.core().mine(at + 60);
    alice.alice = None;
    let folder = alice.swap.folders[Role::Alice as usize].clone();
    let keys = Keystore::open(&folder).unwrap();
    let node = alice.swap.bitcoin();
    let refund = |to: Option<[u8; 32]>| {
        let journal = SessionJournal::open(&folder).unwrap();
        let refund = refund_by_hand(journal.session(), &keys, &node, None, None, to)?;
        Ok(Txid::from_byte_array(refund))
    };
    let agreed = alice.swap.agreement.bitcoin.alice_output_key;
    let output = |key| BitcoinOutput {
        network: BitcoinNetwork::Regtest,
        key,
    };
    let is_early = |result: Result<Txid, RefundError>| {
        assert!(
            matches!(result, Err(RefundError::TooEarly(..))),
            "{result:?}"
        );
    };
    is_early(refund(None));
    alice.core().has_address = false;
    let other = [7; 32];
    is_early(refund(Some(other)));
    for is_time in [false, true] {
        if is_time {
            alice.pass_the_locktime();
        }
        let refused: Result<Txid, RefundError> = refund(None);
        let address = output_address(&output(agreed)).unwrap();
        assert!(
            matches!(&refused, Err(RefundError::Elsewhere(to)) if *to == address),
            "{refused:?}"
        );
        assert!(alice.core().mempool.is_empty());
    }
    // The same address, if she names it: its wallet may be another one of hers.
    for key in [agreed, other] {
        let refund = refund(Some(key)).unwrap();
        let mut core = alice.core();
        let paid = &core.mempool[&refund].output;
        assert_eq!(paid.len(), 1);
        assert_eq!(
            paid[0].script_pubkey.as_bytes(),
            [&[0x51, 32], &key[..]].concat()
        );
        core.mempool.clear();
    }
    // A wallet that is not there says nothing, and so does nobody if she names none. It
    // may be a slip in the name of the new one, so that is no yes.
    (alice.core().loaded, alice.core().wallet_file) = (false, false);
    let address = output_address(&output(agreed)).unwrap();
    let silent = refund(None);
    assert!(
        matches!(&silent, Err(RefundError::Unsure(to, Some(_))) if *to == address),
        "{silent:?}"
    );
    let journal = SessionJournal::open(&folder).unwrap();
    let unnamed = BitcoinClient::new(&alice.swap.bitcoin_url, &alice.swap.cookie, None).unwrap();
    let by_nobody = |to| refund_by_hand(journal.session(), &keys, &unnamed, None, None, to);
    let nobody = by_nobody(None);
    assert!(
        matches!(&nobody, Err(RefundError::Unsure(to, None)) if *to == address),
        "{nobody:?}"
    );
    assert!(alice.core().mempool.is_empty());
    // She can always say it herself.
    by_nobody(Some(agreed)).unwrap();
    alice.core().mempool.clear();
    drop(journal);
    refund(Some(agreed)).unwrap();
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
