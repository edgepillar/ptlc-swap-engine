//! A NoM send that the momentums pass over.
//!
//! On a network with dynamic plasma, whoever fills the momentums decides what
//! a block has to pay ([`crate::nom::plasma`]), and has the plasma back once
//! the blocks are confirmed. Bob could so keep Alice's Unlock waiting until
//! his entry expires. By then it has shown him `t`: he would take her leg
//! with it, and reclaim his own. Alice could do the same to his Unlock.
//!
//! So an Unlock pays with nearly all the fused plasma of its account from the
//! start ([`must_not_wait`]), and with proof of work if that is less than
//! twice the price. Once `t` is out, it goes out as soon as it pays the price,
//! and pays more as the search goes on ([`Hurry`]).
//!
//! And no send waits as it is while the account can pay more. Once enough
//! momentums have passed it over ([`Wait::over`]), the party signs another
//! block for the same call that does, twice as much if the account can
//! ([`plasma::outbid`]), and again if that one waits too. If those momentums
//! were not full, a little more will do ([`plasma::just_above`]).
//!
//! Then the block may have been lost: the pillars had it, and have forgotten it,
//! while the party's own node still holds it. go-zenon-v1 does so when its pool
//! is full, and pays no heed to what a block pays. Whoever fills the pools of the
//! pillars again and again leaves a block a few seconds there. So the next ones
//! go out shortly before a momentum is due ([`Pace`]), and those of an Unlock
//! whose `t` is out follow each other faster the less time is left ([`SHARE`]).
//!
//! The new block takes the place of the lowest block of the account that
//! waits, and so does an Unlock's first one. A pillar takes an account's
//! blocks in their order, so the lowest one holds up all the others. The new
//! block and every one from that height on exclude each other: at most one
//! block of the send can execute. If one that it replaced is confirmed all
//! the same, the session goes on with that one
//! ([`Event::Restored`](crate::session::Event::Restored)).

use std::time::{Duration, Instant};

use serde::Deserialize;

use super::{
    Loose, Runtime, RuntimeError, SCAN_PAGE, clock, entry_expiry, later, mailbox::Transport, short,
    trial, wire_form,
};
use crate::{
    nom::{
        Address, Hash, PTLC_CONTRACT,
        abi::{self, PointType},
        block::{SignedBlock, Template, USER_RECEIVE, USER_SEND},
        client::{self, Confirmation, MomentumHead, NomError, ObservedBlock, PlasmaQuote},
        encode,
        plasma::{self, PLASMA_PER_QSR, Payment, Prices, Rival},
        pow,
    },
    rpc::as_hex,
    session::{
        Action, Intent, Publish, Role,
        agreement::{COUNTS_FOR, Terms},
        journal::PreparedSend,
    },
};

/// How many momentums may pass over a block that the node holds before the
/// party pays more. The first of them can be older than the block.
pub(super) const OUTBID_AFTER: u64 = 3;

/// How many seconds pass from one momentum to the next.
const MOMENTUM: u64 = 10;

/// How many seconds after a momentum one block after the other should go out at
/// the latest, to be with the pillars before the next. One that comes sooner than
/// it has to waits there for longer. But the party sees each momentum late, by the
/// time that it takes to come and until the party looks, and what it sends takes
/// its time too. It does not know how long, so it does not aim all of them at the
/// same moment. The first is the best where a message takes less than a second. The
/// others are for slower networks, or for a pace that is wrong.
const AIMS: [u64; 3] = [8, 6, 4];

/// For how long the party goes by a momentum that it saw soon. A pillar's clock can
/// be ahead for one, and the party's own clock can run fast or slow.
const PACE_FOR: Duration = Duration::from_secs(300);

/// An Unlock whose `t` is out does not wait for its next bid for longer than one
/// in so many parts of the time until its entry expires. It has the other sends'
/// wait as well, so this matters in the last eight hours only. That comes to
/// about 150 bids at most, which do not fill the journal.
const SHARE: u64 = 32;

/// A momentum: its time, and when the party first saw it.
type Seen = (i64, Instant);

/// When the momentums come, for all that the party has seen of them lately. Each
/// names its time, and they are [`MOMENTUM`] seconds apart, or a multiple of that.
#[derive(Clone, Copy, Debug)]
pub(super) struct Pace {
    /// The momentum that it saw the soonest after its time, of those in the last
    /// [`PACE_FOR`] and of those in as long before that.
    soonest: [Seen; 2],
    /// Since when the first of them counts.
    since: Instant,
    /// When the last round began in which it looked, and how long after the one
    /// before.
    round: Instant,
    every: Option<Duration>,
    /// The next block is the first for its send, which goes out at once.
    is_first: bool,
    /// Which of the [`AIMS`] it has.
    aim: Duration,
}

/// Which of two momentums the party saw sooner after its time.
fn sooner(a: Seen, b: Seen) -> Seen {
    // By its own time `b` is so much later than `a`.
    let later = Duration::from_secs(u64::try_from(b.0.saturating_sub(a.0)).unwrap_or(0));
    match later > b.1.saturating_duration_since(a.1) {
        true => b,
        false => a,
    }
}

impl Pace {
    /// The party looks `now`, in the round that began at `round`, and the newest
    /// momentum is from `time`. `last` is what it knew. The next block for the send
    /// takes the place of another one for so many `turns`.
    fn look(last: Option<Self>, time: i64, now: Instant, round: Instant, turns: u32) -> Self {
        let seen = (time, now);
        let is_first = turns == 0;
        let turn = turns.saturating_sub(1) as usize;
        let aim = Duration::from_secs(AIMS[turn % AIMS.len()]);
        let age = |last: &Self| now.saturating_duration_since(last.since);
        let Some(last) = last.filter(|last| age(last) < 2 * PACE_FOR) else {
            return Self {
                soonest: [seen; 2],
                since: now,
                round,
                every: None,
                is_first,
                aim,
            };
        };
        let [newer, older] = last.soonest;
        let is_old = age(&last) >= PACE_FOR;
        Self {
            soonest: match is_old {
                true => [seen, newer],
                false => [sooner(newer, seen), older],
            },
            since: if is_old { now } else { last.since },
            round,
            every: match round == last.round {
                true => last.every,
                false => Some(round.saturating_duration_since(last.round)),
            },
            is_first,
            aim,
        }
    }

    /// How long it is since a momentum was due.
    fn since_due(&self, now: Instant) -> Duration {
        let [newer, older] = self.soonest;
        let (_, seen) = sooner(older, newer);
        let passed = now.saturating_duration_since(seen).as_millis();
        Duration::from_millis((passed % (1_000 * u128::from(MOMENTUM))) as u64)
    }

    /// Whether the party looks again in time for the next momentum, so that a
    /// block can still wait for that.
    fn is_early(&self, now: Instant) -> bool {
        let looks_again = self.every.map(|every| self.since_due(now) + every);
        !self.is_first && looks_again.is_some_and(|then| then < self.aim)
    }

    /// How long a search of at most `limit` may take, so that what it finds goes
    /// out in time for a momentum, and not right after one.
    fn search(&self, now: Instant, limit: Duration) -> Duration {
        let end = self.since_due(now + limit);
        let over = match end.checked_sub(self.aim) {
            Some(over) => over,
            None => end + Duration::from_secs(MOMENTUM) - self.aim,
        };
        limit.checked_sub(over).unwrap_or(limit)
    }
}

/// How the block of a send waits, as far as a bid for it depends on that.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Wait {
    /// The send is an Unlock whose `t` is out ([`Runtime::hurries`]).
    pub(crate) urgent: bool,
    /// How many momentums have passed over the block.
    pub(crate) passed: u64,
    /// The prices have risen, as they do when momentums are full.
    pub(crate) risen: bool,
    /// The block pays less than twice the price.
    pub(crate) weak: bool,
    /// The bids in a row that the node refused or did not answer.
    pub(crate) refused: u32,
    /// The bids in a row that paid only a little more.
    pub(crate) offers: u32,
    /// How many momentums are left until the entry of an urgent Unlock expires.
    /// No other send has to be in time.
    pub(crate) left: u64,
}

impl Wait {
    /// Why it is time for a bid, if it is.
    ///
    /// Each refused bid and each offer for a little more leaves records in the
    /// journal. So the wait after one is twice as long each time, up to 32
    /// times as long. The first three offers follow each other soon: more than
    /// one block can be lost. And an urgent Unlock never waits for more than a part
    /// of the time that is left ([`SHARE`]), or than for its first bid.
    pub(crate) fn over(self) -> Option<Why> {
        let after = |first: u64, times: u32| self.passed >= first << times.min(5);
        let by_share = self.passed >= (self.left / SHARE).max(OUTBID_AFTER);
        let next = match self.refused {
            0 => true,
            refused if self.urgent => after(1, refused - 1) || by_share,
            refused => after(OUTBID_AFTER, refused),
        };
        if !next {
            return None;
        }
        let times = self.offers.saturating_sub(2);
        let stuck = (after(OUTBID_AFTER, times) || by_share).then_some(Why::Stuck);
        if !self.urgent {
            // One bid for twice as much after the other soon asks for more
            // than the account has.
            let outpaid = after(OUTBID_AFTER, 0).then_some(Why::Outpaid);
            return if self.risen { outpaid } else { stuck };
        }
        stuck.or(match self {
            // A momentum that passes over a block because others pay more is
            // full, and raises the prices. Otherwise the block may only have
            // come too late for it.
            Self {
                risen: true,
                passed: 1..,
                ..
            } => Some(Why::Outpaid),
            Self { weak: true, .. } => Some(Why::Weak),
            // The bid that got no further was an offer.
            Self { refused: 1.., .. } => Some(Why::Stuck),
            _ => None,
        })
    }
}

/// The most work that a block may ask for: what the engine waits for, or
/// whatever is found in time for an Unlock that `hurries`.
pub(super) fn most_work(hurries: bool) -> u64 {
    match hurries {
        true => pow::NODE_LIMIT,
        false => pow::MAX_DIFFICULTY,
    }
}

/// Why a block is to take the place of the lowest one that waits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Why {
    /// It is an Unlock's first.
    First,
    /// The Unlock pays less than twice the price.
    Weak,
    /// Full momentums have passed over the send.
    Outpaid,
    /// It has waited for so long that something else may be wrong too: other
    /// nodes may not have it. They take any block that they do not know, so
    /// one that pays a little more is an offer to them.
    Stuck,
}

/// Whether a send has to be confirmed in time once it is out. Alice's Unlock
/// shows `t`, and Bob needs his before the long leg expires. Its account has
/// the fused plasma back with the momentum that confirms the send. So the
/// send can pay as much as the account has at once, and whoever wants to hold
/// it back has to pay more than that from the first momentum on, unless a
/// block that pays less waits below it. The other sends lock or return funds
/// of their own account: one that waits costs time only.
pub(super) fn must_not_wait(intent: Intent) -> bool {
    matches!(intent, Intent::UnlockLong | Intent::UnlockShort)
}

/// Whether a send takes back an entry of its own. That has no deadline, so
/// an Unlock goes first.
pub(super) fn reclaims(intent: Intent) -> bool {
    matches!(intent, Intent::ReclaimLong | Intent::ReclaimShort)
}

/// How a block waits for its proof of work when it is for an Unlock whose `t`
/// is out. The first one goes out as soon as it pays the price. The search
/// for more goes on while it waits, and each better block takes its place
/// ([`Runtime::outbid`]).
#[derive(Clone, Copy)]
pub(super) struct Hurry {
    /// Its base plasma.
    pub(super) base: u64,
    /// What it has to pay more than, if it takes the place of another block.
    pub(super) rival: Option<Rival>,
    /// If the Unlock is out already, how long a search may look for all the
    /// work that is asked for. The most that it finds is enough after that.
    pub(super) limit: Option<Duration>,
}

/// How long a search may look for a better block for such an Unlock, `left`
/// seconds before its entry expires: a quarter of that. The rest is for the
/// momentums.
pub(crate) fn patience(left: i64) -> Duration {
    Duration::from_secs(u64::try_from(left).unwrap_or(0)) / 4
}

/// What the engine reads of a block that waits.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Paid {
    previous_hash: String,
    fused_plasma: u64,
    difficulty: u64,
    base_plasma: u64,
}

/// What it reads of one to tell what it is for.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ForWhat {
    block_type: u64,
    #[serde(default)]
    to_address: String,
    #[serde(default)]
    from_block_hash: String,
}

fn paid(block: &ObservedBlock) -> Option<Paid> {
    serde_json::from_str(block.json.get()).ok()
}

/// The blocks of an account that no momentum has confirmed.
#[derive(Default)]
pub(super) struct Waiting {
    /// The account's newest confirmed block and its height, if it has one.
    below: Option<(Hash, u64)>,
    data_below: Vec<u8>,
    /// The momentum that has that one.
    taken: Option<Confirmation>,
    /// The lowest first.
    blocks: Vec<ObservedBlock>,
}

impl Waiting {
    /// From the top `page` of the account's chain, the lowest block first.
    /// `None` if the page is no chain, which the account may have changed
    /// under the node's answer, or if it ends above the confirmed blocks.
    fn from_page(mut page: Vec<ObservedBlock>) -> Option<Self> {
        for pair in page.windows(2) {
            let linked = paid(&pair[1])?.previous_hash == encode::hex(&pair[0].hash);
            if !linked || pair[1].height != pair[0].height.checked_add(1)? {
                return None;
            }
        }
        let confirmed = page.iter().rposition(|block| block.confirmation.is_some());
        let blocks = page.split_off(confirmed.map_or(0, |index| index + 1));
        let below = page.last().map(|block| (block.hash, block.height));
        let data_below = page
            .last()
            .and_then(ObservedBlock::data)
            .unwrap_or_default();
        let whole = below.is_some() || blocks.first().is_none_or(|block| block.height == 1);
        let taken = page.last().and_then(|block| block.confirmation);
        whole.then_some(Self {
            below,
            data_below,
            taken,
            blocks,
        })
    }

    /// The momentum that has the account's newest confirmed block.
    pub(super) fn taken(&self) -> Option<Confirmation> {
        self.taken
    }

    /// The account's newest confirmed block, and the data that it carries.
    pub(super) fn newest_taken(&self) -> Option<(Hash, &[u8])> {
        let (hash, _) = self.below?;
        Some((hash, &self.data_below))
    }

    /// The lowest first.
    pub(super) fn blocks(&self) -> &[ObservedBlock] {
        &self.blocks
    }

    fn hashes(&self) -> impl Iterator<Item = Hash> {
        self.blocks.iter().map(|block| block.hash)
    }

    pub(super) fn has(&self, hash: &Hash) -> bool {
        self.hashes().any(|other| other == *hash)
    }

    /// What the lowest block is for that calls no contract: the payout that it
    /// receives, or `None` if it is a trial of `own`.
    fn loose(&self, own: &Address) -> Option<Option<Hash>> {
        let own = encode::address(own);
        self.blocks.iter().find_map(|block| {
            let block: ForWhat = serde_json::from_str(block.json.get()).ok()?;
            match block.block_type {
                USER_RECEIVE => Some(Some(as_hex(&block.from_block_hash).ok()?)),
                _ => (block.to_address == own).then_some(None),
            }
        })
    }

    /// The lowest block, which a bid has to pay more than.
    fn rival(&self) -> Option<Rival> {
        let paid = paid(self.blocks.first()?)?;
        Some(Rival {
            payment: Payment {
                fused: paid.fused_plasma,
                difficulty: paid.difficulty,
            },
            base: paid.base_plasma,
        })
    }

    /// Whether the block `hash` is here and has less proof of work than twice
    /// the price asks for besides its fused plasma: that is not found yet, or
    /// the price has risen.
    fn lacks_work(&self, hash: &Hash, prices: Prices) -> bool {
        let block = self.blocks.iter().find(|block| block.hash == *hash);
        block.and_then(paid).is_some_and(|paid| {
            let (base, fused) = (paid.base_plasma, paid.fused_plasma);
            plasma::twice_the_price(prices, base, fused, pow::NODE_LIMIT)
                .is_some_and(|asked| paid.difficulty < asked.difficulty)
        })
    }

    /// The fused plasma that the account has back once another block takes
    /// the place of the lowest one: that of every block here.
    fn fused(&self) -> Option<u64> {
        self.blocks.iter().try_fold(0u64, |sum, block| {
            sum.checked_add(paid(block)?.fused_plasma)
        })
    }
}

/// What a party's NoM Unlock pays from the start at the least price, with the
/// QSR fused for its account and no other block of the account waiting.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct UnlockPrice {
    /// How many times that price, rounded down.
    times: u64,
    /// Whether it takes proof of work.
    works: bool,
    /// The base plasma of the Unlock.
    base: u64,
    /// How many times the price that the newest momentum sets it could pay:
    /// not even once, once, or at least twice.
    now: u64,
}

impl<T: Transport> Runtime<T> {
    /// Have this party lock no funds while the QSR fused for its account
    /// lets its NoM Unlock pay less than `times` the least price. A peer who
    /// fills the momentums has to pay more than the Unlock to hold it back.
    pub fn min_unlock_price(&mut self, times: u64) {
        self.min_unlock_price = times;
    }

    /// Whether the account can pay for this party's Unlock as
    /// [`min_unlock_price`](Self::min_unlock_price) asks, and `least` times the
    /// price of now. The party has to know before `step`, which commits it to
    /// the swap: once its funds are locked, the peer chooses when to fill the
    /// momentums. Someone who keeps the prices up for good would hold back
    /// every Unlock that pays less, and can only do so to those who lock funds
    /// all the same.
    fn unlock_can_pay(&mut self, step: &str, least: u64) -> Result<bool, RuntimeError> {
        let Some(price) = self.unlock_price()? else {
            return Ok(true);
        };
        let UnlockPrice {
            times, works, base, ..
        } = price;
        let asked = self.min_unlock_price;
        if times < asked {
            let plasma = asked.saturating_add(2).saturating_mul(base);
            self.notes.push(format!(
                "holding {step}: with the QSR fused for this account, its Unlock would pay \
                 {times} times the least price, not {asked}; {} fused QSR are enough",
                plasma.div_ceil(PLASMA_PER_QSR)
            ));
            return Ok(false);
        }
        if price.now < least {
            self.notes.push(format!(
                "holding {step}: plasma is expensive now, and this party's Unlock could not pay \
                 {least} times its price; wait, or fuse QSR for the account"
            ));
            return Ok(false);
        }
        if self.noted_unlock_price != Some(price) {
            self.noted_unlock_price = Some(price);
            self.notes.push(format!(
                "with the QSR fused for this account, its Unlock pays {times} times the least \
                 price{}",
                if works { ", with proof of work" } else { "" }
            ));
        }
        Ok(true)
    }

    /// Whether the party can later send what protects it: its NoM Unlock
    /// ([`unlock_can_pay`](Self::unlock_can_pay)), and in v1b its Bitcoin
    /// spend ([`spend_goes_out`](Self::spend_goes_out)). `step` commits it to
    /// the swap.
    pub(super) fn may_commit(&mut self, step: &str, least: u64) -> Result<bool, RuntimeError> {
        Ok(self.unlock_can_pay(step, least)? && self.spend_goes_out(step)?)
    }

    /// As [`may_commit`](Self::may_commit), before `intent` locks this
    /// party's own funds. Bob's are the second. By then Alice waits for them, or
    /// for her entry to expire. So a price that has risen since his first
    /// message holds him back only if his Unlock could not go out at all.
    ///
    /// Alice locks bitcoin before she has sent anything on NoM, so she has to
    /// see first that her blocks get into the chain
    /// ([`gets_into_the_chain`](Self::gets_into_the_chain)).
    pub(super) fn may_lock(&mut self, intent: Intent, now: i64) -> Result<bool, RuntimeError> {
        let least = if intent == Intent::CreateShort { 1 } else { 2 };
        Ok(self.may_commit(&format!("{intent:?}"), least)?
            && (intent != Intent::FundBitcoin || self.gets_into_the_chain(intent, now)?))
    }

    /// `None` if the party has no NoM Unlock, as Bob in v1b.
    fn unlock_price(&self) -> Result<Option<UnlockPrice>, RuntimeError> {
        let (point_type, witness) = match (&self.terms, self.role()) {
            (Terms::V1a(_), _) => (PointType::Bip340, &[0; 64][..]),
            (Terms::V1b(_), Role::Alice) => (PointType::Secp256k1Point, &[0; 32][..]),
            (Terms::V1b(_), Role::Bob) => return Ok(None),
        };
        // The base plasma depends on the length of the data only.
        let data = abi::unlock(&[0; 32], point_type, witness).map_err(RuntimeError::Abi)?;
        let address = self.keys.account().address();
        let node = self.nodes.nom()?;
        let quote = PlasmaQuote {
            available: node.fused_plasma(&address)?,
            ..node.plasma_quote(&address, USER_SEND, &PTLC_CONTRACT, &data)?
        };
        let pays = quote
            .in_full(Prices::LEAST, pow::MAX_DIFFICULTY, None)
            .ok_or(NomError::Response)?;
        let prices = node.frontier_momentum()?.prices;
        let (base, fused) = (quote.base, quote.available);
        let once = plasma::least_work(prices, base, fused, None);
        let twice = plasma::twice_the_price(prices, base, fused, pow::NODE_LIMIT);
        let works = |work: Option<u64>| work.is_some_and(|work| work <= pow::MAX_DIFFICULTY);
        Ok(Some(UnlockPrice {
            times: pays.plasma() / quote.base,
            works: pays.difficulty > 0,
            base: quote.base,
            now: match works(twice.map(|twice| twice.difficulty)) {
                true => 2,
                false => works(once).into(),
            },
        }))
    }

    /// Replace the block of `send`, which the node holds, by one that pays
    /// more, once it has waited for long enough ([`Wait::over`]).
    ///
    /// The caller has found no other block of the send in the node, and has
    /// made the checks of a send that goes out again. `pays_back` says that
    /// the contract would refuse the send and pay it back.
    pub(super) fn outbid(
        &mut self,
        publish: Publish,
        send: &PreparedSend,
        pays_back: bool,
        now: i64,
    ) -> Result<bool, RuntimeError> {
        let (intent, old) = (publish.intent(), send.hash);
        let head = self.nodes.nom()?.frontier_momentum()?;
        let urgent = self.hurries(publish);
        let attempt = self.attempt(intent, old);
        let (refused, offers) = (attempt.refused_bids, attempt.offers);
        let (held_at, turns) = (attempt.held_at, attempt.turns);
        // An Unlock that pays too little searches on also while the node is
        // behind.
        let (since, passed) = self.passed_over(held_at, turns, &head, now);
        let attempt = self.attempt(intent, old);
        attempt.held_at = since;
        let first = *attempt.first.get_or_insert(head.height);
        let left = match urgent {
            true => u64::try_from(self.time_left(publish, &head, now)).unwrap_or(0) / MOMENTUM,
            false => u64::MAX,
        };
        // An Unlock can be signed again after each momentum.
        let waits = since.map_or(0, |_| head.height.saturating_sub(first));
        self.say_that_it_waits(&format!("{intent:?}"), waits);
        let wait = |weak| Wait {
            urgent,
            passed,
            risen: head.prices.risen(),
            weak,
            refused,
            offers,
            left,
        };
        // Most sends need no closer look.
        if wait(urgent).over().is_none() {
            return Ok(false);
        }
        let waiting = self.waiting()?;
        let lacks_work = |waiting: &Waiting| waiting.lacks_work(&old, head.prices);
        let weak = urgent && waiting.as_ref().is_some_and(lacks_work);
        let Some(why) = wait(weak).over() else {
            return Ok(false);
        };
        // A search for proof of work that did not finish goes on in the next
        // round.
        let bid = self.bid(publish, why, Some(send), waiting, pays_back, now)?;
        let Some((block, payment)) = bid else {
            if why == Why::Stuck || !urgent {
                self.attempt(intent, old).held_at = Some(head.height);
            }
            return Ok(false);
        };
        let (hash, signed) = (block.hash(), wire_form(&block)?);
        // The answer to an earlier bid was lost, or the process stopped before
        // it published that one, and no momentum has come since. It is this
        // block, and the journal has it.
        if send.earlier.iter().any(|(earlier, _)| *earlier == hash) {
            self.notes
                .push(format!("publishing {intent:?} {} again", short(&hash)));
            self.submit(intent, &signed, now)?;
            return Ok(false);
        }
        self.notes.push(format!(
            "{}: paying more, fused plasma {} and proof of work of difficulty {}",
            match why {
                Why::Weak | Why::First => format!("{intent:?} pays less than twice the price"),
                _ => format!("{passed} momentums passed {intent:?} over"),
            },
            payment.fused,
            payment.difficulty
        ));
        let changed = self.replace(intent, old, (hash, signed), "waiting", now)?;
        let attempt = self.attempt(intent, hash);
        attempt.turns += 1;
        attempt.refused_bids = match attempt.refused > 0 || attempt.unanswered {
            true => refused + 1,
            false => 0,
        };
        attempt.offers = match why {
            Why::Stuck => offers + 1,
            _ => 0,
        };
        Ok(changed)
    }

    /// Look at the newest momentum. Whether a block that is to get into the next one
    /// can still wait for a later round ([`Pace::is_early`]).
    pub(super) fn look_at(&mut self, head: &MomentumHead, turns: u32) -> bool {
        let time = i64::try_from(head.timestamp).unwrap_or(i64::MAX);
        let pace = Pace::look(self.pace, time, clock(), self.round_started, turns);
        self.pace = Some(pace);
        pace.is_early(clock())
    }

    /// How long a search of at most `limit` for a block of an Unlock that is out
    /// may take ([`Pace::search`]).
    pub(super) fn search_in_time(&self, limit: Duration) -> Duration {
        self.pace.map_or(limit, |pace| pace.search(clock(), limit))
    }

    /// Since when a block waits that the node has held since `held_at`, or
    /// that it was not seen to hold before, and how many momentums have passed
    /// it over. A node that is far behind may not know the momentum that has it,
    /// so its momentums do not count. A block that is signed again too early
    /// costs little, and one that is never signed again can cost the leg. So
    /// this is no question of the agreement's margins ([`COUNTS_FOR`]).
    ///
    /// If the block took the place of another, in `turns`, the newest momentum
    /// counts only from when the next one is near ([`Pace`]), or is there.
    fn passed_over(
        &mut self,
        held_at: Option<u64>,
        turns: u32,
        head: &MomentumHead,
        now: i64,
    ) -> (Option<u64>, u64) {
        let is_early = self.look_at(head, turns);
        let chain_time = i64::try_from(head.timestamp).unwrap_or(i64::MAX);
        if later(now, self.round_started).saturating_sub(chain_time) > COUNTS_FOR {
            return (None, 0);
        }
        let from = held_at.unwrap_or(head.height).min(head.height);
        let passed = (head.height - from).saturating_sub(is_early.into());
        (Some(from), passed)
    }

    /// Sign a loose block that waits in the node again, so that it pays more,
    /// once momentums have passed it over for as long as another send
    /// ([`Wait::over`]). After a reorganization the pillars may not have it any
    /// more, and the node does not offer it to them again. Without another one
    /// it would wait for good. `loose` then is that one, and `what` says what
    /// they are.
    pub(super) fn again(
        &mut self,
        loose: &mut Loose,
        what: &str,
        now: i64,
    ) -> Result<(), RuntimeError> {
        let head = self.nodes.nom()?.frontier_momentum()?;
        let (since, passed) = self.passed_over(loose.held_at, loose.turns, &head, now);
        loose.misses = 0;
        loose.held_at = since;
        loose.first.get_or_insert(head.height);
        self.say_that_it_waits(&format!("{what} {}", short(&loose.hash)), passed);
        let wait = Wait {
            urgent: false,
            passed,
            risen: head.prices.risen(),
            weak: false,
            refused: 0,
            offers: loose.offers,
            left: u64::MAX,
        };
        let Some(why) = wait.over() else {
            return Ok(());
        };
        let address = self.keys.account().address();
        let Some(waiting) = self.waiting()? else {
            return Ok(());
        };
        // A send among them that the session still wants has a bid of its own,
        // which takes the lowest place too.
        if self.bidder(&waiting).is_some() {
            return Ok(());
        }
        let Some((from, rival)) = waiting.loose(&address).zip(waiting.rival()) else {
            return Ok(());
        };
        let position = client::position_on(self.terms.chain_id(), &head, waiting.below)?;
        let unpaid = match from {
            Some(payout) => Template::receive(position, payout),
            None => trial::template(position, address, self.way.tag),
        };
        let quote = self.nodes.nom()?.plasma_quote(
            &address,
            unpaid.block_type,
            &unpaid.to_address,
            &unpaid.data,
        )?;
        let available = quote.available.saturating_add(waiting.fused().unwrap_or(0));
        // While the session runs, no search for the proof of work of a receive
        // holds up a round.
        let most = match from.is_none() || self.session().summary().done {
            true => most_work(false),
            false => 0,
        };
        let payment = match why {
            Why::Stuck => plasma::just_above(head.prices, quote.base, available, rival),
            _ => plasma::outbid(head.prices, quote.base, available, most, rival),
        };
        let payment = payment.filter(|payment| payment.difficulty <= most);
        let old = short(&loose.hash);
        let Some(payment) = payment else {
            self.notes.push(format!(
                "{what} {old} waits for a momentum, and the account cannot pay more for it"
            ));
            return Ok(());
        };
        let block = self.sign_paid(unpaid, payment, false, None)?;
        // If the node refuses this one, the next has to wait too.
        loose.held_at = Some(head.height);
        loose.offers = match why {
            Why::Stuck => loose.offers + 1,
            _ => 0,
        };
        self.nodes.nom()?.publish(&block)?;
        self.notes.push(format!(
            "{passed} momentums passed {what} {old} over: signed it again as {}",
            short(&block.hash())
        ));
        *loose = Loose {
            held_at: loose.held_at,
            turns: loose.turns + 1,
            offers: loose.offers,
            first: loose.first,
            ..Loose::new(block.hash())
        };
        Ok(())
    }

    /// Say why it may be that none of so many momentums has taken `what`.
    fn say_that_it_waits(&mut self, what: &str, momentums: u64) {
        if momentums >= OUTBID_AFTER {
            self.notes.push(format!(
                "no momentum has taken {what} yet; {}",
                trial::PEERS
            ));
        }
    }

    /// A block for `publish`, and what it pays, that takes the place of every
    /// block of the account that waits, the one of `send` among them. `None`
    /// if there is nothing to take, or nothing to take it with. `waiting` has
    /// just been read. An Unlock's first block comes without `send`.
    ///
    /// It is built on the newest confirmed block, which the block of `send` is
    /// built on too, directly or not. No block of a send is built on another
    /// block of it. So none is below the new one either.
    fn bid(
        &mut self,
        publish: Publish,
        why: Why,
        send: Option<&PreparedSend>,
        waiting: Option<Waiting>,
        pays_back: bool,
        now: i64,
    ) -> Result<Option<(SignedBlock, Payment)>, RuntimeError> {
        let intent = publish.intent();
        let Some(waiting) = waiting else {
            return Ok(None);
        };
        // The bid acknowledges this momentum, and has the plasma that the
        // account has as of it. A later one that takes one of these blocks
        // gives more back, and then the bid is dropped.
        let head = self.nodes.nom()?.frontier_momentum()?;
        // Otherwise a momentum has the block and it is not deep enough yet, or
        // another send goes first.
        if send.is_some_and(|send| self.bidder(&waiting) != Some(send.hash))
            || (reclaims(intent) && self.unlock_to_come()?)
        {
            return Ok(None);
        }
        // The caller has just looked before the first block of a send.
        if send.is_some() && !pays_back && self.reorganization_holds(publish)? {
            return Ok(None);
        }

        let (amount, token, data) = self.nom_call(publish)?;
        let address = self.keys.account().address();
        let quote = self
            .nodes
            .nom()?
            .plasma_quote(&address, USER_SEND, &PTLC_CONTRACT, &data)?;
        let hurries = self.hurries(publish);
        let most = most_work(hurries);
        let rival = waiting.rival();
        // What a block for an Unlock has to pay more than.
        let floor = rival.map(|rival| match why {
            Why::Weak | Why::Outpaid => rival.with_gain(),
            Why::First | Why::Stuck => rival,
        });
        let payment = rival.zip(waiting.fused()).and_then(|(rival, fused)| {
            let quote = PlasmaQuote {
                available: quote.available.saturating_add(fused),
                ..quote
            };
            let unlocks = must_not_wait(intent);
            let least =
                |paid: &Payment| plasma::least_work(head.prices, quote.base, paid.fused, floor);
            // Nobody pays more than this one. A little more will do, and leaves
            // the others their plasma.
            if why == Why::Stuck && !head.prices.risen() {
                let above = plasma::just_above(head.prices, quote.base, quote.available, rival)?;
                let usual = if unlocks { quote.all_but_one_more() } else { 0 };
                let fused = above.fused.max(usual);
                let paid = Payment { fused, ..above };
                let difficulty = least(&paid)?;
                return Some(Payment { difficulty, ..paid });
            }
            if !unlocks {
                return plasma::outbid(head.prices, quote.base, quote.available, most, rival);
            }
            let enough = |paid: &Payment| least(paid).is_some_and(|least| paid.difficulty >= least);
            let twice_as_much = || quote.in_full(head.prices, most, Some(rival)).filter(enough);
            match why {
                // It is out sooner with twice the price than with twice as much
                // as the other one pays.
                Why::First | Why::Weak => {
                    let twice_the_price = quote.in_full(head.prices, most, None);
                    twice_the_price.filter(enough).or_else(twice_as_much)
                }
                Why::Outpaid | Why::Stuck => twice_as_much(),
            }
        });
        let Some(payment) = payment else {
            if send.is_some() {
                self.notes.push(format!(
                    "{intent:?} waits for a momentum, and the account cannot pay more for it: fuse QSR for the account"
                ));
            }
            return Ok(None);
        };
        let hurry = hurries.then(|| Hurry {
            base: quote.base,
            rival: floor,
            limit: send.map(|_| patience(self.time_left(publish, &head, now))),
        });
        let position = client::position_on(self.terms.chain_id(), &head, waiting.below)?;
        let unpaid = Template::send(position, PTLC_CONTRACT, amount, token, data);
        let block = self.sign_paid(unpaid, payment, !reclaims(intent), hurry)?;
        let payment = Payment {
            difficulty: block.template().difficulty,
            ..payment
        };

        // The search for its proof of work can take a while. By now, a
        // momentum may have one of these blocks, or the node another one.
        let after = self.waiting()?;
        if !after.is_some_and(|after| after.hashes().eq(waiting.hashes())) {
            self.notes.push(format!(
                "the account changed while a block that pays more for {intent:?} was built"
            ));
            return Ok(None);
        }
        if let Some(reason) = self.chain_objects(publish, now)? {
            self.notes.push(format!(
                "dropped a block that pays more for {intent:?}: {reason}"
            ));
            return Ok(None);
        }
        Ok(Some((block, payment)))
    }

    /// The send in `waiting` that a bid is for: the Unlock, if one is there,
    /// and otherwise the lowest. The bid takes the lowest place, and the
    /// other sends are then built on it again. A send that the session no
    /// longer wants out, as an Unlock past its entry's expiry, is only in the
    /// way.
    fn bidder(&self, waiting: &Waiting) -> Option<Hash> {
        let actions = self.session().actions();
        let wanted = |intent: Intent| {
            actions.iter().any(
                |action| matches!(action, Action::Publish(publish) if publish.intent() == intent),
            )
        };
        let sends = self.journal.prepared_sends();
        let ours: Vec<_> = waiting
            .hashes()
            .filter_map(|hash| sends.iter().find(|send| send.hash == hash))
            .filter(|send| wanted(send.intent))
            .collect();
        let unlock = ours.iter().find(|send| must_not_wait(send.intent));
        unlock.or(ours.first()).map(|send| send.hash)
    }

    /// An Unlock's first block in the place of the blocks of the account that
    /// wait, as a Reclaim. On top of them it would be passed over with them,
    /// and it would lack their plasma. `None` if nothing waits, or if the
    /// account cannot pay more than what does.
    pub(super) fn below_the_others(
        &mut self,
        publish: Publish,
        now: i64,
    ) -> Result<Option<(SignedBlock, Vec<u8>)>, RuntimeError> {
        if !must_not_wait(publish.intent()) {
            return Ok(None);
        }
        let waiting = self.waiting()?;
        let waiting = waiting.filter(|waiting| !waiting.blocks.is_empty());
        let bid = self.bid(publish, Why::First, None, waiting, false, now)?;
        let Some((block, _)) = bid else {
            return Ok(None);
        };
        let signed = wire_form(&block)?;
        Ok(Some((block, signed)))
    }

    /// Whether `publish` is an Unlock whose `t` is out ([`Hurry`]).
    pub(super) fn hurries(&self, publish: Publish) -> bool {
        self.hurries_for(publish.intent())
    }

    /// The same for a send of `intent`.
    pub(super) fn hurries_for(&self, intent: Intent) -> bool {
        must_not_wait(intent) && (self.role() == Role::Bob || self.t_is_out())
    }

    /// How many seconds are left until the entry that `publish` unlocks expires.
    /// The contract goes by the time of the momentums, and the local clock may be
    /// behind that.
    fn time_left(&self, publish: Publish, head: &MomentumHead, now: i64) -> i64 {
        let Publish::Unlock { leg, .. } = publish else {
            return 0;
        };
        let chain_time = i64::try_from(head.timestamp).unwrap_or(i64::MAX);
        let now = later(now, self.round_started).max(chain_time);
        entry_expiry(&self.terms, leg).saturating_sub(now)
    }

    /// Whether the session asks for an Unlock that the node does not hold:
    /// its proof of work is not found yet, or a reorganization dropped it. A
    /// Reclaim waits for it. It would take the lower place, and plasma that
    /// the Unlock pays with.
    pub(super) fn unlock_to_come(&self) -> Result<bool, RuntimeError> {
        let sends = self.journal.prepared_sends();
        for action in self.session().actions() {
            let Action::Publish(publish) = action else {
                continue;
            };
            let intent = publish.intent();
            if !must_not_wait(intent) {
                continue;
            }
            let held = match sends.iter().find(|send| send.intent == intent) {
                Some(send) => send.confirmed || self.holds(&send.hash)?,
                None => false,
            };
            if !held {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The blocks of this account that no momentum has confirmed, as the
    /// node holds them. `None` if the account changed meanwhile.
    pub(super) fn waiting(&self) -> Result<Option<Waiting>, RuntimeError> {
        let address = self.keys.account().address();
        let node = self.nodes.nom()?;
        let Some(top) = node.frontier_account_block(&address)? else {
            return Ok(Some(Waiting::default()));
        };
        let start = top.height.saturating_sub(SCAN_PAGE - 1).max(1);
        let page = node.account_blocks_by_height(&address, start, SCAN_PAGE)?;
        Ok(Waiting::from_page(page))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{json, value::to_raw_value};

    use super::*;

    fn hash(height: u64) -> Hash {
        [height as u8; 32]
    }

    /// The party looks every so often, each time at the newest momentum, which it
    /// sees a little after that was due. The one that is due after `early` seconds
    /// comes five seconds too soon. Returns when after each momentum the first look
    /// comes that finds that a block can wait no longer, in milliseconds.
    fn goes_out(every: u64, turns: u32, early: Option<u64>) -> Vec<u64> {
        let start = Instant::now();
        let (mut pace, mut slot) = (None, 1);
        let mut out = Vec::new();
        for now in (0..1_000).map(|look| 12_500 + look * every) {
            let soon =
                early.is_some_and(|early| (early * 1_000 - 5_000..early * 1_000).contains(&now));
            let newest = (now - 300) / 10_000 + u64::from(soon);
            let at = start + Duration::from_millis(now);
            let known = Pace::look(pace, 10 * newest as i64, at, at, turns);
            pace = Some(known);
            if newest != slot && !known.is_early(at) {
                slot = newest;
                out.push(now % 10_000);
            }
        }
        out
    }

    /// From the second block for a send on, each goes out in the last round in
    /// which it is in time for its aim. The first goes out at once, and so does
    /// each of a party that looks too seldom for a choice.
    #[test]
    fn a_block_goes_out_when_the_next_momentum_is_near() {
        for every in [1_100_u64, 2_300] {
            for (turns, aim) in [(1, 8_000), (2, 6_000), (3, 4_000), (4, 8_000)] {
                // By the twentieth, it has seen one soon after that was due.
                let out = goes_out(every, turns, None).split_off(20);
                let range = aim - every..=aim + 400;
                let all = out.iter().all(|at| range.contains(at));
                assert!(all, "{every} {turns}: {out:?}");
            }
            let first = goes_out(every, 0, None);
            assert!(first.iter().all(|at| *at < 300 + every), "{first:?}");
        }
        let seldom = goes_out(11_000, 1, None);
        assert_eq!(seldom.iter().min(), Some(&500), "{seldom:?}");
    }

    /// One momentum that comes too soon shifts the pace, but not for good.
    #[test]
    fn a_momentum_that_comes_too_soon_is_forgotten() {
        let out = goes_out(1_100, 1, Some(300));
        let soon = |at: &u64| *at < 6_000;
        assert!(out[35..50].iter().all(soon), "{out:?}");
        assert!(!out[95..].iter().any(soon), "{out:?}");
    }

    /// What the party knew before a long time without a block that waits says
    /// nothing any more: its clock may have run fast or slow since.
    #[test]
    fn a_pace_from_long_ago_is_forgotten() {
        let start = Instant::now();
        let pace = Pace::look(None, 1_000, start, start, 1);
        for (after, ahead) in [(599, 9), (600, 0)] {
            let now = start + Duration::from_secs(after);
            // By the time of this one, it is nine seconds late.
            let time = 1_000 + after as i64 - 9;
            let pace = Pace::look(Some(pace), time, now, now, 1);
            assert_eq!(pace.since_due(now), Duration::from_secs(ahead), "{after}");
        }
    }

    /// A search for proof of work ends when the next momentum is near as well.
    #[test]
    fn a_search_ends_in_time_for_a_momentum() {
        let start = Instant::now();
        let second = Duration::from_secs(1);
        for (turns, since, limit, most) in [
            (0, 1, 30, 27),
            (0, 7, 30, 21),
            (0, 0, 8, 8),
            (0, 9, 30, 29),
            (0, 1, 5, 5),
            (1, 1, 30, 27),
            (2, 1, 30, 25),
            (3, 1, 30, 23),
            (4, 1, 30, 27),
        ] {
            let pace = Pace::look(None, 1_000, start, start, turns);
            let found = pace.search(start + since * second, limit * second);
            assert_eq!(found, most * second, "{turns} {since} {limit}");
        }
    }

    /// The account's blocks at `heights`, each on the one below. The first
    /// `confirmed` have a momentum.
    fn page(heights: std::ops::Range<u64>, confirmed: usize) -> Vec<ObservedBlock> {
        heights
            .enumerate()
            .map(|(index, height)| ObservedBlock {
                hash: hash(height),
                height,
                confirmation: (index < confirmed).then_some(Confirmation {
                    confirmations: 1,
                    momentum_height: 10,
                    momentum_hash: [0x10; 32],
                    momentum_timestamp: 1_000,
                }),
                json: to_raw_value(&json!({"previousHash": encode::hex(&hash(height - 1)),
                    "fusedPlasma": 100 * height, "difficulty": height, "basePlasma": 21_000}))
                .unwrap(),
            })
            .collect()
    }

    fn read(page: Vec<ObservedBlock>) -> Option<(Option<u64>, Vec<u64>)> {
        let waiting = Waiting::from_page(page)?;
        let below = waiting.below.map(|(below, height)| {
            assert_eq!(below, hash(height));
            height
        });
        let blocks = waiting.blocks.iter().map(|block| block.height);
        Some((below, blocks.collect()))
    }

    /// The bid is built on the newest confirmed block. An account whose
    /// blocks all wait begins with it. A page that does not reach down to a
    /// confirmed block does not say what is below.
    #[test]
    fn the_blocks_that_wait_are_above_the_newest_confirmed_one() {
        assert_eq!(read(page(5..9, 2)), Some((Some(6), vec![7, 8])));
        assert_eq!(read(page(5..9, 4)), Some((Some(8), vec![])));
        assert_eq!(read(page(1..4, 0)), Some((None, vec![1, 2, 3])));
        assert_eq!(read(page(2..4, 0)), None);
        assert_eq!(read(Vec::new()), Some((None, vec![])));
    }

    /// The account can change while the node answers. Blocks of two chains
    /// say nothing about what is below what.
    #[test]
    fn a_page_of_two_chains_is_not_read() {
        let mut gap = page(5..9, 1);
        gap.remove(2);
        assert_eq!(read(gap), None);
        let mut other = page(5..9, 1);
        other[1].hash = [0x99; 32];
        assert_eq!(read(other), None);
        let mut twice = page(5..9, 1);
        twice[3].height = 7;
        assert_eq!(read(twice), None);
    }

    /// What is signed again is the lowest block that calls no contract.
    #[test]
    fn the_lowest_loose_block_is_the_one_to_sign_again() {
        let own = [7; 20];
        let block = |kind: u64, to: Address, from: u8| ObservedBlock {
            hash: hash(1),
            height: 1,
            confirmation: None,
            json: to_raw_value(
                &json!({"blockType": kind, "toAddress": encode::address(&to),
                "fromBlockHash": encode::hex(&[from; 32])}),
            )
            .unwrap(),
        };
        let receive = |from| block(USER_RECEIVE, [0; 20], from);
        let trial = || block(USER_SEND, own, 0);
        let call = || block(USER_SEND, PTLC_CONTRACT, 0);
        let loose = |blocks| {
            let waiting = Waiting {
                blocks,
                ..Waiting::default()
            };
            waiting.loose(&own)
        };
        assert_eq!(loose(vec![]), None);
        assert_eq!(loose(vec![receive(7)]), Some(Some([7; 32])));
        assert_eq!(loose(vec![receive(7), receive(8)]), Some(Some([7; 32])));
        assert_eq!(loose(vec![trial(), receive(8)]), Some(None));
        assert_eq!(loose(vec![receive(7), call()]), Some(Some([7; 32])));
        assert_eq!(loose(vec![call(), receive(8)]), Some(Some([8; 32])));
        assert_eq!(loose(vec![call(), trial()]), Some(None));
        assert_eq!(loose(vec![call()]), None);
    }

    /// The bid has to beat the lowest block, and the plasma of all of them
    /// is there for it.
    #[test]
    fn a_bid_has_the_plasma_of_every_block_it_takes_the_place_of() {
        let waiting = Waiting::from_page(page(5..9, 1)).unwrap();
        assert_eq!(waiting.fused(), Some(600 + 700 + 800));
        let rival = waiting.rival().unwrap();
        assert_eq!((rival.payment.fused, rival.payment.difficulty), (600, 6));
        assert_eq!(rival.base, 21_000);
        let none = Waiting::from_page(page(5..9, 4)).unwrap();
        assert_eq!((none.fused(), none.rival()), (Some(0), None));
    }
}
