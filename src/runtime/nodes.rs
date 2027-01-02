//! The runtime's NoM and Bitcoin nodes, each usable only once it has been
//! checked against the agreement.
//!
//! A party that restarts with funds at stake may find one of its nodes
//! down. What it still has to do on the other chain must not wait for that
//! node: Bob's Bitcoin claim has a deadline, and needs no NoM node. So the
//! runtime starts with the node that answers, and checks the other again
//! after each round. Until a node has been checked, nothing here gives it
//! out. One exception: a Bitcoin node on the agreed chain that lacks only
//! its transaction index is given out for what needs no index.

use std::fmt;

use super::{Placement, RuntimeError};
use crate::{
    btc::BitcoinClient,
    nom::{
        Hash,
        client::{MomentumHead, NomClient, NomError},
    },
    session::{
        agreement::{MOMENTUM, MOST_MOMENTUM_LAG, Terms},
        status::utc,
    },
};

/// So many confirmations at least has what ends a leg, or a payout's receive,
/// before nobody looks at it again.
pub(super) const SETTLED: u64 = 6;
/// So many momentums above it has one before a party goes by what the chain up to there
/// does not have. A branch of one pillar never has so many in twice the time, if there
/// are three pillars or more: 10 in each 30 slots are the most that one of them gets.
pub(super) const SURE: u64 = 36;
/// So many momentums show the pace of a node's chain.
const SPAN: u64 = 12;
/// How many seconds they may take: twice as long as if no slot stays empty. In
/// a chain that takes longer, fewer than half of the slots have a momentum. The
/// others can be on another branch, and that one is the longer one then.
const SPAN_TAKES: u64 = 2 * SPAN * MOMENTUM;

pub(super) struct Nodes {
    nom: NomClient,
    bitcoin: Option<BitcoinClient>,
    nom_checked: bool,
    /// The Bitcoin node is on the agreed chain and new enough. Its
    /// transaction index may not be ready.
    bitcoin_on_chain: bool,
    bitcoin_checked: bool,
}

impl Nodes {
    /// Nodes that have not been checked yet. One that hangs costs a round a
    /// single call's time ([`Hang`](crate::http::Hang)).
    pub(super) fn new(mut nom: NomClient, mut bitcoin: Option<BitcoinClient>) -> Self {
        nom.hang.watch();
        if let Some(bitcoin) = &mut bitcoin {
            bitcoin.hang.watch();
        }
        Self {
            nom,
            bitcoin,
            nom_checked: false,
            bitcoin_on_chain: false,
            bitcoin_checked: false,
        }
    }

    /// A new round asks a node again that hung in the last one.
    pub(super) fn begin_round(&self) {
        self.nom.hang.ask_again();
        if let Some(bitcoin) = &self.bitcoin {
            bitcoin.hang.ask_again();
        }
    }

    /// Free the coins that the wallet may still have locked for a funding that
    /// failed. There may be no other funding, before which that would happen too.
    /// If the node does not answer, the next round tries again.
    pub(super) fn free_coins(&self) {
        if let Some(bitcoin) = &self.bitcoin {
            let _ = bitcoin.free_coins();
        }
    }

    /// Check each node that has not been checked yet. A failure leaves that
    /// node unusable and the other one as it is. An error that no later
    /// try can clear comes before one that may pass.
    pub(super) fn check(&mut self, terms: &Terms) -> Result<(), RuntimeError> {
        let mut errors = Vec::new();
        if !self.nom_checked {
            match check_nom(terms, &self.nom) {
                Ok(()) => self.nom_checked = true,
                Err(error) => errors.push(error),
            }
        }
        if !self.bitcoin_checked {
            match check_bitcoin(terms, self.bitcoin.as_ref(), true) {
                Ok(()) => {
                    self.bitcoin_on_chain = true;
                    self.bitcoin_checked = true;
                }
                Err(error) => {
                    // The index is the last check: the others passed.
                    self.bitcoin_on_chain = matches!(error, RuntimeError::BitcoinIndex);
                    errors.push(error);
                }
            }
        }
        errors.sort_by_key(RuntimeError::is_transient);
        errors.into_iter().next().map_or(Ok(()), Err)
    }

    /// Fail while the Bitcoin node of a v1b session, once checked, says it
    /// is still downloading the chain. On regtest, that says only that no
    /// recent block was mined.
    pub(super) fn synced(&self, terms: &Terms) -> Result<(), RuntimeError> {
        if let Terms::V1b(agreement) = terms
            && let Ok(node) = self.bitcoin()
            && !agreement.bitcoin.network.is_regtest()
            && node.chain_info()?.syncing
        {
            return Err(RuntimeError::BitcoinSyncing);
        }
        Ok(())
    }

    /// Fail unless every node this session needs has passed its checks and
    /// answers at `now`, and the NoM node can be following its chain
    /// ([`lag`]). A party asks this before a send that commits its funds:
    /// what it may have to do next, such as Bob's claim, can need the other
    /// chain's node.
    pub(super) fn answer(&self, terms: &Terms, now: i64) -> Result<(), RuntimeError> {
        let node = self.nom()?;
        if lag(Some(terms), node, &node.frontier_momentum()?, now)?.is_some() {
            return Err(RuntimeError::NomBehind);
        }
        if let Terms::V1b(_) = terms {
            self.bitcoin()?.chain_info()?;
        }
        self.synced(terms)
    }

    pub(super) fn nom(&self) -> Result<&NomClient, RuntimeError> {
        if !self.nom_checked {
            return Err(RuntimeError::Unchecked);
        }
        Ok(&self.nom)
    }

    pub(super) fn bitcoin(&self) -> Result<&BitcoinClient, RuntimeError> {
        if self.bitcoin.is_some() && !self.bitcoin_checked {
            return Err(RuntimeError::Unchecked);
        }
        self.bitcoin.as_ref().ok_or(RuntimeError::Network)
    }

    /// The Bitcoin node for what needs no transaction index: broadcasting,
    /// reading the tip, and bumping an own spend, which is in the mempool or
    /// unknown. An index can take hours to build, longer than Bob has for
    /// his claim.
    pub(super) fn bitcoin_on_chain(&self) -> Result<&BitcoinClient, RuntimeError> {
        if self.bitcoin.is_some() && !self.bitcoin_on_chain {
            return Err(RuntimeError::Unchecked);
        }
        self.bitcoin.as_ref().ok_or(RuntimeError::Network)
    }
}

/// Why a NoM node may not follow the chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Lag {
    /// Its newest momentum is from this time, and that is too long ago.
    Since(i64),
    /// Its last so many momentums took so many seconds.
    Slow { momentums: u64, took: u64 },
}

impl fmt::Display for Lag {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Since(time) => write!(
                out,
                "its newest momentum is from {}. It is behind or has no peers, the chain stands \
                 still, or the local clock is wrong",
                utc(*time)
            ),
            Self::Slow { momentums, took } => write!(
                out,
                "its last {momentums} momentums took {took} s, and they should take {} s. It is on \
                 a branch that few pillars make, or the chain stood still a moment ago",
                momentums * MOMENTUM
            ),
        }
    }
}

/// Why a NoM node with this frontier momentum may not follow the chain at the local
/// time `now`, if so. Nobody can then tell when a send will be confirmed, or see
/// what the peer sends.
///
/// - Its frontier is older than the agreement lets it be
///   ([`Terms::momentum_lag`]), or than anyone's may be if there is none. The node
///   is behind or cut off from its peers, the chain stands still, or the local
///   clock runs ahead.
/// - Its last momentums came too slowly. The node of a pillar makes momentums
///   also while it is cut off, or while it refuses the branch of the others
///   because its own is too deep to give up
///   (<https://github.com/zenon-network/go-zenon/issues/312>). Each of them is
///   new, but only the slots of that pillar have one.
pub(super) fn lag(
    terms: Option<&Terms>,
    node: &NomClient,
    head: &MomentumHead,
    now: i64,
) -> Result<Option<Lag>, NomError> {
    match since(terms, head.timestamp.try_into().unwrap_or(i64::MAX), now) {
        None => slow(node, head),
        old => Ok(old),
    }
}

/// The first reason alone, for a frontier from `time`.
fn since(terms: Option<&Terms>, time: i64, now: i64) -> Option<Lag> {
    let most = terms.map_or(MOST_MOMENTUM_LAG, Terms::momentum_lag);
    (now.saturating_sub(time) > most).then_some(Lag::Since(time))
}

/// What the newest momentum of a node says of its chain.
#[derive(Clone, Copy, Debug)]
pub(super) struct Head {
    pub(super) height: u64,
    pub(super) time: i64,
    /// [`Lag::Slow`], if the chain is one that few pillars make.
    pub(super) slow: Option<Lag>,
}

impl Head {
    pub(super) fn of(node: &NomClient, head: &MomentumHead) -> Result<Self, NomError> {
        Ok(Self {
            height: head.height,
            time: i64::try_from(head.timestamp).unwrap_or(i64::MAX),
            slow: slow(node, head)?,
        })
    }

    /// [`lag`], with what has been read.
    pub(super) fn lag(&self, terms: Option<&Terms>, now: i64) -> Option<Lag> {
        since(terms, self.time, now).or(self.slow)
    }

    /// Whether what the momentum at `height`, from `time`, has will stay: it has
    /// `required` confirmations, and [`SETTLED`] of them at least, and the momentums
    /// above it came at half the pace at least, the last [`SPAN`] if there are more.
    /// The momentums below it say nothing of that. Most pillars may have made those,
    /// and only one the others.
    pub(super) fn settles(&self, height: u64, time: i64, required: u64) -> bool {
        let Some(above) = self.height.checked_sub(height) else {
            return false;
        };
        if above + 1 < required.max(SETTLED) {
            return false;
        }
        if above >= SPAN {
            return self.slow.is_none();
        }
        self.is_in_pace(above, time)
    }

    /// Whether the last `momentums`, after one from `time`, came at half the pace at
    /// least.
    pub(super) fn is_in_pace(&self, momentums: u64, time: i64) -> bool {
        self.time.saturating_sub(time) <= (2 * MOMENTUM * momentums).cast_signed()
    }
}

/// The second reason alone, which no clock has a say in.
fn slow(node: &NomClient, head: &MomentumHead) -> Result<Option<Lag>, NomError> {
    // The first momentum is the genesis, which can be much older than the second.
    // A chain that has just begun has fewer, and they may not take longer.
    let from = head.height.saturating_sub(SPAN).max(2);
    let momentums = head.height.saturating_sub(from);
    if momentums == 0 {
        return Ok(None);
    }
    let before = node.momentum_time_at(from)?.ok_or(NomError::Response)?;
    let took = head.timestamp.saturating_sub(before);
    Ok((took > SPAN_TAKES).then_some(Lag::Slow { momentums, took }))
}

impl Placement for Nodes {
    fn momentum_at(&self, height: u64) -> Result<Option<Hash>, RuntimeError> {
        (self.nom()?, None).momentum_at(height)
    }

    fn momentum_of(&self, hash: &Hash) -> Result<Option<Hash>, RuntimeError> {
        (self.nom()?, None).momentum_of(hash)
    }

    fn block_active(&self, hash: &str) -> Result<Option<bool>, RuntimeError> {
        match self.bitcoin {
            Some(_) => Ok(self.bitcoin()?.block_in_active_chain(hash)?),
            None => Ok(None),
        }
    }
}

/// Refuse a NoM node on mainnet, or on another chain or genesis than the
/// agreement names, and for v1b a Bitcoin node on another network or
/// genesis. A runtime, which reads the transaction `index`, also refuses a
/// Bitcoin node whose index is not ready, or one older than
/// [`crate::btc::MIN_VERSION`].
pub(crate) fn check_nodes(
    terms: &Terms,
    nom: &NomClient,
    bitcoin: Option<&BitcoinClient>,
    index: bool,
) -> Result<(), RuntimeError> {
    check_nom(terms, nom)?;
    check_bitcoin(terms, bitcoin, index)
}

pub(super) fn check_nom(terms: &Terms, client: &NomClient) -> Result<(), RuntimeError> {
    let head = client.frontier_momentum()?;
    if terms.chain_id() == 1
        || head.chain_id != terms.chain_id()
        || client.genesis_hash()? != *terms.genesis()
    {
        return Err(RuntimeError::Network);
    }
    Ok(())
}

pub(super) fn check_bitcoin(
    terms: &Terms,
    bitcoin: Option<&BitcoinClient>,
    index: bool,
) -> Result<(), RuntimeError> {
    let Terms::V1b(agreement) = terms else {
        return Ok(());
    };
    let node = bitcoin.ok_or(RuntimeError::Network)?;
    if node.chain_info()?.chain != agreement.bitcoin.network.chain()
        || node.genesis_hash()? != agreement.bitcoin.genesis
    {
        return Err(RuntimeError::Network);
    }
    if index {
        let version = node.version()?;
        if version < crate::btc::MIN_VERSION {
            return Err(RuntimeError::BitcoinVersion(version));
        }
        if !node.transaction_index_ready()? {
            return Err(RuntimeError::BitcoinIndex);
        }
    }
    Ok(())
}
