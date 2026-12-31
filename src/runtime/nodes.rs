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

use super::{Placement, RuntimeError};
use crate::{
    btc::BitcoinClient,
    nom::{Hash, client::NomClient},
    session::agreement::{MOST_MOMENTUM_LAG, Terms},
};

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
    /// ([`follows`]). A party asks this before a send that commits its funds:
    /// what it may have to do next, such as Bob's claim, can need the other
    /// chain's node.
    pub(super) fn answer(&self, terms: &Terms, now: i64) -> Result<(), RuntimeError> {
        let head = self.nom()?.frontier_momentum()?;
        let chain_time = i64::try_from(head.timestamp).unwrap_or(i64::MAX);
        if !follows(terms, chain_time, now) {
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

/// Whether a NoM node whose frontier momentum is from `chain_time` can be
/// following the chain at the local time `now` ([`Terms::momentum_lag`]). An
/// older frontier means that the node is behind or cut off from its peers,
/// that the chain stands still, or that the local clock runs ahead. Nobody
/// can then tell when a send will be confirmed, or see what the peer sends.
pub(super) fn follows(terms: &Terms, chain_time: i64, now: i64) -> bool {
    is_recent(Some(terms), chain_time, now)
}

/// The same for somebody who may have no agreement.
pub(super) fn is_recent(terms: Option<&Terms>, chain_time: i64, now: i64) -> bool {
    now.saturating_sub(chain_time) <= terms.map_or(MOST_MOMENTUM_LAG, Terms::momentum_lag)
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
