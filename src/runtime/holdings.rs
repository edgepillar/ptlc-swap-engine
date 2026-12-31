//! What an account has, and what is still on its way to it.

use super::{RuntimeError, UNRECEIVED_PAGE, json, nodes::is_recent, sender};
use crate::{
    nom::{
        Address, PTLC_CONTRACT, TokenStandard,
        client::{Holding, NomClient, NomError, ObservedBlock},
        token_standard,
    },
    session::agreement::Terms,
};

/// So many pages of sends to the account are added up. A devnet's test accounts can
/// have many more than a person's.
const PAGES: u32 = 20;

/// What the account has, and what waits for it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Holdings {
    pub held: Vec<Holding>,
    /// What the PTLC contract has paid the account and it has not received, by
    /// token.
    pub paid: Vec<(TokenStandard, u128)>,
    /// What others have sent it and it has not received.
    pub others: Vec<(TokenStandard, u128)>,
    /// There are more sends to it than were read.
    pub more: bool,
}

/// The sends to the account that it has not received, on so many `pages`, and
/// whether there are more. They come in no order of time.
pub(super) fn unreceived(
    node: &NomClient,
    address: &Address,
    pages: u32,
) -> Result<(Vec<ObservedBlock>, bool), RuntimeError> {
    let mut sends = Vec::new();
    for page in 0..pages {
        let read = node.unreceived_blocks(address, page, UNRECEIVED_PAGE)?;
        let is_last = read.len() < UNRECEIVED_PAGE as usize;
        sends.extend(read);
        if is_last {
            return Ok((sends, false));
        }
    }
    Ok((sends, true))
}

/// Ask the node what the account has. It needs no keys.
pub fn holdings(node: &NomClient, address: &Address) -> Result<Holdings, RuntimeError> {
    let (mut paid, mut others) = (Vec::new(), Vec::new());
    let (sends, more) = unreceived(node, address, PAGES)?;
    for send in &sends {
        let shown = json(send).ok_or(NomError::Response)?;
        let amount: Option<u128> = shown["amount"].as_str().and_then(|text| text.parse().ok());
        let token = shown["tokenStandard"].as_str().and_then(token_standard);
        // A call of a contract can send nothing.
        let (Some(amount @ 1..), Some(token)) = (amount, token) else {
            continue;
        };
        let sums: &mut Vec<(TokenStandard, u128)> = match sender(send) {
            Some(PTLC_CONTRACT) => &mut paid,
            _ => &mut others,
        };
        match sums.iter_mut().find(|(other, _)| *other == token) {
            Some((_, sum)) => *sum = sum.saturating_add(amount),
            None => sums.push((token, amount)),
        }
    }
    Ok(Holdings {
        held: node.holdings(address)?,
        paid,
        others,
        more,
    })
}

/// The time of the newest momentum of a node that may not be following the chain at
/// the local time `now`, so that what it does not show can be there all the same.
pub fn left_behind(
    terms: Option<&Terms>,
    node: &NomClient,
    now: i64,
) -> Result<Option<i64>, RuntimeError> {
    let time = i64::try_from(node.frontier_momentum()?.timestamp).unwrap_or(i64::MAX);
    Ok((!is_recent(terms, time, now)).then_some(time))
}
