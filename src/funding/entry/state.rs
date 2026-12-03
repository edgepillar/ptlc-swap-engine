//! Match RC3 PTLC storage changes in a producer-pinned signed window.

use ptlc_crypto_core::nom_unlock::PTLC_CONTRACT;

use crate::{PreparedTerms, view::{MomentumId, View, patch::{self, KeyChange, Patch}}};

use super::{AssetOpening, BIP340_POINT_TYPE, Opening};

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Agreement,
    Patch(patch::Error),
    TermsMismatch,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Observation {
    MatchedTerms { written_at: MomentumId },
    Deleted { deleted_at: MomentumId },
    Unobserved,
}

/// Compare the last update of the selected long `PtlcInfo` key with the
/// fixed-recipient agreement. An untouched key has unknown state at the tip.
/// Canonicality, finality, execution and companion reclaim-lock state need
/// separate evidence.
pub fn replay_long(
    view: &View, patches: &[Patch<'_>], terms: &PreparedTerms, funding: &Opening, assets: &AssetOpening,
) -> Result<Observation, Error> {
    if terms.chain_id != view.chain_id() || !funding.is_bound_to(terms, assets) {
        return Err(Error::Agreement);
    }
    let mut key = [0; 55];
    key[0] = 3; // Momentum account store.
    key[1..21].copy_from_slice(&PTLC_CONTRACT);
    key[21] = 4; // Account contract storage.
    key[22] = 1; // PtlcInfo.
    key[23..].copy_from_slice(&terms.long.entry_id);
    let change = patch::replay_key(view, patches, &key).map_err(Error::Patch)?;
    match_long_change(change, terms, funding, assets)
}

fn match_long_change(
    change: KeyChange<'_>, terms: &PreparedTerms, funding: &Opening, assets: &AssetOpening,
) -> Result<Observation, Error> {
    match change {
        KeyChange::Written { momentum, value } => {
            if value != long_value(terms, funding, assets).as_flattened() {
                return Err(Error::TermsMismatch);
            }
            Ok(Observation::MatchedTerms { written_at: momentum })
        }
        KeyChange::Deleted { momentum } => Ok(Observation::Deleted { deleted_at: momentum }),
        KeyChange::Unobserved => Ok(Observation::Unobserved),
    }
}

fn long_value(terms: &PreparedTerms, funding: &Opening, assets: &AssetOpening) -> [[u8; 32]; 9] {
    let mut words = [[0; 32]; 9];
    let [creator, token, amount, expiry, point_type, point_offset, destination, point_size, point] = &mut words;
    creator[12..].copy_from_slice(&funding.long.funder);
    token[22..].copy_from_slice(&assets.long.token);
    *amount = assets.long.amount;
    expiry[24..].copy_from_slice(&funding.long.expires_at.to_be_bytes());
    point_type[31] = BIP340_POINT_TYPE;
    point_offset[31] = 7 * 32;
    destination[12..].copy_from_slice(&terms.long.recipient);
    point_size[31] = 32;
    *point = terms.long.point_lock;
    words
}

#[cfg(test)]
mod tests;
