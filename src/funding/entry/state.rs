//! Match RC3 PTLC storage changes in a producer-pinned signed window.

use ptlc_crypto_core::nom_unlock::PTLC_CONTRACT;

use crate::{Hash, PreparedTerms, view::{MomentumId, View, patch::{self, KeyChange, Patch, snapshot}}};

use super::{AssetOpening, BIP340_POINT_TYPE, Opening};

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Agreement,
    Patch(patch::Error),
    TermsMismatch,
    Snapshot(snapshot::Error),
    SnapshotTermsMismatch,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Observation {
    MatchedTerms { written_at: MomentumId },
    Deleted { deleted_at: MomentumId },
    Unobserved,
}

#[derive(Debug, Eq, PartialEq)]
pub enum AnchorState {
    MatchedTerms,
    Absent,
}

#[derive(Debug, Eq, PartialEq)]
pub struct AnchoredObservation {
    pub anchor: MomentumId,
    pub snapshot_sha256: Hash,
    pub anchor_state: AnchorState,
    /// With no observed change, the anchor state carries through to the tip.
    pub last_change: Observation,
}

/// Compare the last update of the selected long `PtlcInfo` key with the
/// fixed-recipient agreement. An untouched key has unknown state at the tip.
/// Canonicality, finality, execution and companion reclaim-lock state need
/// separate evidence.
pub fn replay_long(
    view: &View, patches: &[Patch<'_>], terms: &PreparedTerms, funding: &Opening, assets: &AssetOpening,
) -> Result<Observation, Error> {
    check_agreement(view, terms, funding, assets)?;
    let change = patch::replay_key(view, patches, &entry_key(terms)).map_err(Error::Patch)?;
    match_long_change(change, terms, funding, assets)
}

/// Compare a separately pinned anchor dump and all successor patches with the
/// selected long agreement. Source authority and dump completeness require
/// independent qualification of the supplied pin.
pub fn replay_long_from_snapshot(
    view: &View, patches: &[Patch<'_>], snapshot: snapshot::Snapshot<'_>,
    terms: &PreparedTerms, funding: &Opening, assets: &AssetOpening,
) -> Result<AnchoredObservation, Error> {
    check_agreement(view, terms, funding, assets)?;
    let key = entry_key(terms);
    let snapshot = snapshot::verify_key(view, snapshot, &key).map_err(Error::Snapshot)?;
    let anchor_state = match snapshot.value {
        None => AnchorState::Absent,
        Some(value) if value == long_value(terms, funding, assets).as_flattened() => AnchorState::MatchedTerms,
        Some(_) => return Err(Error::SnapshotTermsMismatch),
    };
    let change = if view.successor_count() == 0 && patches.is_empty() {
        KeyChange::Unobserved
    } else {
        patch::replay_key(view, patches, &key).map_err(Error::Patch)?
    };
    Ok(AnchoredObservation {
        anchor: snapshot.anchor,
        snapshot_sha256: snapshot.snapshot_sha256,
        anchor_state,
        last_change: match_long_change(change, terms, funding, assets)?,
    })
}

fn check_agreement(view: &View, terms: &PreparedTerms, funding: &Opening, assets: &AssetOpening) -> Result<(), Error> {
    if terms.chain_id == view.chain_id() && funding.is_bound_to(terms, assets) {
        Ok(())
    } else {
        Err(Error::Agreement)
    }
}

fn entry_key(terms: &PreparedTerms) -> [u8; 55] {
    let mut key = [0; 55];
    key[0] = 3; // Momentum account store.
    key[1..21].copy_from_slice(&PTLC_CONTRACT);
    key[21] = 4; // Account contract storage.
    key[22] = 1; // PtlcInfo.
    key[23..].copy_from_slice(&terms.long.entry_id);
    key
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
