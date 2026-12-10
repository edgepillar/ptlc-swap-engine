//! Match RC3 PTLC storage changes in a producer-pinned signed window.

use ptlc_crypto_core::nom_unlock::PTLC_CONTRACT;

use crate::{
    Hash, PreparedTerms,
    funding::{Deposit, SECP256K1_POINT_TYPE},
    payout::Asset,
    view::{
        MomentumId, View,
        patch::{self, KeyChange, Patch, snapshot},
    },
};

use super::{AssetOpening, BIP340_POINT_TYPE, Opening};

pub mod trace;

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

/// Evidence about storage of the extra authorization for reclaim after expiry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReclaimLockState {
    Absent,
    Ed25519,
    Bip340,
    NonCanonicalValue,
}

#[derive(Debug, Eq, PartialEq)]
pub enum ReclaimLockObservation {
    Unobserved,
    Anchor {
        momentum: MomentumId,
        state: ReclaimLockState,
    },
    SignedPatch {
        momentum: MomentumId,
        state: ReclaimLockState,
    },
}

#[derive(Debug, Eq, PartialEq)]
pub struct EntryObservation {
    pub entry: Observation,
    pub reclaim_lock: ReclaimLockObservation,
    pub storage: trace::Trace,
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
    pub reclaim_lock: ReclaimLockObservation,
    pub storage: trace::Trace,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntryChange {
    MatchedTerms(MomentumId),
    ConflictingTerms(MomentumId),
    Deleted(MomentumId),
    Unobserved,
}

pub struct PointLockReview {
    pub at_receive: Option<EntryChange>,
    pub at_tip: EntryChange,
    pub reclaim_lock: ReclaimLockObservation,
}

/// An entry update in the receive's momentum and the last update at the tip.
/// The signed patch commits to a momentum's changes, without per-block attribution.
pub(crate) fn replay_point_lock(
    view: &View,
    patches: &[Patch<'_>],
    entry_id: Hash,
    expected: &[u8],
    receive: Option<MomentumId>,
) -> Result<PointLockReview, patch::Error> {
    let [entry, reclaim_lock] = storage_keys(entry_id);
    let mut at_receive = receive.map(|_| EntryChange::Unobserved);
    let [last_entry, last_lock] =
        patch::replay_keys(view, patches, [&entry, &reclaim_lock], |id, [change, _]| {
            if Some(id) == receive {
                at_receive = Some(match entry_change(change, expected) {
                    matched @ (EntryChange::MatchedTerms(momentum)
                    | EntryChange::ConflictingTerms(momentum)
                    | EntryChange::Deleted(momentum))
                        if momentum == id =>
                    {
                        matched
                    }
                    _ => EntryChange::Unobserved,
                });
            }
        })?;
    Ok(PointLockReview {
        at_receive,
        at_tip: entry_change(last_entry, expected),
        reclaim_lock: reclaim_observation(last_lock, None),
    })
}

fn entry_change(change: KeyChange<'_>, expected: &[u8]) -> EntryChange {
    match change {
        KeyChange::Written { momentum, value } if value == expected => {
            EntryChange::MatchedTerms(momentum)
        }
        KeyChange::Written { momentum, .. } => EntryChange::ConflictingTerms(momentum),
        KeyChange::Deleted { momentum } => EntryChange::Deleted(momentum),
        KeyChange::Unobserved => EntryChange::Unobserved,
    }
}

/// Compare the last update of the selected long `PtlcInfo` key with the
/// fixed-recipient agreement. An untouched key has unknown state at the tip.
/// Canonicality, finality and execution need separate evidence.
pub fn replay_long(
    view: &View,
    patches: &[Patch<'_>],
    terms: &PreparedTerms,
    funding: &Opening,
    assets: &AssetOpening,
) -> Result<Observation, Error> {
    Ok(replay_long_with_reclaim_lock(view, patches, terms, funding, assets)?.entry)
}

/// Replay the selected long entry and its companion reclaim-lock key.
pub fn replay_long_with_reclaim_lock(
    view: &View,
    patches: &[Patch<'_>],
    terms: &PreparedTerms,
    funding: &Opening,
    assets: &AssetOpening,
) -> Result<EntryObservation, Error> {
    check_agreement(view, terms, funding, assets)?;
    let [entry, reclaim_lock] = storage_keys(terms.long.entry_id);
    let canonical = long_value(terms, funding, assets);
    let expected_entry = canonical.as_flattened();
    let mut storage = trace::Trace::new(view.anchor(), None, expected_entry);
    let [entry_change, reclaim_change] =
        patch::replay_keys(view, patches, [&entry, &reclaim_lock], |id, changes| {
            storage.observe(id, changes)
        })
        .map_err(Error::Patch)?;
    Ok(EntryObservation {
        entry: match_long_change(entry_change, expected_entry)?,
        reclaim_lock: reclaim_observation(reclaim_change, None),
        storage,
    })
}

/// Compare a separately pinned anchor dump and all successor patches with the
/// selected long agreement. Source authority and dump completeness require
/// independent qualification of the supplied pin.
pub fn replay_long_from_snapshot(
    view: &View,
    patches: &[Patch<'_>],
    snapshot: snapshot::Snapshot<'_>,
    terms: &PreparedTerms,
    funding: &Opening,
    assets: &AssetOpening,
) -> Result<AnchoredObservation, Error> {
    check_agreement(view, terms, funding, assets)?;
    let [entry, reclaim_lock] = storage_keys(terms.long.entry_id);
    let keys = [entry.as_slice(), reclaim_lock.as_slice()];
    let snapshot = snapshot::verify_keys(view, snapshot, keys).map_err(Error::Snapshot)?;
    let [anchor_entry, anchor_lock] = snapshot.values;
    let canonical = long_value(terms, funding, assets);
    let expected_entry = canonical.as_flattened();
    let anchor_state = match anchor_entry {
        None => AnchorState::Absent,
        Some(value) if value == expected_entry => AnchorState::MatchedTerms,
        Some(_) => return Err(Error::SnapshotTermsMismatch),
    };
    let mut storage = trace::Trace::new(snapshot.anchor, Some(snapshot.values), expected_entry);
    let [entry_change, reclaim_change] = if view.successor_count() == 0 && patches.is_empty() {
        [KeyChange::Unobserved; 2]
    } else {
        patch::replay_keys(view, patches, keys, |id, changes| {
            storage.observe(id, changes)
        })
        .map_err(Error::Patch)?
    };
    let anchor_lock = anchor_lock.map_or(ReclaimLockState::Absent, reclaim_lock_value);
    Ok(AnchoredObservation {
        anchor: snapshot.anchor,
        snapshot_sha256: snapshot.snapshot_sha256,
        anchor_state,
        last_change: match_long_change(entry_change, expected_entry)?,
        reclaim_lock: reclaim_observation(reclaim_change, Some((snapshot.anchor, anchor_lock))),
        storage,
    })
}

fn check_agreement(
    view: &View,
    terms: &PreparedTerms,
    funding: &Opening,
    assets: &AssetOpening,
) -> Result<(), Error> {
    if terms.chain_id == view.chain_id() && funding.is_bound_to(terms, assets) {
        Ok(())
    } else {
        Err(Error::Agreement)
    }
}

fn storage_keys(entry_id: Hash) -> [[u8; 55]; 2] {
    let mut key = [0; 55];
    key[0] = 3; // Momentum account store.
    key[1..21].copy_from_slice(&PTLC_CONTRACT);
    key[21] = 4; // Account contract storage.
    key[22] = 1; // PtlcInfo.
    key[23..].copy_from_slice(&entry_id);
    let mut reclaim_lock = key;
    reclaim_lock[22] = 2; // PtlcReclaimLock.
    [key, reclaim_lock]
}

fn reclaim_observation(
    change: KeyChange<'_>,
    anchor: Option<(MomentumId, ReclaimLockState)>,
) -> ReclaimLockObservation {
    match change {
        KeyChange::Written { momentum, value } => ReclaimLockObservation::SignedPatch {
            momentum,
            state: reclaim_lock_value(value),
        },
        KeyChange::Deleted { momentum } => ReclaimLockObservation::SignedPatch {
            momentum,
            state: ReclaimLockState::Absent,
        },
        KeyChange::Unobserved => match anchor {
            Some((momentum, state)) => ReclaimLockObservation::Anchor { momentum, state },
            None => ReclaimLockObservation::Unobserved,
        },
    }
}

fn reclaim_lock_value(value: &[u8]) -> ReclaimLockState {
    let ([point_type, key_offset, key_length, _], []) = value.as_chunks::<32>() else {
        return ReclaimLockState::NonCanonicalValue;
    };
    let mut expected_offset = [0; 32];
    expected_offset[31] = 64;
    let mut expected_length = [0; 32];
    expected_length[31] = 32;
    if *key_offset != expected_offset
        || *key_length != expected_length
        || point_type[..31].iter().any(|&byte| byte != 0)
    {
        return ReclaimLockState::NonCanonicalValue;
    }
    match point_type[31] {
        0 => ReclaimLockState::Ed25519,
        BIP340_POINT_TYPE => ReclaimLockState::Bip340,
        _ => ReclaimLockState::NonCanonicalValue,
    }
}

fn match_long_change(change: KeyChange<'_>, expected: &[u8]) -> Result<Observation, Error> {
    match change {
        KeyChange::Written { momentum, value } => {
            if value != expected {
                return Err(Error::TermsMismatch);
            }
            Ok(Observation::MatchedTerms {
                written_at: momentum,
            })
        }
        KeyChange::Deleted { momentum } => Ok(Observation::Deleted {
            deleted_at: momentum,
        }),
        KeyChange::Unobserved => Ok(Observation::Unobserved),
    }
}

fn long_value(terms: &PreparedTerms, funding: &Opening, assets: &AssetOpening) -> [[u8; 32]; 9] {
    let mut words = [[0; 32]; 9];
    let [head @ .., point] = &mut words;
    entry_value_head(
        head,
        terms.long.recipient,
        funding.long,
        assets.long,
        BIP340_POINT_TYPE,
        32,
    );
    *point = terms.long.point_lock;
    words
}

pub(crate) fn secp256k1_value(
    recipient: [u8; 20],
    deposit: Deposit,
    asset: Asset,
    point: &[u8; 33],
) -> [[u8; 32]; 10] {
    let mut words = [[0; 32]; 10];
    let [head @ .., first, last] = &mut words;
    entry_value_head(head, recipient, deposit, asset, SECP256K1_POINT_TYPE, 33);
    first.copy_from_slice(&point[..32]);
    last[0] = point[32];
    words
}

fn entry_value_head(
    head: &mut [[u8; 32]; 8],
    recipient: [u8; 20],
    deposit: Deposit,
    asset: Asset,
    kind: u8,
    size: u8,
) {
    let [
        creator,
        token,
        amount,
        expiry,
        point_type,
        point_offset,
        destination,
        point_size,
    ] = head;
    creator[12..].copy_from_slice(&deposit.funder);
    token[22..].copy_from_slice(&asset.token);
    *amount = asset.amount;
    expiry[24..].copy_from_slice(&deposit.expires_at.to_be_bytes());
    point_type[31] = kind;
    point_offset[31] = 7 * 32;
    destination[12..].copy_from_slice(&recipient);
    point_size[31] = size;
}

#[cfg(test)]
mod tests;
