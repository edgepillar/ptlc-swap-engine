//! Read keys from a separately pinned RC3 momentum database dump.

use sha2::{Digest, Sha256};

use crate::Hash;

use super::{MAX_PATCH_BYTES, MomentumId, View, read_record};

pub const MAX_SNAPSHOT_BYTES: usize = MAX_PATCH_BYTES;

/// Raw `DumpDB().Dump()` bytes and the external pin for their source and anchor.
pub struct Snapshot<'a> {
    pub bytes: &'a [u8],
    pub selection_digest: Hash,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    UnpinnedView,
    Size,
    Digest,
    Encoding,
    Frontier,
}

pub(crate) struct KeysAtAnchor<'a, const N: usize> {
    pub anchor: MomentumId,
    pub snapshot_sha256: Hash,
    pub values: [Option<&'a [u8]>; N],
}

pub(crate) fn verify_keys<'a, const N: usize>(
    view: &View,
    snapshot: Snapshot<'a>,
    selected_keys: [&[u8]; N],
) -> Result<KeysAtAnchor<'a, N>, Error> {
    if view.producer_selection.is_none() {
        return Err(Error::UnpinnedView);
    }
    if snapshot.bytes.is_empty() || snapshot.bytes.len() > MAX_SNAPSHOT_BYTES {
        return Err(Error::Size);
    }
    let snapshot_sha256: Hash = Sha256::digest(snapshot.bytes).into();
    if selection_digest(view, &snapshot_sha256) != snapshot.selection_digest {
        return Err(Error::Digest);
    }
    let anchor = view.selection.anchor;
    let mut bytes = snapshot.bytes;
    let mut previous_key = None;
    let mut values = [None; N];
    let mut frontier_found = false;
    let mut index_found = false;
    let mut anchor_record_found = false;
    let mut height_by_hash = [1; 33];
    height_by_hash[1..].copy_from_slice(&anchor.hash);
    let mut entry_by_height = [2; 9];
    let height = anchor.height.to_be_bytes();
    entry_by_height[1..].copy_from_slice(&height);
    let frontier = frontier_bytes(anchor);
    while !bytes.is_empty() {
        let (key, data) = read_record(&mut bytes).ok_or(Error::Encoding)?;
        let data = data.ok_or(Error::Encoding)?;
        if key.is_empty() || previous_key.is_some_and(|previous| previous >= key) {
            return Err(Error::Encoding);
        }
        previous_key = Some(key);
        match key {
            [0] => frontier_found = data == frontier.as_slice(),
            key if key == height_by_hash.as_slice() => index_found = data == height.as_slice(),
            key if key == entry_by_height.as_slice() => anchor_record_found = !data.is_empty(),
            _ => {
                for (selected_key, value) in selected_keys.iter().zip(&mut values) {
                    if key == *selected_key {
                        *value = Some(data);
                    }
                }
            }
        }
    }
    if !(frontier_found && index_found && anchor_record_found) {
        return Err(Error::Frontier);
    }
    Ok(KeysAtAnchor {
        anchor,
        snapshot_sha256,
        values,
    })
}

fn selection_digest(view: &View, snapshot_sha256: &Hash) -> Hash {
    let selection = view.selection;
    let mut digest = Sha256::new();
    digest.update(b"Zenon/PTLC/NoM/entry-snapshot/v1\0");
    digest.update(selection.source_id);
    digest.update(selection.chain_id.to_be_bytes());
    digest.update(selection.anchor.height.to_be_bytes());
    digest.update(selection.anchor.hash);
    digest.update(snapshot_sha256);
    digest.finalize().into()
}

fn frontier_bytes(anchor: MomentumId) -> Vec<u8> {
    // HashHeightProto wraps the 32-byte HashProto and a uint64 height.
    let mut bytes = Vec::with_capacity(47);
    bytes.extend_from_slice(&[0x0a, 34, 0x0a, 32]);
    bytes.extend_from_slice(&anchor.hash);
    bytes.push(0x10);
    let mut height = anchor.height;
    while height >= 128 {
        bytes.push((height as u8 & 0x7f) | 0x80);
        height >>= 7;
    }
    bytes.push(height as u8);
    bytes
}

#[cfg(test)]
mod tests;
