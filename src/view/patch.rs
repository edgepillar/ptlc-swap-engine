//! Replay ledger keys from exact, producer-pinned momentum patches.

use sha3::{Digest, Sha3_256};

use super::{MomentumId, View};
use crate::Hash;

pub mod snapshot;

/// Offline input limit per raw patch.
pub const MAX_PATCH_BYTES: usize = 512 * 1024;

/// Raw `Patch.Dump()` bytes for a specified momentum.
pub struct Patch<'a> {
    pub momentum: MomentumId,
    pub bytes: &'a [u8],
}

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    UnpinnedView,
    EmptyWindow,
    WindowMismatch,
    PatchSize(MomentumId),
    Commitment(MomentumId),
    Encoding(MomentumId),
}

/// The last authenticated operation on a key within the selected window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyChange<'a> {
    Written {
        momentum: MomentumId,
        value: &'a [u8],
    },
    Deleted {
        momentum: MomentumId,
    },
    /// No operation was observed. The key's state at the anchor is unknown.
    Unobserved,
}

/// Verify each patch from the first successor of the anchor through the tip
/// and replay operations for one exact physical key. Source authority,
/// canonicality, finality and interpretation of the key and value require
/// independent evidence.
pub fn replay_key<'a>(
    view: &View,
    patches: &[Patch<'a>],
    key: &[u8],
) -> Result<KeyChange<'a>, Error> {
    let [change] = replay_keys(view, patches, [key], |_, _| ())?;
    Ok(change)
}

pub(crate) fn replay_keys<'a, const N: usize>(
    view: &View,
    patches: &[Patch<'a>],
    keys: [&[u8]; N],
    mut observe: impl FnMut(MomentumId, [KeyChange<'a>; N]),
) -> Result<[KeyChange<'a>; N], Error> {
    if view.producer_selection.is_none() {
        return Err(Error::UnpinnedView);
    }
    if view.momentums.is_empty() {
        return Err(Error::EmptyWindow);
    }
    if patches.len() != view.momentums.len() {
        return Err(Error::WindowMismatch);
    }
    let mut changes = [KeyChange::Unobserved; N];
    for (momentum, patch) in view.momentums.iter().zip(patches) {
        let id = momentum.id;
        if patch.momentum != id {
            return Err(Error::WindowMismatch);
        }
        if patch.bytes.len() > MAX_PATCH_BYTES {
            return Err(Error::PatchSize(id));
        }
        if <Hash>::from(Sha3_256::digest(patch.bytes)) != momentum.changes_hash {
            return Err(Error::Commitment(id));
        }
        apply_operations(id, patch.bytes, &keys, &mut changes)?;
        observe(id, changes);
    }
    Ok(changes)
}

fn apply_operations<'a>(
    momentum: MomentumId,
    mut bytes: &'a [u8],
    keys: &[&[u8]],
    changes: &mut [KeyChange<'a>],
) -> Result<(), Error> {
    while !bytes.is_empty() {
        let (key, value) = read_record(&mut bytes).ok_or(Error::Encoding(momentum))?;
        for (selected_key, change) in keys.iter().zip(changes.iter_mut()) {
            if key == *selected_key {
                *change = match value {
                    Some(value) => KeyChange::Written { momentum, value },
                    None => KeyChange::Deleted { momentum },
                };
            }
        }
    }
    Ok(())
}

pub(crate) fn read_record<'a>(bytes: &mut &'a [u8]) -> Option<(&'a [u8], Option<&'a [u8]>)> {
    let (&kind, rest) = bytes.split_first()?;
    *bytes = rest;
    let key = read_field(bytes)?;
    let value = match kind {
        0 => None,
        1 => Some(read_field(bytes)?),
        _ => return None,
    };
    Some((key, value))
}

fn read_field<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let mut length = 0;
    // An in-bounds field length fits in at most three unsigned varint bytes.
    for shift in [0, 7, 14] {
        let (&byte, rest) = bytes.split_first()?;
        *bytes = rest;
        length |= usize::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            if (shift != 0 && byte == 0) || length > MAX_PATCH_BYTES {
                return None;
            }
            let (field, rest) = bytes.split_at_checked(length)?;
            *bytes = rest;
            return Some(field);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: MomentumId = MomentumId {
        height: 2,
        hash: [4; 32],
    };

    fn last_operation<'a>(
        momentum: MomentumId,
        bytes: &'a [u8],
        key: &[u8],
    ) -> Result<KeyChange<'a>, Error> {
        let mut changes = [KeyChange::Unobserved];
        apply_operations(momentum, bytes, &[key], &mut changes)?;
        Ok(changes[0])
    }

    #[test]
    fn replays_ordered_operations_and_distinguishes_empty_value_from_delete() {
        let write = b"\x01\x01k\x01a";
        let delete = b"\x00\x01k";
        let empty_write = b"\x01\x01k\x00";
        let operations = [write.as_slice(), delete, empty_write, b"\x00\x02kk"].concat();
        assert_eq!(
            last_operation(ID, &operations, b"k"),
            Ok(KeyChange::Written {
                momentum: ID,
                value: b""
            })
        );
        assert_eq!(
            last_operation(ID, &operations[..write.len() + delete.len()], b"k"),
            Ok(KeyChange::Deleted { momentum: ID })
        );
        assert_eq!(
            last_operation(ID, &operations, b"q"),
            Ok(KeyChange::Unobserved)
        );
    }

    #[test]
    fn checks_complete_encoding_even_after_a_selected_write() {
        for malformed in [
            b"\x02\x00".as_slice(),
            b"\x00\x81",
            b"\x00\x81\x00k",
            b"\x00\x02k",
            b"\x00\x80\x80\x80\x00",
            b"\x00\x81\x80\x20",
            b"\x01\x01q",
            b"\x01\x01q\x02v",
        ] {
            let bytes = [b"\x01\x01k\x01v".as_slice(), malformed].concat();
            assert_eq!(last_operation(ID, &bytes, b"k"), Err(Error::Encoding(ID)));
        }
    }

    #[test]
    fn replays_two_keys_in_order_without_resetting_untouched_state() {
        let next = MomentumId {
            height: 3,
            hash: [5; 32],
        };
        let mut changes = [KeyChange::Unobserved; 2];
        let keys = [b"k".as_slice(), b"l".as_slice()];
        apply_operations(ID, b"\x01\x01k\x01a\x01\x01l\x01b", &keys, &mut changes).unwrap();
        apply_operations(next, b"\x01\x01l\x01c\x00\x01l", &keys, &mut changes).unwrap();
        assert_eq!(
            changes,
            [
                KeyChange::Written {
                    momentum: ID,
                    value: b"a"
                },
                KeyChange::Deleted { momentum: next }
            ]
        );
    }
}
