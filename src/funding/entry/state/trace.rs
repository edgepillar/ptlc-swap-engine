//! Exact storage facts at the anchor and each checked successor.

use sha2::{Digest, Sha256};

use crate::{
    Hash,
    view::{MomentumId, patch::KeyChange},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Basis {
    AnchorSnapshot,
    SignedPatch,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Fact {
    #[default]
    Unobserved,
    Known {
        basis: Basis,
        momentum: MomentumId,
        // A missing digest in known evidence represents a missing key.
        value_sha256: Option<Hash>,
    },
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StorageFacts {
    pub entry: Fact,
    pub reclaim_lock: Fact,
}

/// States for the exact selected entry and companion key. Snapshot-backed
/// facts inherit the separately supplied snapshot's authority and completeness.
#[derive(Debug, Eq, PartialEq)]
pub struct Trace {
    checkpoints: Vec<(MomentumId, StorageFacts)>,
    expected_entry_sha256: Hash,
}

impl Trace {
    pub fn at(&self, checkpoint: MomentumId) -> Option<StorageFacts> {
        self.checkpoints
            .iter()
            .find(|(id, _)| *id == checkpoint)
            .map(|(_, facts)| *facts)
    }

    /// SHA-256 of the agreement's canonical RC3 PTLC entry encoding.
    pub fn expected_entry_sha256(&self) -> Hash {
        self.expected_entry_sha256
    }

    pub(super) fn new(
        anchor: MomentumId,
        anchor_values: Option<[Option<&[u8]>; 2]>,
        expected_entry: &[u8],
    ) -> Self {
        let facts = if let Some([entry, lock]) = anchor_values {
            StorageFacts {
                entry: known(Basis::AnchorSnapshot, anchor, entry),
                reclaim_lock: known(Basis::AnchorSnapshot, anchor, lock),
            }
        } else {
            StorageFacts::default()
        };
        Self {
            checkpoints: vec![(anchor, facts)],
            expected_entry_sha256: Sha256::digest(expected_entry).into(),
        }
    }

    pub(super) fn observe(&mut self, checkpoint: MomentumId, [entry, lock]: [KeyChange<'_>; 2]) {
        let (_, previous) = self
            .checkpoints
            .last()
            .expect("trace begins at the selected anchor");
        let facts = StorageFacts {
            entry: apply(checkpoint, previous.entry, entry),
            reclaim_lock: apply(checkpoint, previous.reclaim_lock, lock),
        };
        self.checkpoints.push((checkpoint, facts));
    }
}

fn apply(checkpoint: MomentumId, previous: Fact, change: KeyChange<'_>) -> Fact {
    match change {
        KeyChange::Written { momentum, value } if momentum == checkpoint => {
            known(Basis::SignedPatch, momentum, Some(value))
        }
        KeyChange::Deleted { momentum } if momentum == checkpoint => {
            known(Basis::SignedPatch, momentum, None)
        }
        _ => previous,
    }
}

fn known(basis: Basis, momentum: MomentumId, value: Option<&[u8]>) -> Fact {
    Fact::Known {
        basis,
        momentum,
        value_sha256: value.map(|bytes| Sha256::digest(bytes).into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retains_shared_point_state_when_a_later_patch_changes_it() {
        let anchor = MomentumId {
            height: 4,
            hash: [1; 32],
        };
        let common = MomentumId {
            height: 5,
            hash: [2; 32],
        };
        let next = MomentumId {
            height: 6,
            hash: [3; 32],
        };
        let mut trace = Trace::new(anchor, Some([Some(b"entry"), None]), b"entry");
        let write = KeyChange::Written {
            momentum: common,
            value: b"lock",
        };
        trace.observe(common, [KeyChange::Unobserved, write]);
        trace.observe(next, [KeyChange::Deleted { momentum: next }, write]);

        assert_eq!(
            trace.at(common),
            Some(StorageFacts {
                entry: Fact::Known {
                    basis: Basis::AnchorSnapshot,
                    momentum: anchor,
                    value_sha256: Some(Sha256::digest(b"entry").into()),
                },
                reclaim_lock: Fact::Known {
                    basis: Basis::SignedPatch,
                    momentum: common,
                    value_sha256: Some(Sha256::digest(b"lock").into()),
                },
            })
        );
        let after = trace.at(next).unwrap();
        assert_eq!(
            after.entry,
            Fact::Known {
                basis: Basis::SignedPatch,
                momentum: next,
                value_sha256: None
            }
        );
        assert_eq!(after.reclaim_lock, trace.at(common).unwrap().reclaim_lock);
        assert_eq!(
            trace.at(MomentumId {
                hash: [4; 32],
                ..common
            }),
            None
        );
        let expected: Hash = Sha256::digest(b"entry").into();
        assert_eq!(trace.expected_entry_sha256(), expected);
    }
}
