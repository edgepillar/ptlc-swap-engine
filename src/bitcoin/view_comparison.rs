//! Compare selected Bitcoin header windows and their archived spend references.

use bitcoin::{BlockHash, hashes::Hash};
use sha2::{Digest, Sha256};

use super::{
    funding_spends::Spend,
    refund_context::{Anchor, HEADER_BYTES, MAX_HEADER_WINDOW_BYTES, Window},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Relation {
    SameTip,
    LeftTipIsAncestor,
    RightTipIsAncestor,
    Diverged,
    NoSharedHeader,
    NoHeightOverlap,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BranchComparison {
    pub relation: Relation,
    pub last_common: Option<Anchor>,
}

/// Compare exact headers at their selected heights. A shared prefix may start
/// above either chain's origin because both inputs are bounded windows.
pub fn compare_branches(
    left: &Window,
    left_bytes: &[u8],
    right: &Window,
    right_bytes: &[u8],
) -> Option<BranchComparison> {
    check_window_bytes(left, left_bytes)?;
    check_window_bytes(right, right_bytes)?;
    let start = left.anchor.height.max(right.anchor.height);
    let end = left.tip.height.min(right.tip.height);
    if start > end {
        return Some(BranchComparison {
            relation: Relation::NoHeightOverlap,
            last_common: None,
        });
    }
    let last_common = (start..=end).rev().find_map(|height| {
        let a = header_at(left_bytes, left.anchor.height, height);
        let b = header_at(right_bytes, right.anchor.height, height);
        (a == b).then(|| Anchor {
            height,
            block_hash: BlockHash::hash(a),
        })
    });
    let relation = match last_common {
        None => Relation::NoSharedHeader,
        Some(common) => match (common == left.tip, common == right.tip) {
            (true, true) => Relation::SameTip,
            (true, false) => Relation::LeftTipIsAncestor,
            (false, true) => Relation::RightTipIsAncestor,
            (false, false) => Relation::Diverged,
        },
    };
    Some(BranchComparison {
        relation,
        last_common,
    })
}

fn header_at(bytes: &[u8], anchor_height: u32, height: u32) -> &[u8] {
    let offset = ((height - anchor_height) as usize) * HEADER_BYTES;
    &bytes[offset..offset + HEADER_BYTES]
}

fn check_window_bytes(window: &Window, bytes: &[u8]) -> Option<()> {
    let count = window
        .tip
        .height
        .checked_sub(window.anchor.height)?
        .checked_add(1)? as usize;
    if bytes.len() > MAX_HEADER_WINDOW_BYTES
        || count.checked_mul(HEADER_BYTES)? != bytes.len()
        || <[u8; 32]>::from(Sha256::digest(bytes)) != window.header_bytes_sha256
    {
        return None;
    }
    Some(())
}

pub struct SpendComparison {
    pub retained: Vec<Spend>,
    pub reincluded: Vec<(Spend, Spend)>,
    pub different_witness: Vec<(Spend, Spend)>,
    pub left_only: Vec<Spend>,
    pub right_only: Vec<Spend>,
}

/// Compare references from two complete archives of the same outpoint.
/// Pair a moved reference only when the txid and input index
/// identify one observation on each side.
pub fn compare_spends(left: &[Spend], right: &[Spend]) -> SpendComparison {
    let mut checked = SpendComparison {
        retained: Vec::new(),
        reincluded: Vec::new(),
        different_witness: Vec::new(),
        left_only: Vec::new(),
        right_only: Vec::new(),
    };
    for spend in left {
        if right.contains(spend) {
            checked.retained.push(*spend);
        } else {
            checked.left_only.push(*spend);
        }
    }
    checked
        .right_only
        .extend(right.iter().filter(|spend| !left.contains(spend)).copied());
    let same_input = |a: Spend, b: Spend| a.txid == b.txid && a.input_index == b.input_index;
    for prior in &checked.left_only {
        if left
            .iter()
            .filter(|spend| same_input(*prior, **spend))
            .count()
            != 1
            || right
                .iter()
                .filter(|spend| same_input(*prior, **spend))
                .count()
                != 1
        {
            continue;
        }
        let Some(current) = checked
            .right_only
            .iter()
            .find(|spend| same_input(*prior, **spend))
        else {
            continue;
        };
        let pairs = if prior.wtxid == current.wtxid {
            &mut checked.reincluded
        } else {
            &mut checked.different_witness
        };
        pairs.push((*prior, *current));
    }
    for (previous, current) in checked.reincluded.iter().chain(&checked.different_witness) {
        checked.left_only.retain(|spend| spend != previous);
        checked.right_only.retain(|spend| spend != current);
    }
    checked
}
