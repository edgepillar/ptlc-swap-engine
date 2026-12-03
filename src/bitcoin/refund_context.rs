//! Refund clock and conditional NoM-first claim margins for a selected Bitcoin branch.

use bitcoin::{BlockHash, block::Header, consensus::deserialize};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{RefundLocktime, funding_proof, spend_capture};

const HEADER_BYTES: usize = 80;
const MEDIAN_HEADERS: usize = 11;
pub const MAX_HEADER_WINDOW_BYTES: usize = 4096 * HEADER_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Anchor {
    pub height: u32,
    pub block_hash: BlockHash,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    WindowSize,
    HeaderEncoding,
    Anchor,
    Parent,
    Tip,
    Height,
    FundingBlock,
    FundingInclusion,
    ClaimOutpoint,
    RefundOutpoint,
    TimingBounds,
    TimingOverflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Window {
    pub anchor: Anchor,
    pub tip: Anchor,
    pub funding_height: u32,
    pub next_block_height: u32,
    pub tip_median_time_past: u32,
    pub header_bytes_sha256: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpendPlacement {
    pub height: u32,
    pub order: FundingOrder,
}

pub type ClaimPlacement = SpendPlacement;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RefundPlacement {
    pub position: SpendPlacement,
    pub clock: Option<RefundClock>,
}

pub struct SpendWindow {
    pub window: Window,
    pub claim: Option<ClaimPlacement>,
    pub refund: Option<RefundPlacement>,
}

/// The supplied claim and refund in this window. This carries no chain authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SpendResolution {
    Unresolved,
    ClaimObserved,
    RefundObserved,
    FundingOrderConflict,
    RefundLocked,
    RefundClockUnestablished,
    ConflictingSpends,
}

impl SpendWindow {
    pub fn resolution(&self) -> SpendResolution {
        use SpendResolution::*;

        match (self.claim, self.refund) {
            (Some(_), Some(_)) => ConflictingSpends,
            (Some(claim), None) if claim.order.follows_funding() => ClaimObserved,
            (None, Some(refund)) if refund.position.order.follows_funding() => match refund.clock {
                Some(clock) if clock.passed() => RefundObserved,
                Some(_) => RefundLocked,
                None => RefundClockUnestablished,
            },
            (None, None) => Unresolved,
            _ => FundingOrderConflict,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FundingOrder {
    LaterBlock,
    SameBlock,
    BeforeFunding,
    ConflictingFundingPosition,
}

impl FundingOrder {
    fn follows_funding(self) -> bool {
        matches!(self, Self::LaterBlock | Self::SameBlock)
    }
}

/// Check a contiguous window between selected hashes. The caller supplies the
/// anchor height and is responsible for authenticating both pins and chain selection.
pub fn review(
    bytes: &[u8],
    anchor: Anchor,
    tip_hash: BlockHash,
    funding_hash: BlockHash,
) -> Result<Window, Error> {
    Ok(check_window(bytes, anchor, tip_hash, funding_hash, None, None)?.0)
}

/// Locate the exact funding and claim on one selected header branch.
/// Same-block order uses the positions from the full witness-committed block.
pub fn review_with_claim(
    bytes: &[u8], anchor: Anchor, tip_hash: BlockHash, funding: &funding_proof::MatchedOutput,
    claim: spend_capture::Inclusion,
) -> Result<(Window, Option<ClaimPlacement>), Error> {
    let checked = review_spends(bytes, anchor, tip_hash, funding, Some(claim), None)?;
    Ok((checked.window, checked.claim))
}

/// Locate witness-committed spends and their funding within one header window.
pub fn review_spends(
    bytes: &[u8], anchor: Anchor, tip_hash: BlockHash, funding: &funding_proof::MatchedOutput,
    claim: Option<spend_capture::Inclusion>, refund: Option<spend_capture::Inclusion>,
) -> Result<SpendWindow, Error> {
    let funding_report = funding.report();
    let selected = funding_report.inclusion.ok_or(Error::FundingInclusion)?;
    if claim.is_some_and(|spend| spend.spent_outpoint != funding_report.outpoint) {
        return Err(Error::ClaimOutpoint);
    }
    if refund.is_some_and(|spend| spend.spent_outpoint != funding_report.outpoint) {
        return Err(Error::RefundOutpoint);
    }
    let (window, positions) = check_window(
        bytes, anchor, tip_hash, selected.block_hash, claim.map(|spend| spend.block), refund.map(|spend| spend.block),
    )?;
    let placement = |spend: spend_capture::Inclusion, height| {
        let order = if height == window.funding_height {
            match spend.funding_index {
                Some(index) if index != selected.proof_index as usize => FundingOrder::ConflictingFundingPosition,
                Some(index) if index < spend.index => FundingOrder::SameBlock,
                Some(_) => FundingOrder::BeforeFunding,
                None => FundingOrder::ConflictingFundingPosition,
            }
        } else if spend.funding_index.is_some() {
            FundingOrder::ConflictingFundingPosition
        } else if height < window.funding_height {
            FundingOrder::BeforeFunding
        } else {
            FundingOrder::LaterBlock
        };
        SpendPlacement { height, order }
    };
    let claim = claim.zip(positions.claim).map(|(spend, height)| placement(spend, height));
    let refund = refund.zip(positions.refund).map(|(spend, (height, prior_median))| {
        let locktime = funding.refund_locktime;
        let observed = match locktime {
            RefundLocktime::BlockHeight(_) => Some(height),
            RefundLocktime::UnixTime(_) => prior_median,
        };
        RefundPlacement {
            position: placement(spend, height),
            clock: observed.map(|next_block_clock| RefundClock { locktime, next_block_clock }),
        }
    });
    Ok(SpendWindow { window, claim, refund })
}

#[derive(Default)]
struct Positions {
    claim: Option<u32>,
    refund: Option<(u32, Option<u32>)>,
}

fn check_window(
    bytes: &[u8], anchor: Anchor, tip_hash: BlockHash, funding_hash: BlockHash, claim_hash: Option<BlockHash>,
    refund_hash: Option<BlockHash>,
) -> Result<(Window, Positions), Error> {
    if !(MEDIAN_HEADERS * HEADER_BYTES..=MAX_HEADER_WINDOW_BYTES).contains(&bytes.len()) {
        return Err(Error::WindowSize);
    }
    let headers = bytes.chunks_exact(HEADER_BYTES);
    if !headers.remainder().is_empty() {
        return Err(Error::HeaderEncoding);
    }
    let count = headers.len() as u32;
    let next_block_height = anchor.height.checked_add(count).ok_or(Error::Height)?;
    let mut previous = None;
    let mut funding_height = None;
    let mut positions = Positions::default();
    let mut timestamps = [0; MEDIAN_HEADERS];
    for (offset, raw) in headers.enumerate() {
        let header: Header = deserialize(raw).map_err(|_| Error::HeaderEncoding)?;
        let hash = header.block_hash();
        match previous {
            None if hash != anchor.block_hash => return Err(Error::Anchor),
            Some(parent) if header.prev_blockhash != parent => return Err(Error::Parent),
            _ => {}
        }
        let height = anchor.height + offset as u32;
        if hash == funding_hash {
            funding_height = Some(height);
        }
        if Some(hash) == claim_hash {
            positions.claim = Some(height);
        }
        if Some(hash) == refund_hash {
            let prior_median = (offset >= MEDIAN_HEADERS).then(|| median_time(timestamps));
            positions.refund = Some((height, prior_median));
        }
        timestamps[offset % MEDIAN_HEADERS] = header.time;
        previous = Some(hash);
    }
    if previous != Some(tip_hash) {
        return Err(Error::Tip);
    }
    let window = Window {
        anchor,
        tip: Anchor { height: next_block_height - 1, block_hash: tip_hash },
        funding_height: funding_height.ok_or(Error::FundingBlock)?,
        next_block_height,
        tip_median_time_past: median_time(timestamps),
        header_bytes_sha256: Sha256::digest(bytes).into(),
    };
    Ok((window, positions))
}

fn median_time(mut timestamps: [u32; MEDIAN_HEADERS]) -> u32 {
    timestamps.sort_unstable();
    timestamps[MEDIAN_HEADERS / 2]
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RefundClock {
    pub locktime: RefundLocktime,
    pub next_block_clock: u32,
}

impl Window {
    /// Evaluate a refund with nLockTime equal to the agreed locktime and a
    /// nonfinal input sequence. Scope is the next-block absolute locktime.
    pub fn refund_clock(self, locktime: RefundLocktime) -> RefundClock {
        let next_block_clock = match locktime {
            RefundLocktime::BlockHeight(_) => self.next_block_height,
            RefundLocktime::UnixTime(_) => self.tip_median_time_past,
        };
        RefundClock { locktime, next_block_clock }
    }
}

impl RefundClock {
    pub fn passed(self) -> bool {
        self.next_block_clock > self.locktime.value()
    }
}

/// Caller-selected bounds in one analysis clock, in seconds.
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TimingAssumptions {
    pub nom_disclosure_time: u64,
    pub nom_earliest_expiry: u64,
    pub nom_latest_expiry: u64,
    pub bitcoin_earliest_refund: u64,
    pub nom_resolution_seconds: u64,
    pub bitcoin_resolution_seconds: u64,
    pub safety_margin_seconds: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimingComparison {
    pub nom_resolution_bound: u64,
    pub bitcoin_resolution_bound: u64,
    pub nom_margin_fits: bool,
    pub bitcoin_margin_fits: bool,
    pub refund_clock_passed: bool,
}

impl TimingAssumptions {
    /// Check both strict inequalities. The Bitcoin budget starts from the
    /// latest possible NoM expiry, including when disclosure is delayed.
    pub fn compare(self, refund: RefundClock) -> Result<TimingComparison, Error> {
        if [
            self.nom_disclosure_time, self.nom_earliest_expiry, self.bitcoin_earliest_refund,
            self.nom_resolution_seconds, self.bitcoin_resolution_seconds, self.safety_margin_seconds,
        ].contains(&0) || self.nom_earliest_expiry > self.nom_latest_expiry {
            return Err(Error::TimingBounds);
        }
        let bound = |start: u64, delay| {
            start.checked_add(delay).and_then(|time| time.checked_add(self.safety_margin_seconds))
                .ok_or(Error::TimingOverflow)
        };
        let nom_resolution_bound = bound(self.nom_disclosure_time, self.nom_resolution_seconds)?;
        let bitcoin_resolution_bound = bound(self.nom_latest_expiry, self.bitcoin_resolution_seconds)?;
        Ok(TimingComparison {
            nom_resolution_bound,
            bitcoin_resolution_bound,
            nom_margin_fits: nom_resolution_bound < self.nom_earliest_expiry,
            bitcoin_margin_fits: bitcoin_resolution_bound < self.bitcoin_earliest_refund,
            refund_clock_passed: refund.passed(),
        })
    }
}
