use std::path::PathBuf;

use ptlc_swap_engine::{
    PreparedTerms,
    funding::{self, entry::state},
    payout,
    view::{MAX_WINDOW, MomentumId, View, patch},
};
use ptlc_swap_engine::{
    funding::entry::state::trace::{Basis, Fact, Trace},
    view::patch::snapshot,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{config, observation_report};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FilePin {
    height: u64,
    hash: config::Hex<32>,
    path: PathBuf,
    sha256: config::Hex<32>,
}

pub(super) struct PatchWindow<'a> {
    pins: &'a [FilePin],
    bytes: Vec<Vec<u8>>,
    pub digest: [u8; 32],
}

impl<'a> PatchWindow<'a> {
    pub(super) fn load(pins: &'a [FilePin]) -> Result<Self, &'static str> {
        if pins.len() > MAX_WINDOW as usize {
            return Err("entry_patch_window");
        }
        let mut digest = Sha256::new();
        digest.update(b"Zenon/PTLC/NoM/entry-patch-window/v1\0");
        digest.update((pins.len() as u64).to_be_bytes());
        let mut bytes = Vec::with_capacity(pins.len());
        for pin in pins {
            let raw =
                config::read_bounded(&pin.path, patch::MAX_PATCH_BYTES).map_err(
                    |error| match error {
                        config::InputError::Read => "entry_patch_read",
                        config::InputError::Size => "entry_patch_size",
                    },
                )?;
            if <[u8; 32]>::from(Sha256::digest(&raw)) != pin.sha256.0 {
                return Err("entry_patch_digest");
            }
            digest.update(pin.height.to_be_bytes());
            digest.update(pin.hash.0);
            digest.update(pin.sha256.0);
            bytes.push(raw);
        }
        Ok(Self {
            pins,
            bytes,
            digest: digest.finalize().into(),
        })
    }

    pub(super) fn patches(&self) -> Vec<patch::Patch<'_>> {
        self.pins
            .iter()
            .zip(&self.bytes)
            .map(|(pin, raw)| patch::Patch {
                momentum: MomentumId {
                    height: pin.height,
                    hash: pin.hash.0,
                },
                bytes: raw,
            })
            .collect()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SnapshotPin {
    path: PathBuf,
    selection_digest: config::Hex<32>,
}

pub(super) struct Review {
    pub report: Value,
    pub storage: StorageReview,
}

pub(super) struct StorageReview {
    trace: Trace,
    include_reclaim_lock: bool,
}

impl StorageReview {
    pub(super) fn at(&self, checkpoint: MomentumId) -> Option<state::trace::StorageFacts> {
        self.trace.at(checkpoint)
    }

    pub(super) fn expected_entry_sha256(&self) -> [u8; 32] {
        self.trace.expected_entry_sha256()
    }
}

pub(super) fn review(
    pins: &[FilePin],
    baseline: Option<&SnapshotPin>,
    include_reclaim_lock: bool,
    view: &View,
    terms: &PreparedTerms,
    funding: &funding::Opening,
    assets: &payout::Opening,
) -> Result<Review, &'static str> {
    if (pins.is_empty() && baseline.is_none()) || pins.len() != view.successor_count() {
        return Err("entry_patch_window");
    }
    let window = PatchWindow::load(pins)?;
    let patches = window.patches();
    let (observation, reclaim_lock, anchor_check, unchanged_status, trace) = if let Some(pin) =
        baseline
    {
        let bytes =
            config::read_bounded(&pin.path, snapshot::MAX_SNAPSHOT_BYTES).map_err(|error| {
                match error {
                    config::InputError::Read => "entry_snapshot_read",
                    config::InputError::Size => "entry_snapshot_size",
                }
            })?;
        let snapshot = snapshot::Snapshot {
            bytes: &bytes,
            selection_digest: pin.selection_digest.0,
        };
        let checked =
            state::replay_long_from_snapshot(view, &patches, snapshot, terms, funding, assets)
                .map_err(state_error)?;
        let (anchor_status, unchanged) = match checked.anchor_state {
            state::AnchorState::MatchedTerms => ("matched_terms", "anchor_matched_terms"),
            state::AnchorState::Absent => ("absent", "anchor_absent"),
        };
        let anchor_check = json!({
            "status":anchor_status, "anchor":observation_report::momentum(checked.anchor),
            "sha256":config::hex(&checked.snapshot_sha256), "selection_digest":config::hex(&pin.selection_digest.0),
            "authority":"not_established", "completeness":"not_established",
        });
        (
            checked.last_change,
            checked.reclaim_lock,
            Some(anchor_check),
            unchanged,
            checked.storage,
        )
    } else {
        let checked = state::replay_long_with_reclaim_lock(view, &patches, terms, funding, assets)
            .map_err(state_error)?;
        (
            checked.entry,
            checked.reclaim_lock,
            None,
            "unobserved",
            checked.storage,
        )
    };
    let (status, last_change) = match observation {
        state::Observation::MatchedTerms { written_at } => ("matched_terms", Some(written_at)),
        state::Observation::Deleted { deleted_at } => ("deleted", Some(deleted_at)),
        state::Observation::Unobserved => (unchanged_status, None),
    };
    let mut report = json!({
        "status":status, "scope":"producer_pinned_selected_view", "tip":observation_report::momentum(view.tip()),
        "last_change":last_change.map(observation_report::momentum), "patch_count":pins.len(),
        "window_sha256":config::hex(&window.digest),
        "canonicality":"not_established", "finality":"not_established", "action_permission":"none",
    });
    if let Some(anchor_check) = anchor_check {
        report["anchor_snapshot"] = anchor_check;
    }
    if include_reclaim_lock {
        report["reclaim_lock"] = reclaim_lock_report(&reclaim_lock);
    }
    Ok(Review {
        report,
        storage: StorageReview {
            trace,
            include_reclaim_lock,
        },
    })
}

pub(super) fn compare_at(
    left: Option<&StorageReview>,
    right: Option<&StorageReview>,
    checkpoint: MomentumId,
) -> Result<Option<Value>, &'static str> {
    if left.is_none() && right.is_none() {
        return Ok(None);
    }
    let at = |review: Option<&StorageReview>| {
        review
            .map(|review| review.at(checkpoint).ok_or("comparison_entry_checkpoint"))
            .transpose()
            .map(Option::unwrap_or_default)
    };
    let left_facts = at(left)?;
    let right_facts = at(right)?;
    let mut report = json!({
        "checkpoint":observation_report::momentum(checkpoint),
        "entry":compare_facts(left_facts.entry, right_facts.entry),
        "canonicality":"not_established", "finality":"not_established", "snapshot_authority":"not_established",
        "action_permission":"none",
    });
    if left.is_some_and(|review| review.include_reclaim_lock)
        && right.is_some_and(|review| review.include_reclaim_lock)
    {
        report["reclaim_lock"] = compare_facts(left_facts.reclaim_lock, right_facts.reclaim_lock);
    }
    Ok(Some(report))
}

fn compare_facts(left: Fact, right: Fact) -> Value {
    let status = match (left, right) {
        (
            Fact::Known {
                value_sha256: l, ..
            },
            Fact::Known {
                value_sha256: r, ..
            },
        ) => {
            if l == r {
                "match"
            } else {
                "mismatch"
            }
        }
        _ => "unobserved",
    };
    json!({"status":status, "left":storage_fact(left), "right":storage_fact(right)})
}

pub(super) fn storage_fact(fact: Fact) -> Value {
    match fact {
        Fact::Unobserved => json!({"status":"unobserved"}),
        Fact::Known {
            basis,
            momentum,
            value_sha256,
        } => {
            let source = match basis {
                Basis::AnchorSnapshot => "anchor_snapshot",
                Basis::SignedPatch => "signed_patch",
            };
            let status = if value_sha256.is_some() {
                "present"
            } else {
                "absent"
            };
            json!({"status":status, "source":source, "momentum":observation_report::momentum(momentum)})
        }
    }
}

pub(super) fn reclaim_lock_report(observation: &state::ReclaimLockObservation) -> Value {
    let (source, momentum, state) = match *observation {
        state::ReclaimLockObservation::Unobserved => return json!({"status":"unobserved"}),
        state::ReclaimLockObservation::Anchor { momentum, state } => {
            ("anchor_snapshot", momentum, state)
        }
        state::ReclaimLockObservation::SignedPatch { momentum, state } => {
            ("signed_patch", momentum, state)
        }
    };
    let (status, point_type) = match state {
        state::ReclaimLockState::Absent => ("absent", None),
        state::ReclaimLockState::Ed25519 => ("present", Some("ed25519")),
        state::ReclaimLockState::Bip340 => ("present", Some("bip340")),
        state::ReclaimLockState::NonCanonicalValue => ("noncanonical_value", None),
    };
    json!({"status":status, "source":source, "momentum":observation_report::momentum(momentum), "point_type":point_type})
}

fn state_error(error: state::Error) -> &'static str {
    match error {
        state::Error::Agreement => "entry_patch_agreement",
        state::Error::TermsMismatch => "entry_patch_terms",
        state::Error::SnapshotTermsMismatch => "entry_snapshot_terms",
        state::Error::Snapshot(error) => match error {
            snapshot::Error::UnpinnedView => "entry_patch_producers",
            snapshot::Error::Size => "entry_snapshot_size",
            snapshot::Error::Digest => "entry_snapshot_digest",
            snapshot::Error::Encoding => "entry_snapshot_encoding",
            snapshot::Error::Frontier => "entry_snapshot_frontier",
        },
        state::Error::Patch(error) => patch_error(error),
    }
}

pub(super) fn patch_error(error: patch::Error) -> &'static str {
    match error {
        patch::Error::UnpinnedView => "entry_patch_producers",
        patch::Error::EmptyWindow | patch::Error::WindowMismatch => "entry_patch_window",
        patch::Error::PatchSize(_) => "entry_patch_size",
        patch::Error::Commitment(_) => "entry_patch_commitment",
        patch::Error::Encoding(_) => "entry_patch_encoding",
    }
}
