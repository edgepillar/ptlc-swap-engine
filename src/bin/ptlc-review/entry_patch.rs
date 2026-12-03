use std::path::PathBuf;

use ptlc_swap_engine::{PreparedTerms, funding::{self, entry::state}, payout, view::{MomentumId, View, patch}};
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

pub(super) fn review(
    pins: &[FilePin], view: &View, terms: &PreparedTerms, funding: &funding::Opening, assets: &payout::Opening,
) -> Result<Value, &'static str> {
    if pins.is_empty() || pins.len() != view.successor_count() {
        return Err("entry_patch_window");
    }
    let mut digest = Sha256::new();
    digest.update(b"Zenon/PTLC/NoM/entry-patch-window/v1\0");
    digest.update((pins.len() as u64).to_be_bytes());
    let mut bytes = Vec::with_capacity(pins.len());
    for pin in pins {
        let raw = config::read_bounded(&pin.path, patch::MAX_PATCH_BYTES).map_err(|error| match error {
            config::InputError::Read => "entry_patch_read",
            config::InputError::Size => "entry_patch_size",
        })?;
        if <[u8; 32]>::from(Sha256::digest(&raw)) != pin.sha256.0 {
            return Err("entry_patch_digest");
        }
        digest.update(pin.height.to_be_bytes());
        digest.update(pin.hash.0);
        digest.update(pin.sha256.0);
        bytes.push(raw);
    }
    let patches: Vec<_> = pins.iter().zip(&bytes).map(|(pin, raw)| patch::Patch {
        momentum: MomentumId { height: pin.height, hash: pin.hash.0 },
        bytes: raw,
    }).collect();
    let observation = state::replay_long(view, &patches, terms, funding, assets).map_err(|error| match error {
        state::Error::Agreement => "entry_patch_agreement",
        state::Error::TermsMismatch => "entry_patch_terms",
        state::Error::Patch(error) => match error {
            patch::Error::UnpinnedView => "entry_patch_producers",
            patch::Error::EmptyWindow | patch::Error::WindowMismatch => "entry_patch_window",
            patch::Error::PatchSize(_) => "entry_patch_size",
            patch::Error::Commitment(_) => "entry_patch_commitment",
            patch::Error::Encoding(_) => "entry_patch_encoding",
        },
    })?;
    let (status, last_change) = match observation {
        state::Observation::MatchedTerms { written_at } => ("matched_terms", Some(written_at)),
        state::Observation::Deleted { deleted_at } => ("deleted", Some(deleted_at)),
        state::Observation::Unobserved => ("unobserved", None),
    };
    Ok(json!({
        "status":status, "scope":"producer_pinned_selected_view", "tip":observation_report::momentum(view.tip()),
        "last_change":last_change.map(observation_report::momentum), "patch_count":pins.len(),
        "window_sha256":config::hex(&digest.finalize()),
        "canonicality":"not_established", "finality":"not_established", "action_permission":"none",
    }))
}
