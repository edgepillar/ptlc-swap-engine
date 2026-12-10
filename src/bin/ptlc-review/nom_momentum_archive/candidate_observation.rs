use std::path::PathBuf;

use ptlc_swap_engine::view::{MomentumId, PinnedArchive, Selection};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::super::{
    config::{self, Hex, Momentum, hex},
    observation_report::momentum,
};

const MAX_OBSERVATION_BYTES: usize = 128 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CandidateObservation {
    path: PathBuf,
    sha256: Hex<32>,
    image_id: String,
    compose_plan_sha256: Hex<32>,
}

#[derive(Deserialize)]
struct Observation {
    schema: String,
    runtime: String,
    action_permission: String,
    image_id: String,
    chain_id: u64,
    genesis_momentum: Hex<32>,
    compose_plan_sha256: Hex<32>,
    roles: Roles<String>,
    reported_ptlc_spork: Option<Roles<Sample>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Roles<T> {
    pillar: T,
    rpc: T,
    pillar2: T,
    pillar3: T,
    observer: T,
}

impl<T> Roles<T> {
    fn named(self) -> [(&'static str, T); 5] {
        [
            ("pillar", self.pillar),
            ("rpc", self.rpc),
            ("pillar2", self.pillar2),
            ("pillar3", self.pillar3),
            ("observer", self.observer),
        ]
    }
}

#[derive(Deserialize)]
struct Sample {
    frontier: Momentum,
    status: String,
    activated: Option<bool>,
    enforcement_height: Option<u64>,
}

impl Sample {
    fn check_status(&self, height: u64) -> Result<(), &'static str> {
        let expected = match (self.activated, self.enforcement_height) {
            (None, None) => "ABSENT",
            (Some(false), Some(_)) => "INACTIVE",
            (Some(true), Some(enforcement)) if height > 1 && height >= enforcement => {
                "REPORTED_ACTIVE"
            }
            (Some(true), Some(_)) => "SCHEDULED",
            _ => return Err("candidate_observation_status"),
        };
        if self.status != expected {
            return Err("candidate_observation_status");
        }
        Ok(())
    }
}

impl CandidateObservation {
    pub(super) fn review(
        &self,
        selection: Selection,
        archive: &PinnedArchive,
    ) -> Result<Value, &'static str> {
        let bytes = config::read_bounded(&self.path, MAX_OBSERVATION_BYTES)
            .map_err(|_| "candidate_observation_read")?;
        if <[u8; 32]>::from(Sha256::digest(&bytes)) != self.sha256.0 {
            return Err("candidate_observation_digest");
        }
        let observed: Observation =
            serde_json::from_slice(&bytes).map_err(|_| "candidate_observation_format")?;
        let valid_image = self.image_id.strip_prefix("sha256:").is_some_and(|digest| {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        });
        if !valid_image
            || self.compose_plan_sha256.0 == [0; 32]
            || observed.schema != "ptlc-rc3-candidate-observation-v1"
            || observed.runtime != "READ_ONLY_OBSERVED"
            || observed.action_permission != "none"
            || observed.chain_id != selection.chain_id
            || observed.genesis_momentum.0 != selection.anchor.hash
            || observed.image_id != self.image_id
            || observed.compose_plan_sha256.0 != self.compose_plan_sha256.0
            || observed
                .roles
                .named()
                .iter()
                .any(|(_, status)| status != "running")
        {
            return Err("candidate_observation_scope");
        }

        let mut roles = serde_json::Map::new();
        let mut active_count = 0;
        let mut common_enforcement = None;
        let mut enforcement_agrees = true;
        let samples = observed
            .reported_ptlc_spork
            .ok_or("candidate_observation_format")?;
        for (role, sample) in samples.named() {
            let frontier: MomentumId = sample.frontier.into();
            if !archive.contains_momentum(frontier) {
                return Err("candidate_observation_frontier");
            }
            sample.check_status(frontier.height)?;
            if sample.status == "REPORTED_ACTIVE" {
                active_count += 1;
                if common_enforcement.is_some() && sample.enforcement_height != common_enforcement {
                    enforcement_agrees = false;
                }
                common_enforcement = sample.enforcement_height;
            }
            roles.insert(
                role.to_owned(),
                json!({"frontier":momentum(frontier), "status":sample.status,
                "enforcement_height":sample.enforcement_height}),
            );
        }
        let all_active = active_count == roles.len() && enforcement_agrees;
        Ok(
            json!({"sha256":hex(&self.sha256.0), "image_id":self.image_id,
            "compose_plan_sha256":hex(&self.compose_plan_sha256.0), "roles":roles,
            "all_roles_reported_active":all_active,
            "shared_enforcement_height":common_enforcement.filter(|_| all_active),
            "scope":"operator_selected_telemetry_on_verified_momentums", "action_permission":"none"}),
        )
    }
}
