use std::{io, net::SocketAddr, path::PathBuf};

use ptlc_swap_engine::{
    exchange::{CollectionAttemptError, CollectionPlan, LegBlocks, ReclaimBlocks},
    local_http::LoopbackHttpSource,
};
use serde::Deserialize;

use super::config::{self, Hex};

type Digest = Hex<32>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LoopbackTransport {
    pub curl: PathBuf,
    pub endpoint: SocketAddr,
    pub operator_source: Digest,
}

impl LoopbackTransport {
    pub(super) fn source_id(&self) -> Result<[u8; 32], &'static str> {
        LoopbackHttpSource::source_identifier(self.endpoint, self.operator_source.0)
            .map_err(|_| "rpc_transport")
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FilePin {
    pub path: PathBuf,
    pub sha256: Digest,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ArchiveTransport {
    pub source_id: Digest,
    pub transcript: FilePin,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum Transport {
    Loopback(LoopbackTransport),
    Archive(ArchiveTransport),
}

impl Transport {
    pub(super) fn source_id(&self) -> Result<[u8; 32], &'static str> {
        match self {
            Self::Loopback(input) => input.source_id(),
            Self::Archive(input) if input.source_id.0 != [0; 32] => Ok(input.source_id.0),
            Self::Archive(_) => Err("source_selection"),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reclaim {
    send: Digest,
    contract_receive: Option<Digest>,
    funder_receive: Option<Digest>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Leg {
    create: Digest,
    create_receive: Option<Digest>,
    unlock_receive: Option<Digest>,
    recipient_receive: Option<Digest>,
    reclaim: Option<Reclaim>,
}

impl Leg {
    fn blocks(&self) -> LegBlocks {
        LegBlocks {
            create: self.create.0,
            create_receive: self.create_receive.map(|hash| hash.0),
            unlock_receive: self.unlock_receive.map(|hash| hash.0),
            recipient_receive: self.recipient_receive.map(|hash| hash.0),
            reclaim: self.reclaim.as_ref().map(|reclaim| ReclaimBlocks {
                send: reclaim.send.0,
                contract_receive: reclaim.contract_receive.map(|hash| hash.0),
                funder_receive: reclaim.funder_receive.map(|hash| hash.0),
            }),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Policy {
    pub producer_selection: Digest,
    pub required_checkpoint: Option<Digest>,
    expected_tip: config::Momentum,
    first_request_id: u64,
    short: Option<Leg>,
    long: Option<Leg>,
    pub transport: Transport,
    pub collection_attempt: Option<Digest>,
    #[serde(default)]
    pub track_attempt_accounts: bool,
}

impl Policy {
    pub(super) fn plan(&self) -> CollectionPlan {
        CollectionPlan {
            expected_tip: self.expected_tip.into(),
            first_request_id: self.first_request_id,
            short: self.short.as_ref().map(Leg::blocks),
            long: self.long.as_ref().map(Leg::blocks),
        }
    }
}

pub(super) fn parse(
    payload: &[u8],
) -> Result<config::Inputs<Policy, Option<Digest>>, &'static str> {
    let inputs =
        config::parse::<Policy, Option<Digest>>(payload, "ptlc-nom-collection-observation-v1")?;
    if inputs.capture_manifest.is_some() {
        return Err("config_format");
    }
    if inputs.policy.track_attempt_accounts && inputs.policy.collection_attempt.is_none() {
        return Err("collection_attempt_required");
    }
    Ok(inputs)
}

pub(super) fn attempt_error(error: CollectionAttemptError) -> &'static str {
    match error {
        CollectionAttemptError::InvalidId => "collection_attempt_id",
        CollectionAttemptError::Exists => "collection_attempt_exists",
        CollectionAttemptError::Missing => "collection_attempt_missing",
        CollectionAttemptError::InvalidRecord => "collection_attempt_invalid",
        CollectionAttemptError::Selection => "collection_attempt_selection",
        CollectionAttemptError::Incomplete => "collection_attempt_incomplete",
        CollectionAttemptError::Storage(error) if error.kind() == io::ErrorKind::WouldBlock => {
            "collection_attempt_busy"
        }
        CollectionAttemptError::Storage(_) => "collection_attempt_storage",
    }
}
