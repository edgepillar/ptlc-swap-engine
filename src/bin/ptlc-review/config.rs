use std::{fs::{self, File}, io::Read, path::{Path, PathBuf}};

use ptlc_swap_engine::{LegTerms, Terms, exchange::resolution::review::Policy, funding, payout,
    view::{MomentumId, ProducerPin}, view_history::AnchorPin};
use serde::{Deserialize, Deserializer, de::Error as _};

const MAX_CONFIG_BYTES: usize = 32 * 1024;
const SCHEMA: &str = "ptlc-nom-resolution-review-v1";

#[derive(Clone, Copy)]
pub struct Hex<const N: usize>(pub [u8; N]);

impl<'de, const N: usize> Deserialize<'de> for Hex<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        if raw.len() != 2 * N || !raw.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) {
            return Err(D::Error::custom("invalid lowercase hex field"));
        }
        let mut decoded = [0; N];
        for (index, byte) in decoded.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&raw[2 * index..2 * index + 2], 16).map_err(D::Error::custom)?;
        }
        Ok(Self(decoded))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Directories {
    pub journal: PathBuf,
    pub view_history: PathBuf,
    pub captures: PathBuf,
    pub rpc: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Momentum {
    height: u64,
    hash: Hex<32>,
}

impl From<Momentum> for MomentumId {
    fn from(value: Momentum) -> Self {
        Self { height: value.height, hash: value.hash.0 }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Producer {
    momentum: Momentum,
    public_key: Hex<32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct History {
    source_id: Hex<32>,
    anchor: Momentum,
    producers: Vec<Producer>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Leg {
    entry_id: Hex<32>,
    recipient: Hex<20>,
    entry_key: Hex<32>,
    pre_signature: Hex<65>,
    funder: Hex<20>,
    expires_at: u64,
    token: Hex<10>,
    amount: Hex<32>,
}

impl Leg {
    fn terms(&self) -> LegTerms {
        LegTerms { entry_id: self.entry_id.0, recipient: self.recipient.0, entry_key: self.entry_key.0,
            pre_signature: self.pre_signature.0 }
    }

    fn deposit(&self) -> funding::Deposit {
        funding::Deposit { funder: self.funder.0, expires_at: self.expires_at }
    }

    fn asset(&self) -> payout::Asset {
        payout::Asset { token: self.token.0, amount: self.amount.0 }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Agreement {
    chain_id: u64,
    adaptor: Hex<33>,
    context_root: Hex<32>,
    minimum_gap_seconds: u64,
    short: Leg,
    long: Leg,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Limits {
    expected_head: Hex<32>,
    producer_selection: Hex<32>,
    reference_time: u64,
    maximum_age_seconds: u64,
    minimum_successors: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    schema: String,
    directories: Directories,
    history: History,
    agreement: Agreement,
    policy: Limits,
    capture_manifest: Hex<32>,
}

pub struct Inputs {
    pub directories: Directories,
    pub anchor: AnchorPin,
    pub producers: Vec<ProducerPin>,
    pub terms: Terms,
    pub funding: funding::Opening,
    pub assets: payout::Opening,
    pub policy: Policy,
    pub capture_manifest: [u8; 32],
}

pub enum InputError {
    Read,
    Size,
}

pub fn read_bounded(path: &Path, maximum: usize) -> Result<Vec<u8>, InputError> {
    if !fs::metadata(path).map_err(|_| InputError::Read)?.is_file() {
        return Err(InputError::Read);
    }
    let file = File::open(path).map_err(|_| InputError::Read)?;
    if !file.metadata().map_err(|_| InputError::Read)?.is_file() {
        return Err(InputError::Read);
    }
    let mut payload = Vec::new();
    file.take((maximum + 1) as u64).read_to_end(&mut payload).map_err(|_| InputError::Read)?;
    if payload.len() > maximum {
        return Err(InputError::Size);
    }
    Ok(payload)
}

pub fn read(path: &Path) -> Result<Inputs, &'static str> {
    let payload = read_bounded(path, MAX_CONFIG_BYTES).map_err(|error| match error {
        InputError::Read => "config_read",
        InputError::Size => "config_size",
    })?;
    let config: Config = serde_json::from_slice(&payload).map_err(|_| "config_format")?;
    if config.schema != SCHEMA {
        return Err("config_schema");
    }

    let agreement = config.agreement;
    let funding = funding::Opening { context_root: agreement.context_root.0, minimum_gap_seconds: agreement.minimum_gap_seconds,
        short: agreement.short.deposit(), long: agreement.long.deposit() };
    let assets = payout::Opening { context_digest: funding.context_digest(), short: agreement.short.asset(), long: agreement.long.asset() };
    let terms = Terms { agreement_digest: assets.agreement_digest(), chain_id: agreement.chain_id, adaptor: agreement.adaptor.0,
        short: agreement.short.terms(), long: agreement.long.terms() };
    let anchor = AnchorPin { source_id: config.history.source_id.0, chain_id: agreement.chain_id, anchor: config.history.anchor.into() };
    let producers = config.history.producers.into_iter().map(|producer| ProducerPin {
        momentum: producer.momentum.into(), public_key: producer.public_key.0,
    }).collect();
    let limits = config.policy;
    let policy = Policy { expected_head: limits.expected_head.0, producer_selection: limits.producer_selection.0,
        reference_time: limits.reference_time, maximum_age_seconds: limits.maximum_age_seconds,
        minimum_successors: limits.minimum_successors };
    Ok(Inputs { directories: config.directories, anchor, producers, terms, funding, assets, policy,
        capture_manifest: config.capture_manifest.0 })
}
