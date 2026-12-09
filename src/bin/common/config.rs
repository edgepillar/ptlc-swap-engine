use std::{
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
};

use ptlc_swap_engine::{
    Error, LegTerms, PreparedTerms, RecoveryJournal, ReviewJournal, Terms, funding, payout,
    view::{MomentumId, ProducerPin, ProducerPins, Selection},
    view_history::AnchorPin,
};
use serde::{
    Deserialize, Deserializer,
    de::{DeserializeOwned, Error as _},
};

const MAX_CONFIG_BYTES: usize = 32 * 1024;

#[derive(Clone, Copy)]
pub struct Hex<const N: usize>(pub [u8; N]);

impl<const N: usize> Hex<N> {
    pub fn parse(raw: &str) -> Option<Self> {
        if raw.len() != 2 * N
            || !raw
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return None;
        }
        let mut decoded = [0; N];
        for (index, byte) in decoded.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&raw[2 * index..2 * index + 2], 16).ok()?;
        }
        Some(Self(decoded))
    }
}

impl<'de, const N: usize> Deserialize<'de> for Hex<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).ok_or_else(|| D::Error::custom("invalid lowercase hex field"))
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

#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Momentum {
    height: u64,
    hash: Hex<32>,
}

impl From<Momentum> for MomentumId {
    fn from(value: Momentum) -> Self {
        Self {
            height: value.height,
            hash: value.hash.0,
        }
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
pub struct History {
    source_id: Hex<32>,
    anchor: Momentum,
    producers: Vec<Producer>,
}

impl History {
    pub fn selection(&self, chain_id: u64) -> (AnchorPin, Vec<ProducerPin>) {
        let anchor = AnchorPin {
            source_id: self.source_id.0,
            chain_id,
            anchor: self.anchor.into(),
        };
        let pins = self
            .producers
            .iter()
            .map(|producer| ProducerPin {
                momentum: producer.momentum.into(),
                public_key: producer.public_key.0,
            })
            .collect();
        (anchor, pins)
    }
}

pub fn computed_producer_pins(
    anchor: AnchorPin,
    pins: &[ProducerPin],
) -> Result<ProducerPins, &'static str> {
    let selection = Selection {
        source_id: anchor.source_id,
        chain_id: anchor.chain_id,
        anchor: anchor.anchor,
        first_request_id: 1,
    };
    ProducerPins::new(selection, pins).map_err(|_| "producer_pins")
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
        LegTerms {
            entry_id: self.entry_id.0,
            recipient: self.recipient.0,
            entry_key: self.entry_key.0,
            pre_signature: self.pre_signature.0,
        }
    }

    fn deposit(&self) -> funding::Deposit {
        funding::Deposit {
            funder: self.funder.0,
            expires_at: self.expires_at,
        }
    }

    fn asset(&self) -> payout::Asset {
        payout::Asset {
            token: self.token.0,
            amount: self.amount.0,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Agreement {
    chain_id: u64,
    adaptor: Hex<33>,
    context_root: Hex<32>,
    minimum_gap_seconds: u64,
    short: Leg,
    long: Leg,
}

impl Agreement {
    pub fn terms_and_openings(&self) -> (Terms, funding::Opening, payout::Opening) {
        let funding = funding::Opening {
            context_root: self.context_root.0,
            minimum_gap_seconds: self.minimum_gap_seconds,
            short: self.short.deposit(),
            long: self.long.deposit(),
        };
        let assets = payout::Opening {
            context_digest: funding.context_digest(),
            short: self.short.asset(),
            long: self.long.asset(),
        };
        let terms = Terms {
            agreement_digest: assets.agreement_digest(),
            chain_id: self.chain_id,
            adaptor: self.adaptor.0,
            short: self.short.terms(),
            long: self.long.terms(),
        };
        (terms, funding, assets)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config<P, M> {
    schema: String,
    directories: Directories,
    history: History,
    agreement: Agreement,
    policy: P,
    capture_manifest: M,
    required_journal_checkpoint: Option<Hex<32>>,
}

pub struct Inputs<P, M> {
    pub directories: Directories,
    pub anchor: AnchorPin,
    producers: Vec<ProducerPin>,
    pub terms: Terms,
    pub funding: funding::Opening,
    pub assets: payout::Opening,
    pub policy: P,
    pub capture_manifest: M,
    pub required_journal_checkpoint: Option<[u8; 32]>,
}

impl<P, M> Inputs<P, M> {
    pub fn open_journal<'a>(&self, terms: &'a PreparedTerms) -> Result<ReviewJournal<'a>, Error> {
        RecoveryJournal::open_for_review_with_checkpoint(
            &self.directories.journal,
            terms,
            self.required_journal_checkpoint,
        )
    }

    pub fn computed_producer_pins(&self) -> Result<ProducerPins, &'static str> {
        computed_producer_pins(self.anchor, &self.producers)
    }

    pub fn producer_pins(&self, expected: [u8; 32]) -> Result<ProducerPins, &'static str> {
        let producers = self.computed_producer_pins()?;
        if producers.digest() != expected {
            return Err("producer_selection");
        }
        Ok(producers)
    }
}

pub fn journal_error(error: Error) -> &'static str {
    if matches!(error, Error::JournalCheckpointMissing) {
        "required_journal_checkpoint"
    } else {
        "recovery_journal"
    }
}

pub fn hex(value: &[u8]) -> String {
    value.iter().map(|byte| format!("{byte:02x}")).collect()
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
    file.take((maximum + 1) as u64)
        .read_to_end(&mut payload)
        .map_err(|_| InputError::Read)?;
    if payload.len() > maximum {
        return Err(InputError::Size);
    }
    Ok(payload)
}

pub fn read_config_bytes(path: &Path) -> Result<Vec<u8>, &'static str> {
    read_bounded(path, MAX_CONFIG_BYTES).map_err(|error| match error {
        InputError::Read => "config_read",
        InputError::Size => "config_size",
    })
}

pub fn parse<P: DeserializeOwned, M: DeserializeOwned>(
    payload: &[u8],
    schema: &str,
) -> Result<Inputs<P, M>, &'static str> {
    let config: Config<P, M> = serde_json::from_slice(payload).map_err(|_| "config_format")?;
    if config.schema != schema {
        return Err("config_schema");
    }

    let (terms, funding, assets) = config.agreement.terms_and_openings();
    let (anchor, producers) = config.history.selection(terms.chain_id);
    Ok(Inputs {
        directories: config.directories,
        anchor,
        producers,
        terms,
        funding,
        assets,
        policy: config.policy,
        capture_manifest: config.capture_manifest,
        required_journal_checkpoint: config.required_journal_checkpoint.map(|value| value.0),
    })
}

pub fn read<P: DeserializeOwned, M: DeserializeOwned>(
    path: &Path,
    schema: &str,
) -> Result<Inputs<P, M>, &'static str> {
    parse(&read_config_bytes(path)?, schema)
}
