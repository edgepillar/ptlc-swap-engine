//! JSON-RPC client for the go-zenon methods the engine uses.

use std::{
    collections::BTreeMap,
    fmt,
    sync::atomic::{AtomicU64, Ordering},
    thread::sleep,
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::{Value, json, value::RawValue};

use super::{
    Address, Hash, TokenStandard,
    block::{Position, SignedBlock},
    encode,
    plasma::{self, Payment, Prices, Rival},
};
use crate::{
    http::{self, Endpoint, Hang, HttpError, Limits},
    rpc::{as_amount, as_bech32, as_hex, decode64},
    text::one_line,
};

/// go-zenon reports a missing PTLC entry with this error message.
const MISSING_DATA: &str = "data non existent";
/// How many bytes of a contract call name its method.
const SELECTOR: usize = 4;

#[derive(Debug)]
pub enum NomError {
    Http(HttpError),
    /// The node answered with a non-200 HTTP status.
    Status(u16),
    /// The answer is not a well-formed JSON-RPC response for the request.
    Response,
    /// The node returned a JSON-RPC error object.
    Rpc {
        code: i64,
        message: String,
    },
    /// The node serves a different chain than the configured one.
    ChainMismatch {
        expected: u64,
        actual: u64,
    },
}

impl fmt::Display for NomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http(error) => write!(f, "NoM RPC transport: {error}"),
            Self::Status(status) => write!(f, "NoM RPC HTTP status {status}"),
            Self::Response => f.write_str("malformed NoM RPC response"),
            Self::Rpc { code, message } => {
                write!(f, "NoM RPC error {code}: {}", one_line(message))
            }
            Self::ChainMismatch { expected, actual } => {
                write!(f, "node serves chain {actual}, expected {expected}")
            }
        }
    }
}

impl std::error::Error for NomError {}

impl From<HttpError> for NomError {
    fn from(error: HttpError) -> Self {
        Self::Http(error)
    }
}

impl From<crate::rpc::RpcError> for NomError {
    fn from(_: crate::rpc::RpcError) -> Self {
        Self::Response
    }
}

/// The frontier momentum.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MomentumHead {
    pub chain_id: u64,
    pub hash: Hash,
    pub height: u64,
    pub timestamp: u64,
    /// What the next momentum asks of the blocks it takes.
    pub prices: Prices,
}

/// The momentum that confirmed an account block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Confirmation {
    pub confirmations: u64,
    pub momentum_height: u64,
    pub momentum_hash: Hash,
    pub momentum_timestamp: i64,
}

/// An account block as the node reports it. `json` keeps the exact object
/// for the fields the engine reads from it. Neither its hash nor its
/// signature is checked: the node is trusted.
#[derive(Debug)]
pub struct ObservedBlock {
    pub hash: Hash,
    pub height: u64,
    pub confirmation: Option<Confirmation>,
    pub json: Box<RawValue>,
}

/// A live PTLC entry at the contract frontier.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PtlcEntry {
    pub id: Hash,
    pub creator: Address,
    pub token: TokenStandard,
    pub amount: [u8; 32],
    pub expiration_time: i64,
    pub point_type: u8,
    pub point_lock: Vec<u8>,
    pub destination: Address,
}

/// The node's plasma quote for one prospective block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PlasmaQuote {
    pub available: u64,
    pub base: u64,
    pub required_difficulty: u64,
    /// Fused plasma that pays for the block without proof of work.
    pub required_fused: u64,
}

impl PlasmaQuote {
    /// The fused plasma to put in the block: twice the quote, capped at what
    /// the account has. Dynamic plasma pricing can raise the price between
    /// the quote and the block's inclusion, and a block below the price
    /// waits. `None` when the block would need proof of work or more plasma
    /// than the account has.
    pub fn fused_with_margin(&self) -> Option<u64> {
        if self.required_difficulty != 0 || self.available < self.required_fused {
            return None;
        }
        Some(self.available.min(self.required_fused.saturating_mul(2)))
    }

    /// The payment with a margin over the quote:
    /// [`fused_with_margin`](Self::fused_with_margin), or
    /// [`work_with_margin`](Self::work_with_margin) where fused plasma falls
    /// short. `None` if neither pays for the block.
    pub fn with_margin(&self) -> Option<Payment> {
        let fused = self.fused_with_margin();
        fused
            .map(|fused| Payment {
                fused,
                difficulty: 0,
            })
            .or_else(|| self.work_with_margin())
    }

    /// The payment of a block that must not wait, in the place of `rival` if
    /// it takes one: what [`plasma::outbid`] asks for, so twice the price or
    /// more if the account and the limit of its proof of work allow that. And
    /// no less than [`all_but_one_more`](Self::all_but_one_more): the account
    /// has it back once a momentum holds the block.
    pub fn in_full(&self, prices: Prices, most: u64, rival: Option<Rival>) -> Option<Payment> {
        let payment = match rival {
            Some(rival) => plasma::outbid(prices, self.base, self.available, most, rival),
            None => plasma::twice_the_price(prices, self.base, self.available, most),
        }?;
        Some(Payment {
            fused: payment.fused.max(self.all_but_one_more()),
            ..payment
        })
    }

    /// The account's plasma without what one more block like this one takes
    /// at twice the least price. A block that follows at once would otherwise
    /// need proof of work. This share does not grow with the price: whoever
    /// drives that up would make this block pay less.
    pub fn all_but_one_more(&self) -> u64 {
        self.available.saturating_sub(self.base.saturating_mul(2))
    }

    /// The payment when fused plasma falls short: all the account's
    /// available plasma, fused, plus proof of work at twice the quoted
    /// difficulty, for the same pricing reason as `fused_with_margin`. The
    /// node quotes that difficulty on the assumption that the block carries
    /// the available plasma. `None` when fused plasma suffices or the work
    /// would exceed [`pow::MAX_DIFFICULTY`](super::pow::MAX_DIFFICULTY).
    pub fn work_with_margin(&self) -> Option<Payment> {
        if self.required_difficulty == 0 {
            return None;
        }
        let difficulty = self.required_difficulty.checked_mul(2)?;
        (difficulty <= super::pow::MAX_DIFFICULTY).then_some(Payment {
            fused: self.available,
            difficulty,
        })
    }
}

/// The position of an account's block on top of `below`, a block of the
/// account and its height, or of its first block if `None`. The block
/// acknowledges `momentum`.
pub fn position_on(
    chain_id: u64,
    momentum: &MomentumHead,
    below: Option<(Hash, u64)>,
) -> Result<Position, NomError> {
    let (previous_hash, height) = match below {
        Some((hash, height)) => (hash, height.checked_add(1).ok_or(NomError::Response)?),
        None => ([0; 32], 1),
    };
    Ok(Position {
        chain_id,
        previous_hash,
        height,
        momentum_hash: momentum.hash,
        momentum_height: momentum.height,
    })
}

pub struct NomClient {
    endpoint: Endpoint,
    limits: Limits,
    next_id: AtomicU64,
    pub(crate) hang: Hang,
}

#[derive(Deserialize)]
struct ErrorObject {
    code: i64,
    message: String,
}

/// A field that is present, whatever its value: `null` reads as `Some`.
fn present<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Box<RawValue>>, D::Error> {
    Box::<RawValue>::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
struct Envelope {
    jsonrpc: String,
    id: Value,
    /// `Some` whenever the reply has a `result`, `null` included, so that a
    /// reply with neither a result nor an error is refused.
    #[serde(default, deserialize_with = "present")]
    result: Option<Box<RawValue>>,
    #[serde(default)]
    error: Option<ErrorObject>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MomentumJson {
    chain_identifier: u64,
    hash: String,
    height: u64,
    timestamp: u64,
    /// A momentum from before dynamic plasma names no price.
    #[serde(default)]
    next_fusion_price: u64,
    #[serde(default)]
    next_work_price: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConfirmationJson {
    num_confirmations: u64,
    momentum_height: u64,
    momentum_hash: String,
    momentum_timestamp: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BlockJson {
    hash: String,
    height: u64,
    #[serde(default)]
    confirmation_detail: Option<ConfirmationJson>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PairedJson {
    #[serde(default)]
    paired_account_block: Option<Box<RawValue>>,
}

#[derive(Deserialize)]
struct BlockListJson {
    list: Option<Vec<Box<RawValue>>>,
}

#[derive(Deserialize)]
struct MomentumListJson {
    list: Vec<MomentumJson>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EntryJson {
    id: String,
    time_locked: String,
    token_standard: String,
    amount: String,
    expiration_time: i64,
    point_type: u8,
    point_lock: Option<String>,
    destination: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TokenJson {
    token_standard: String,
    decimals: u8,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccountJson {
    address: String,
    balance_info_map: Option<BTreeMap<String, BalanceJson>>,
}

#[derive(Deserialize)]
struct BalanceJson {
    token: TokenJson,
    balance: String,
}

/// What an account has of one token.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Holding {
    pub token: TokenStandard,
    /// In units of the token's last decimal place.
    pub amount: u128,
    pub decimals: u8,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct QuoteJson {
    available_plasma: u64,
    base_plasma: u64,
    required_difficulty: u64,
    required_fused_plasma: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PlasmaJson {
    max_plasma: u64,
}

fn parse<'a, T: Deserialize<'a>>(raw: &'a RawValue) -> Result<T, NomError> {
    serde_json::from_str(raw.get()).map_err(|_| NomError::Response)
}

fn observed(raw: Box<RawValue>) -> Result<ObservedBlock, NomError> {
    let block: BlockJson = parse(&raw)?;
    let confirmation = block
        .confirmation_detail
        .map(|detail| {
            Ok::<_, NomError>(Confirmation {
                confirmations: detail.num_confirmations,
                momentum_height: detail.momentum_height,
                momentum_hash: as_hex(&detail.momentum_hash)?,
                momentum_timestamp: detail.momentum_timestamp,
            })
        })
        .transpose()?;
    Ok(ObservedBlock {
        hash: as_hex(&block.hash)?,
        height: block.height,
        confirmation,
        json: raw,
    })
}

impl ObservedBlock {
    /// What the block carries, if the node shows it.
    pub(crate) fn data(&self) -> Option<Vec<u8>> {
        let shown: serde_json::Value = serde_json::from_str(self.json.get()).ok()?;
        STANDARD.decode(shown["data"].as_str()?).ok()
    }

    /// The other half of this block, as the node shows it with this one: the
    /// send of a receive, or the receive of a send. `None` if it shows none that
    /// can be read.
    pub(crate) fn paired(&self) -> Option<Self> {
        let shown: PairedJson = parse(&self.json).ok()?;
        observed(shown.paired_account_block?).ok()
    }
}

impl NomClient {
    pub fn new(url: &str, limits: Limits) -> Result<Self, HttpError> {
        Ok(Self {
            endpoint: Endpoint::parse(url)?,
            limits,
            next_id: AtomicU64::new(1),
            hang: Hang::default(),
        })
    }

    /// Trust only the node certificate with this SHA-256 digest. Only an
    /// `https://` URL takes a pin, and it needs one.
    pub fn with_pin(mut self, sha256: [u8; 32]) -> Result<Self, HttpError> {
        self.endpoint = self.endpoint.pinned(sha256)?;
        Ok(self)
    }

    /// Call `method` and return its result, or `None` for a JSON `null`.
    pub fn call(&self, method: &str, params: Value) -> Result<Option<Box<RawValue>>, NomError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let request = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let body = serde_json::to_vec(&request).map_err(|_| NomError::Response)?;
        let post =
            |body: &[u8], limits: &Limits| http::post_json(&self.endpoint, &[], body, limits);
        let simple =
            br#"{"jsonrpc":"2.0","id":0,"method":"ledger.getFrontierMomentum","params":[]}"#;
        let response = self.hang.guard(
            &self.limits,
            |limits| post(&body, limits),
            |limits| post(simple, limits),
        )?;
        if response.status != 200 {
            return Err(NomError::Status(response.status));
        }
        let envelope: Envelope =
            serde_json::from_slice(&response.body).map_err(|_| NomError::Response)?;
        if envelope.jsonrpc != "2.0" || envelope.id != json!(id) {
            return Err(NomError::Response);
        }
        match (envelope.error, envelope.result) {
            (Some(error), _) => Err(NomError::Rpc {
                code: error.code,
                message: error.message,
            }),
            (None, Some(result)) => Ok(Some(result).filter(|raw| raw.get() != "null")),
            (None, None) => Err(NomError::Response),
        }
    }

    fn call_some(&self, method: &str, params: Value) -> Result<Box<RawValue>, NomError> {
        self.call(method, params)?.ok_or(NomError::Response)
    }

    pub fn frontier_momentum(&self) -> Result<MomentumHead, NomError> {
        let raw = self.call_some("ledger.getFrontierMomentum", json!([]))?;
        let momentum: MomentumJson = parse(&raw)?;
        Ok(MomentumHead {
            chain_id: momentum.chain_identifier,
            hash: as_hex(&momentum.hash)?,
            height: momentum.height,
            timestamp: momentum.timestamp,
            prices: Prices::new(momentum.next_fusion_price, momentum.next_work_price),
        })
    }

    /// The frontier momentum once it is at `height` or above, read at most
    /// `tries` times, `pause` apart; `None` if it stays below.
    pub fn momentum_at_least(
        &self,
        height: u64,
        tries: u32,
        pause: Duration,
    ) -> Result<Option<MomentumHead>, NomError> {
        for attempt in 0..tries {
            if attempt > 0 {
                sleep(pause);
            }
            let momentum = self.frontier_momentum()?;
            if momentum.height >= height {
                return Ok(Some(momentum));
            }
        }
        Ok(None)
    }

    /// The hash of the genesis momentum, which names the network.
    pub fn genesis_hash(&self) -> Result<Hash, NomError> {
        let raw = self.call_some("ledger.getMomentumsByHeight", json!([1, 1]))?;
        let list: MomentumListJson = parse(&raw)?;
        let [genesis] = list.list.as_slice() else {
            return Err(NomError::Response);
        };
        if genesis.height != 1 {
            return Err(NomError::Response);
        }
        Ok(as_hex(&genesis.hash)?)
    }

    /// The hash of the momentum at `height`, or `None` when the node has
    /// none there yet.
    pub fn momentum_hash_at(&self, height: u64) -> Result<Option<Hash>, NomError> {
        let momentum = self.momentum_at(height)?;
        Ok(momentum
            .map(|momentum| as_hex(&momentum.hash))
            .transpose()?)
    }

    /// The timestamp of the momentum at `height`, or `None` when the node
    /// has none there yet.
    pub fn momentum_time_at(&self, height: u64) -> Result<Option<u64>, NomError> {
        Ok(self.momentum_at(height)?.map(|momentum| momentum.timestamp))
    }

    fn momentum_at(&self, height: u64) -> Result<Option<MomentumJson>, NomError> {
        let raw = self.call_some("ledger.getMomentumsByHeight", json!([height, 1]))?;
        let mut list: MomentumListJson = parse(&raw)?;
        let only = list.list.pop().filter(|_| list.list.is_empty());
        Ok(only.filter(|momentum| momentum.height == height))
    }

    /// The account's frontier block, or `None` for an account without blocks.
    pub fn frontier_account_block(
        &self,
        address: &Address,
    ) -> Result<Option<ObservedBlock>, NomError> {
        self.call(
            "ledger.getFrontierAccountBlock",
            json!([encode::address(address)]),
        )?
        .map(observed)
        .transpose()
    }

    /// The position for the account's next block on the configured chain.
    pub fn next_position(&self, chain_id: u64, address: &Address) -> Result<Position, NomError> {
        let momentum = self.frontier_momentum()?;
        if momentum.chain_id != chain_id {
            return Err(NomError::ChainMismatch {
                expected: chain_id,
                actual: momentum.chain_id,
            });
        }
        let top = self.frontier_account_block(address)?;
        let below = top.map(|block| (block.hash, block.height));
        position_on(chain_id, &momentum, below)
    }

    /// A committed block with its confirmation detail, or `None` if unknown.
    pub fn account_block(&self, hash: &Hash) -> Result<Option<ObservedBlock>, NomError> {
        self.call("ledger.getAccountBlockByHash", json!([encode::hex(hash)]))?
            .map(observed)
            .transpose()
    }

    /// One page of sends to `address` that it has not received yet.
    pub fn unreceived_blocks(
        &self,
        address: &Address,
        page: u32,
        size: u32,
    ) -> Result<Vec<ObservedBlock>, NomError> {
        let raw = self.call_some(
            "ledger.getUnreceivedBlocksByAddress",
            json!([encode::address(address), page, size]),
        )?;
        let list: BlockListJson = parse(&raw)?;
        list.list
            .unwrap_or_default()
            .into_iter()
            .map(observed)
            .collect()
    }

    /// What the account has of each token, without the sends to it that it has
    /// not received. An account that has never had anything has nothing.
    pub fn holdings(&self, address: &Address) -> Result<Vec<Holding>, NomError> {
        let asked = encode::address(address);
        let Some(raw) = self.call("ledger.getAccountInfoByAddress", json!([asked]))? else {
            return Ok(Vec::new());
        };
        let account: AccountJson = parse(&raw)?;
        if account.address != asked {
            return Err(NomError::Response);
        }
        let held = account.balance_info_map.unwrap_or_default().into_iter();
        held.map(|(name, held)| {
            if held.token.token_standard != name {
                return Err(NomError::Response);
            }
            as_amount(&held.balance)?;
            Ok(Holding {
                token: as_bech32(&name, "zts")?,
                amount: held.balance.parse().map_err(|_| NomError::Response)?,
                decimals: held.token.decimals,
            })
        })
        .collect()
    }

    /// Up to `count` blocks of the account from `height` on, including blocks
    /// the node holds that no momentum has confirmed yet.
    pub fn account_blocks_by_height(
        &self,
        address: &Address,
        height: u64,
        count: u64,
    ) -> Result<Vec<ObservedBlock>, NomError> {
        let raw = self.call_some(
            "ledger.getAccountBlocksByHeight",
            json!([encode::address(address), height, count]),
        )?;
        let list: BlockListJson = parse(&raw)?;
        list.list
            .unwrap_or_default()
            .into_iter()
            .map(observed)
            .collect()
    }

    /// The live PTLC entry, or `None` once it is unlocked, reclaimed or unknown.
    pub fn ptlc_entry(&self, id: &Hash) -> Result<Option<PtlcEntry>, NomError> {
        let raw = match self.call("embedded.ptlc.getById", json!([encode::hex(id)])) {
            Err(NomError::Rpc { message, .. }) if message == MISSING_DATA => return Ok(None),
            result => result?.ok_or(NomError::Response)?,
        };
        let entry: EntryJson = parse(&raw)?;
        let point_lock = entry
            .point_lock
            .as_deref()
            .map(decode64)
            .transpose()?
            .unwrap_or_default();
        Ok(Some(PtlcEntry {
            id: as_hex(&entry.id)?,
            creator: as_bech32(&entry.time_locked, "z")?,
            token: as_bech32(&entry.token_standard, "zts")?,
            amount: as_amount(&entry.amount)?,
            expiration_time: entry.expiration_time,
            point_type: entry.point_type,
            point_lock,
            destination: as_bech32(&entry.destination, "z")?,
        }))
    }

    /// With how many decimals the token's amounts are written, or `None` for
    /// a token that was never issued.
    pub fn token_decimals(&self, token: &TokenStandard) -> Result<Option<u8>, NomError> {
        let zts = encode::token(token);
        let Some(raw) = self.call("embedded.token.getByZts", json!([zts]))? else {
            return Ok(None);
        };
        let answer: TokenJson = parse(&raw)?;
        if answer.token_standard != zts {
            return Err(NomError::Response);
        }
        Ok(Some(answer.decimals))
    }

    /// The node's plasma quote for a block of `block_type` to `to_address`. A
    /// node prices `data` by the method that it calls and by its length, so it
    /// gets nothing else: what an Unlock shows is not out before the block is.
    pub fn plasma_quote(
        &self,
        address: &Address,
        block_type: u64,
        to_address: &Address,
        data: &[u8],
    ) -> Result<PlasmaQuote, NomError> {
        let mut asked = vec![0; data.len()];
        let method = data.len().min(SELECTOR);
        asked[..method].copy_from_slice(&data[..method]);
        let raw = self.call_some(
            "embedded.plasma.getRequiredPoWForAccountBlock",
            json!([{
                "address": encode::address(address),
                "blockType": block_type,
                "toAddress": encode::address(to_address),
                "data": STANDARD.encode(asked),
            }]),
        )?;
        let quote: QuoteJson = parse(&raw)?;
        Ok(PlasmaQuote {
            available: quote.available_plasma,
            base: quote.base_plasma,
            required_difficulty: quote.required_difficulty,
            required_fused: quote.required_fused_plasma,
        })
    }

    /// The plasma of all the QSR fused for `address`, with none of it taken
    /// by a block that waits.
    pub fn fused_plasma(&self, address: &Address) -> Result<u64, NomError> {
        let raw = self.call_some("embedded.plasma.get", json!([encode::address(address)]))?;
        let plasma: PlasmaJson = parse(&raw)?;
        Ok(plasma.max_plasma)
    }

    /// Submit a signed block. Success means the node accepted it for its
    /// pool; inclusion is observed separately.
    pub fn publish(&self, block: &SignedBlock) -> Result<(), NomError> {
        self.publish_value(block.rpc_json())
    }

    /// Submit a block in the wire form `SignedBlock::rpc_json` produced, for
    /// example bytes journaled before an earlier attempt.
    pub fn publish_raw(&self, block: &[u8]) -> Result<(), NomError> {
        let value: Value = serde_json::from_slice(block).map_err(|_| NomError::Response)?;
        self.publish_value(value)
    }

    fn publish_value(&self, block: Value) -> Result<(), NomError> {
        match self.call("ledger.publishRawTransaction", json!([block]))? {
            None => Ok(()),
            Some(_) => Err(NomError::Response),
        }
    }
}
