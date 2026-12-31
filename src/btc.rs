//! A Bitcoin Core JSON-RPC client for the v1b runtime.
//!
//! It authenticates with the node's cookie file and uses the standard
//! library HTTP client, so it reaches a local `bitcoind` only. Transaction
//! identifiers cross this API in internal byte order, as `Txid` stores them.

use std::{
    fmt,
    fs::{self, File},
    io::{ErrorKind, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use bitcoin::{OutPoint, Txid, hashes::Hash as _};
use serde_json::{Value, json};

use crate::{
    bitcoin::spend_capture::MAX_BLOCK_BYTES,
    http::{self, Endpoint, Hang, HttpError, Limits},
    nom::Hash,
    runtime::{clock, since},
    session::wire::hex,
    text::one_line,
};

/// The oldest Bitcoin Core release a runtime accepts, as `getnetworkinfo`
/// numbers it: 28.0, the first whose `submitpackage` takes `maxfeerate`.
pub const MIN_VERSION: u64 = 280_000;

/// The first release whose packages lift a transaction over the relay floor:
/// 31.0 (bitcoin/bitcoin#33892). Before that, each transaction of a package
/// has to pay the floor itself.
pub const LIFTS_OVER_FLOOR: u64 = 310_000;

/// What bounds the fee of a transaction the engine broadcasts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FeeLimit {
    /// The RPC's built-in fee-rate ceiling (`maxfeerate`), 0.1 BTC/kvB when
    /// the call names none. Alice's funding keeps it, since her wallet chose
    /// its fee.
    Node,
    /// No fee-rate ceiling. A claim or refund pays the fee both parties
    /// signed, which Bob's `fee_sat_at_most` bounds. The ceiling would
    /// refuse such a spend for good, because nothing can lower its fee: a
    /// claim of 161 vB paying more than 1,610,000 sat would never go out,
    /// and Alice would refund after `L`. A fee below the relay floor is
    /// still refused, as before.
    ///
    /// A bump's child pays at most what its party allows (`--bump-max-sat`).
    /// Under the ceiling, a child of 111 vB could pay no more than 1,110,000
    /// sat, and once the climb was past that, no child would go out at all.
    Engine,
}

/// The feerates from which on a node takes a transaction, in satoshis per
/// 1,000 vbytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayFees {
    /// The relay floor, which is the node's setting.
    pub floor: u64,
    /// The mempool's minimum: the floor, or more while the mempool is full.
    pub minimum: u64,
}

impl RelayFees {
    /// The least feerate of a transaction, or of a package, that the node
    /// takes now.
    pub fn least(self) -> u64 {
        self.floor.max(self.minimum)
    }
}

/// Bitcoin Core's error code for an unknown transaction.
const NO_SUCH_TRANSACTION: i64 = -5;
/// The code for a transaction the node already holds in a block. One it
/// holds in its mempool is accepted again without an error; -26 is a
/// refusal of any kind, such as a fee below the relay floor.
const ALREADY_KNOWN: [i64; 1] = [-27];
/// The code for a wallet that the node has not loaded.
const WALLET_NOT_LOADED: i64 = -18;
/// How many entries of the wallet are searched for a payment.
const PAYMENTS: u32 = 1_000;
/// For how long a call to lock a coin may come after the wallet has said that the
/// coin is not locked.
const LATE_LOCK: Duration = Duration::from_secs(600);
/// `lockunspent` of a coin that is not locked, or that is already. Also of one
/// that is spent.
const NOT_AS_ASKED: i64 = -8;

#[derive(Debug)]
pub enum BitcoinRpcError {
    Http(HttpError),
    /// The cookie file is missing, not private, or malformed, or the node
    /// refuses the cookie it holds.
    Cookie,
    /// The answer is not a well-formed JSON-RPC response.
    Response,
    /// The wallet would fund from a coin whose signature the txid covers.
    LegacyCoin,
    Rpc {
        code: i64,
        message: String,
    },
}

impl fmt::Display for BitcoinRpcError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http(error) => write!(out, "Bitcoin RPC transport: {error}"),
            Self::Cookie => out.write_str(
                "the Bitcoin node's cookie file is missing or not private, or the node refuses it",
            ),
            Self::Response => out.write_str("malformed Bitcoin RPC response"),
            Self::LegacyCoin => out.write_str(
                "the wallet would fund from a coin at a legacy address, and anybody could then \
                 change the transaction's id on its way: move that coin to a segwit address, or \
                 lock it with lockunspent",
            ),
            Self::Rpc { code, message } => {
                write!(out, "Bitcoin RPC error {code}: {}", one_line(message))
            }
        }
    }
}

impl From<HttpError> for BitcoinRpcError {
    fn from(error: HttpError) -> Self {
        Self::Http(error)
    }
}

/// The tip as the node reports it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChainInfo {
    pub chain: String,
    pub blocks: u64,
    /// The hash of the newest block.
    pub best: Option<String>,
    pub median_time: u32,
    /// The node is still in its initial block download.
    pub syncing: bool,
}

/// What the engine reads of a block's header.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlockHeader {
    pub hash: String,
    /// The time that the miner wrote.
    pub time: i64,
    /// The block before it. The genesis block has none.
    pub previous: Option<String>,
}

/// The hash of a block, as Bitcoin Core prints it. The runtime keeps it as
/// text, so nothing else may pass for one.
fn block_hash(value: &Value) -> Result<String, BitcoinRpcError> {
    let text = value.as_str().ok_or(BitcoinRpcError::Response)?;
    crate::rpc::as_hex::<32>(text).map_err(|_| BitcoinRpcError::Response)?;
    Ok(text.to_owned())
}

pub struct BitcoinClient {
    endpoint: Endpoint,
    /// The wallet's name, and where its calls go.
    wallet: Option<(String, Endpoint)>,
    cookie_file: PathBuf,
    /// The `Authorization` header from the cookie last read, or empty while
    /// none was read. A node writes a new cookie each time it starts, and
    /// deletes it when it stops.
    authorization: Mutex<String>,
    limits: Limits,
    next_id: AtomicU64,
    pub(crate) hang: Hang,
    /// Coins of fundings that will not go out, which the wallet may have locked or
    /// may lock yet, and since when it says that they are not.
    may_be_locked: Mutex<Vec<(OutPoint, Option<Instant>)>>,
}

/// The `Authorization` header for the private cookie file at `path`.
fn read_cookie(path: &Path) -> Result<String, BitcoinRpcError> {
    let info = fs::symlink_metadata(path).map_err(|_| BitcoinRpcError::Cookie)?;
    if !info.is_file() || info.mode() & 0o077 != 0 {
        return Err(BitcoinRpcError::Cookie);
    }
    let mut cookie = String::new();
    File::open(path)
        .and_then(|file| file.take(256).read_to_string(&mut cookie))
        .map_err(|_| BitcoinRpcError::Cookie)?;
    let cookie = cookie.trim_end();
    if !cookie.starts_with("__cookie__:") || cookie.len() > 200 {
        return Err(BitcoinRpcError::Cookie);
    }
    Ok(format!("Basic {}", STANDARD.encode(cookie)))
}

pub(crate) fn txid_text(txid: &Hash) -> String {
    Txid::from_byte_array(*txid).to_string()
}

/// A feerate in satoshis per kvB from the BTC per kvB that Bitcoin Core
/// writes with eight decimals, so that the nearest whole number is exact.
fn sat_per_kvb(value: &Value) -> Option<u64> {
    let feerate = (value.as_f64()? * 100_000_000.0).round();
    (0.0..=1e15).contains(&feerate).then_some(feerate as u64)
}

/// The bytes that a hexadecimal string of an answer spells.
fn hex_bytes(value: &Value) -> Result<Vec<u8>, BitcoinRpcError> {
    value
        .as_str()
        .and_then(hex::decode)
        .ok_or(BitcoinRpcError::Response)
}

/// An amount as the decimal string of bitcoins that Bitcoin Core reads
/// exactly. A float cannot hold every amount with eight decimals.
fn btc_text(amount_sat: u64) -> String {
    format!(
        "{}.{:08}",
        amount_sat / 100_000_000,
        amount_sat % 100_000_000
    )
}

impl BitcoinClient {
    /// Connect to `url` with the cookie in `cookie_file`. With `wallet`,
    /// wallet calls go to that loaded wallet.
    ///
    /// A node that has stopped leaves no cookie file. That is an outage, not
    /// a mistake here: each call then fails until the file is back. A file
    /// that is there must be a private cookie.
    pub fn new(
        url: &str,
        cookie_file: &Path,
        wallet: Option<&str>,
    ) -> Result<Self, BitcoinRpcError> {
        let authorization = match fs::symlink_metadata(cookie_file) {
            Err(error) if error.kind() == ErrorKind::NotFound => String::new(),
            _ => read_cookie(cookie_file)?,
        };
        let base = url.trim_end_matches('/');
        let wallet = wallet
            .map(|name| {
                if !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
                {
                    return Err(BitcoinRpcError::Response);
                }
                let endpoint = Endpoint::parse(&format!("{base}/wallet/{name}"))?;
                Ok((name.to_owned(), endpoint))
            })
            .transpose()?;
        Ok(Self {
            endpoint: Endpoint::parse(url)?,
            wallet,
            cookie_file: cookie_file.to_owned(),
            authorization: Mutex::new(authorization),
            limits: Limits::default(),
            next_id: AtomicU64::new(1),
            hang: Hang::default(),
            may_be_locked: Mutex::default(),
        })
    }

    /// Trust only the node certificate with this SHA-256 digest, for node
    /// and wallet calls alike. Only an `https://` URL takes a pin, and it
    /// needs one.
    pub fn with_pin(mut self, sha256: [u8; 32]) -> Result<Self, BitcoinRpcError> {
        self.endpoint = self.endpoint.pinned(sha256)?;
        self.wallet = self
            .wallet
            .map(|(name, endpoint)| Ok::<_, HttpError>((name, endpoint.pinned(sha256)?)))
            .transpose()?;
        Ok(self)
    }

    fn call_at(
        &self,
        endpoint: &Endpoint,
        method: &str,
        params: Value,
    ) -> Result<Value, BitcoinRpcError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let body = serde_json::to_vec(&json!({
            "jsonrpc": "1.0",
            "id": id,
            "method": method,
            "params": params,
        }))
        .map_err(|_| BitcoinRpcError::Response)?;
        let mut reread = false;
        let response = loop {
            let authorization = {
                let mut last = self
                    .authorization
                    .lock()
                    .map_err(|_| BitcoinRpcError::Response)?;
                if last.is_empty() {
                    *last = read_cookie(&self.cookie_file)?;
                }
                last.clone()
            };
            let header = [("Authorization", authorization.as_str())];
            let simple = br#"{"jsonrpc":"1.0","id":0,"method":"getblockcount","params":[]}"#;
            let response = self.hang.guard(
                &self.limits,
                |limits| http::post_json(endpoint, &header, &body, limits),
                |limits| http::post_json(&self.endpoint, &header, simple, limits),
            )?;
            if response.status != 401 {
                break response;
            }
            // A restarted node refuses the old cookie: read the file once
            // more and retry with a new one.
            let current = read_cookie(&self.cookie_file)?;
            if reread || current == authorization {
                return Err(BitcoinRpcError::Cookie);
            }
            *self
                .authorization
                .lock()
                .map_err(|_| BitcoinRpcError::Response)? = current;
            reread = true;
        };
        // Bitcoin Core answers RPC errors with HTTP 500 and a JSON body.
        if !matches!(response.status, 200 | 404 | 500) {
            return Err(BitcoinRpcError::Response);
        }
        let answer: Value =
            serde_json::from_slice(&response.body).map_err(|_| BitcoinRpcError::Response)?;
        if answer["id"] != json!(id) {
            return Err(BitcoinRpcError::Response);
        }
        match &answer["error"] {
            // An answer must carry its result, `null` included: one with
            // neither a result nor an error is refused, not read as null.
            Value::Null => answer
                .get("result")
                .cloned()
                .ok_or(BitcoinRpcError::Response),
            error => Err(BitcoinRpcError::Rpc {
                code: error["code"].as_i64().unwrap_or(0),
                message: error["message"].as_str().unwrap_or_default().to_owned(),
            }),
        }
    }

    /// Call any node method.
    pub fn call(&self, method: &str, params: Value) -> Result<Value, BitcoinRpcError> {
        self.call_at(&self.endpoint, method, params)
    }

    /// Call any method of the configured wallet. A node that was started
    /// again has not loaded it, unless its settings say so: then load it, and
    /// ask once more.
    pub fn wallet_call(&self, method: &str, params: Value) -> Result<Value, BitcoinRpcError> {
        let (name, endpoint) = self.wallet.as_ref().ok_or(BitcoinRpcError::Response)?;
        match self.call_at(endpoint, method, params.clone()) {
            Err(BitcoinRpcError::Rpc { code, .. }) if code == WALLET_NOT_LOADED => {
                self.call("loadwallet", json!([name]))?;
                self.call_at(endpoint, method, params)
            }
            answer => answer,
        }
    }

    /// Until when the wallet can sign, in Unix seconds, if it is encrypted:
    /// it locks itself then. 0 for one that is locked now.
    pub fn unlocked_until(&self) -> Result<Option<i64>, BitcoinRpcError> {
        match &self.wallet_call("getwalletinfo", json!([]))?["unlocked_until"] {
            Value::Null => Ok(None),
            until => until.as_i64().map(Some).ok_or(BitcoinRpcError::Response),
        }
    }

    /// The node's release, as `getnetworkinfo` numbers it: 320100 for
    /// 32.1.0.
    pub fn version(&self) -> Result<u64, BitcoinRpcError> {
        self.call("getnetworkinfo", json!([]))?["version"]
            .as_u64()
            .ok_or(BitcoinRpcError::Response)
    }

    /// Whether the node keeps a synced transaction index. Without one,
    /// `getrawtransaction` cannot find a confirmed transaction outside the
    /// mempool, so a confirmed claim or refund would read as unknown.
    pub fn transaction_index_ready(&self) -> Result<bool, BitcoinRpcError> {
        let indexes = self.call("getindexinfo", json!(["txindex"]))?;
        Ok(indexes["txindex"]["synced"] == json!(true))
    }

    pub fn chain_info(&self) -> Result<ChainInfo, BitcoinRpcError> {
        let info = self.call("getblockchaininfo", json!([]))?;
        Ok(ChainInfo {
            chain: info["chain"]
                .as_str()
                .ok_or(BitcoinRpcError::Response)?
                .to_owned(),
            blocks: info["blocks"].as_u64().ok_or(BitcoinRpcError::Response)?,
            median_time: info["mediantime"]
                .as_u64()
                .and_then(|time| u32::try_from(time).ok())
                .ok_or(BitcoinRpcError::Response)?,
            best: match &info["bestblockhash"] {
                Value::Null => None,
                hash => Some(block_hash(hash)?),
            },
            syncing: info["initialblockdownload"] == json!(true),
        })
    }

    /// The hash of the node's newest block, and the time in its header in
    /// Unix seconds. Bitcoin Core reports that time from 23.0 on.
    pub fn tip(&self) -> Result<(String, i64), BitcoinRpcError> {
        let info = self.call("getblockchaininfo", json!([]))?;
        let time = info["time"].as_i64().ok_or(BitcoinRpcError::Response)?;
        Ok((block_hash(&info["bestblockhash"])?, time))
    }

    /// The genesis block hash as `getblockhash 0` prints it.
    pub fn genesis_hash(&self) -> Result<[u8; 32], BitcoinRpcError> {
        let text = self.call("getblockhash", json!([0]))?;
        hex::decode(text.as_str().ok_or(BitcoinRpcError::Response)?)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(BitcoinRpcError::Response)
    }

    /// The depth of a transaction: `Some(0)` in the mempool, `None` when the
    /// node knows it neither in a block nor in its mempool. Needs `-txindex`
    /// for transactions of other wallets.
    pub fn transaction_depth(&self, txid: &Hash) -> Result<Option<u32>, BitcoinRpcError> {
        Ok(self.transaction_place(txid)?.map(|(depth, _)| depth))
    }

    /// The depth of a transaction, as [`BitcoinClient::transaction_depth`]
    /// gives it, and the hash of the block that holds it, if one does.
    ///
    /// The node looks in its mempool first, and a transaction found there
    /// carries no block hash. With `-txindex`, it also finds a transaction
    /// in a block that a reorganization left behind, with a block hash and
    /// no confirmations: such a transaction is in neither the active chain
    /// nor the mempool.
    pub fn transaction_place(
        &self,
        txid: &Hash,
    ) -> Result<Option<(u32, Option<String>)>, BitcoinRpcError> {
        match self.call("getrawtransaction", json!([txid_text(txid), true])) {
            Ok(transaction) => {
                let depth = transaction["confirmations"]
                    .as_u64()
                    .map_or(0, |depth| u32::try_from(depth).unwrap_or(u32::MAX));
                let block = match &transaction["blockhash"] {
                    Value::Null => None,
                    hash => Some(block_hash(hash)?),
                };
                if depth == 0 && block.is_some() {
                    return Ok(None);
                }
                Ok(Some((depth, block.filter(|_| depth > 0))))
            }
            Err(BitcoinRpcError::Rpc { code, .. }) if code == NO_SUCH_TRANSACTION => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Whether block `hash` is in the node's active chain, or `None` when
    /// the node cannot tell. A block outside the active chain reports
    /// confirmations of -1, but so does a block above the tip of a node that
    /// is still connecting its stored blocks, for instance after an unclean
    /// restart or during a reindex. So the block is out only when the active
    /// chain reaches its height with another block there; a chain that does
    /// not reach it yet cannot tell. An unknown block cannot tell either.
    pub fn block_in_active_chain(&self, hash: &str) -> Result<Option<bool>, BitcoinRpcError> {
        let header = match self.call("getblockheader", json!([hash, true])) {
            Ok(header) => header,
            // The same code as an unknown transaction: an unknown block.
            Err(BitcoinRpcError::Rpc { code, .. }) if code == NO_SUCH_TRANSACTION => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let confirmations = header["confirmations"]
            .as_i64()
            .ok_or(BitcoinRpcError::Response)?;
        if confirmations >= 0 {
            return Ok(Some(true));
        }
        let height = header["height"].as_u64().ok_or(BitcoinRpcError::Response)?;
        let tip = self
            .call("getblockcount", json!([]))?
            .as_u64()
            .ok_or(BitcoinRpcError::Response)?;
        if tip < height {
            return Ok(None);
        }
        let there = self.call("getblockhash", json!([height]))?;
        Ok(Some(there.as_str() == Some(hash)))
    }

    /// Whether a transaction in a block spends the output. A spend that
    /// waits in the mempool does not count: it can still drop out, for
    /// example when a node restarts without its mempool. Only meaningful once
    /// the output's own transaction is in a block, because the answer is
    /// `true` for an output that is not.
    pub fn output_spent(&self, txid: &Hash, vout: u32) -> Result<bool, BitcoinRpcError> {
        Ok(self
            .call("gettxout", json!([txid_text(txid), vout, false]))?
            .is_null())
    }

    /// Broadcast a transaction. A node that already holds it is not an error.
    pub fn send_raw(&self, transaction: &[u8], limit: FeeLimit) -> Result<(), BitcoinRpcError> {
        let params = match limit {
            FeeLimit::Node => json!([hex::encode(transaction)]),
            FeeLimit::Engine => json!([hex::encode(transaction), 0]),
        };
        match self.call("sendrawtransaction", params) {
            Ok(_) => Ok(()),
            Err(BitcoinRpcError::Rpc { code, .. }) if ALREADY_KNOWN.contains(&code) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Submit a parent and its child together, so that the child's fee can
    /// carry a parent the node refuses on its own: one below the minimum of
    /// a full mempool, and from [`LIFTS_OVER_FLOOR`] on also one below the
    /// relay floor. The call succeeds even when the package does not,
    /// so its `package_msg` is checked. The ceiling applies to each
    /// transaction, and the parent is a claim or refund, so it is lifted as
    /// [`FeeLimit::Engine`] explains; the child pays at most
    /// `--bump-max-sat`. Needs Bitcoin Core 28.0 or later.
    pub fn submit_package(&self, transactions: &[&[u8]]) -> Result<(), BitcoinRpcError> {
        let hexes: Vec<String> = transactions
            .iter()
            .map(|bytes| hex::encode(bytes))
            .collect();
        let result = self.call("submitpackage", json!([hexes, 0]))?;
        // A parent the node already holds fails the package as a whole,
        // though the child is accepted: each transaction's own result tells.
        let each_accepted = result["tx-results"].as_object().is_some_and(|results| {
            results.len() == transactions.len()
                && results.values().all(|entry| {
                    entry["error"].is_null()
                        || entry["error"].as_str() == Some("txn-already-known")
                        || entry["error"].as_str() == Some("txn-already-in-mempool")
                })
        });
        match result["package_msg"].as_str() {
            Some("success") => Ok(()),
            _ if each_accepted => Ok(()),
            message => Err(BitcoinRpcError::Rpc {
                code: 0,
                message: format!(
                    "package refused: {}: {}",
                    message.unwrap_or("no message"),
                    result["tx-results"]
                ),
            }),
        }
    }

    /// Have the wallet build and sign a transaction that pays `amount_sat` to
    /// `address` as its first output, with change after it. It does not lock the
    /// coins that this spends: if it did when it chooses them, a lost answer would
    /// leave coins locked that nobody can name. [`lock_coins`] does.
    ///
    /// Coins that the wallet may have locked for an earlier funding are freed
    /// first, or there may be none left to choose.
    ///
    /// Before 30.0, a wallet's `bumpfee` replaces only a transaction that says
    /// it can be replaced. This one does not say so.
    ///
    /// [`lock_coins`]: Self::lock_coins
    pub fn fund_address(&self, address: &str, amount_sat: u64) -> Result<Vec<u8>, BitcoinRpcError> {
        self.free_coins()?;
        let outputs = json!([{ address: btc_text(amount_sat) }]);
        let raw = self.wallet_call("createrawtransaction", json!([[], outputs]))?;
        let options = json!({"changePosition": 1, "replaceable": false});
        let funded = self.wallet_call("fundrawtransaction", json!([raw, options]))?;
        let signed = self.wallet_call("signrawtransactionwithwallet", json!([funded["hex"]]))?;
        match signed["complete"] == json!(true) {
            true => hex_bytes(&signed["hex"]),
            false => Err(BitcoinRpcError::Response),
        }
    }

    /// Lock the coins of a funding in the wallet, so that nothing else spends
    /// them, until [`release_coins`] or a restart of the node.
    ///
    /// An RPC error means that none is locked by this: one may be locked for
    /// something else, or spent. After any other error the wallet may have
    /// locked them, or do so later, once a node that hangs is back. Then
    /// [`free_coins`] frees them.
    ///
    /// [`release_coins`]: Self::release_coins
    /// [`free_coins`]: Self::free_coins
    pub fn lock_coins(&self, coins: &[OutPoint]) -> Result<(), BitcoinRpcError> {
        let locked = self.set_locked(true, coins);
        let maybe = self.may_be_locked.lock();
        let mut maybe = maybe.map_err(|_| BitcoinRpcError::Response)?;
        match &locked {
            // They are locked for this funding now, not for one that failed.
            Ok(()) => maybe.retain(|(coin, _)| !coins.contains(coin)),
            Err(BitcoinRpcError::Rpc { .. }) => (),
            Err(_) => maybe.extend(coins.iter().map(|coin| (*coin, None))),
        }
        locked
    }

    /// Let the wallet spend the coins of a funding again, which will not go out.
    pub fn release_coins(&self, coins: &[OutPoint]) -> Result<(), BitcoinRpcError> {
        let maybe = self.may_be_locked.lock();
        let mut maybe = maybe.map_err(|_| BitcoinRpcError::Response)?;
        maybe.extend(coins.iter().map(|coin| (*coin, None)));
        drop(maybe);
        self.free_coins()
    }

    /// Free the coins of fundings that failed. That the wallet has freed one is taken
    /// to settle it. If it says that one is not locked, the call to lock it may
    /// still come: a node that hung takes up the calls that waited in any order,
    /// and a call to lock can wait longer than a later one to free, for the wallets
    /// to follow a new block. So this has to be called again and again, and gives a
    /// coin up only [`LATE_LOCK`] after the wallet first said so.
    ///
    /// Each coin is freed alone: the wallet frees none of several if one is not
    /// locked. It cannot tell for whom one is locked, so if something else has
    /// locked it since, this frees it.
    pub fn free_coins(&self) -> Result<(), BitcoinRpcError> {
        let maybe = self.may_be_locked.lock();
        let mut maybe = maybe.map_err(|_| BitcoinRpcError::Response)?;
        let mut failed = Ok(());
        maybe.retain_mut(|(coin, says_free)| {
            if failed.is_err() {
                return true;
            }
            match self.set_locked(false, &[*coin]) {
                Ok(()) => false,
                Err(BitcoinRpcError::Rpc { code, .. }) if code == NOT_AS_ASKED => {
                    since(*says_free.get_or_insert_with(clock)) < LATE_LOCK
                }
                Err(error) => {
                    failed = Err(error);
                    true
                }
            }
        });
        failed
    }

    /// Bitcoin Core locks or frees all of `coins`, or answers with an error and
    /// changes nothing.
    fn set_locked(&self, locked: bool, coins: &[OutPoint]) -> Result<(), BitcoinRpcError> {
        let coins: Vec<Value> = coins
            .iter()
            .map(|coin| json!({"txid": coin.txid.to_string(), "vout": coin.vout}))
            .collect();
        self.wallet_call("lockunspent", json!([!locked, coins]))?;
        Ok(())
    }

    /// The bytes of one of the wallet's own transactions.
    pub fn wallet_transaction(&self, txid: &Hash) -> Result<Option<Vec<u8>>, BitcoinRpcError> {
        match self.wallet_call("gettransaction", json!([txid_text(txid)])) {
            Ok(transaction) => hex_bytes(&transaction["hex"]).map(Some),
            Err(BitcoinRpcError::Rpc { code, .. }) if code == NO_SUCH_TRANSACTION => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// The newest of the wallet's own payments to `address`, among its last
    /// [`PAYMENTS`] entries.
    pub fn wallet_payment(&self, address: &str) -> Result<Option<Hash>, BitcoinRpcError> {
        Ok(self.wallet_payments(address)?.first().copied())
    }

    /// All of them, the newest first. One that the wallet gave up, or that a
    /// block excludes, pays nothing.
    pub fn wallet_payments(&self, address: &str) -> Result<Vec<Hash>, BitcoinRpcError> {
        let entries = self.wallet_call("listtransactions", json!(["*", PAYMENTS]))?;
        let entries = entries.as_array().ok_or(BitcoinRpcError::Response)?;
        let pays = |entry: &&Value| {
            entry["category"] == "send"
                && entry["address"] == address
                && entry["confirmations"].as_i64() >= Some(0)
                && entry["abandoned"] != true
        };
        let mut payments = Vec::new();
        for payment in entries.iter().rev().filter(pays) {
            let txid = payment["txid"].as_str().and_then(|txid| txid.parse().ok());
            let txid: Txid = txid.ok_or(BitcoinRpcError::Response)?;
            let txid = txid.to_byte_array();
            if !payments.contains(&txid) {
                payments.push(txid);
            }
        }
        Ok(payments)
    }

    /// Whether the wallet has the key of `address`, or watches it. `None` if this client
    /// names no wallet.
    pub fn wallet_has(&self, address: &str) -> Result<Option<bool>, BitcoinRpcError> {
        if self.wallet.is_none() {
            return Ok(None);
        }
        let info = self.wallet_call("getaddressinfo", json!([address]))?;
        let is_mine = info["ismine"].as_bool();
        is_mine.map(Some).ok_or(BitcoinRpcError::Response)
    }

    /// The transactions that spend the coins of the wallet's transaction
    /// `txid` in its place, with their bytes, as far as the wallet has them.
    pub fn wallet_replacements(
        &self,
        txid: &Hash,
    ) -> Result<Vec<(Hash, Vec<u8>)>, BitcoinRpcError> {
        let known = self.wallet_call("gettransaction", json!([txid_text(txid)]))?;
        let mut others: Vec<Hash> = Vec::new();
        let named = ["walletconflicts", "mempoolconflicts"]
            .iter()
            .filter_map(|name| known[*name].as_array())
            .flatten()
            .chain([&known["replaced_by_txid"]]);
        for other in named.filter_map(Value::as_str) {
            let other: Txid = other.parse().map_err(|_| BitcoinRpcError::Response)?;
            let other = other.to_byte_array();
            if !others.contains(&other) {
                others.push(other);
            }
        }
        let mut replacements = Vec::new();
        for other in others {
            if let Some(bytes) = self.wallet_transaction(&other)? {
                replacements.push((other, bytes));
            }
        }
        Ok(replacements)
    }

    /// How deep the output's transaction is in the chain, if no block spends
    /// the output. Needs no transaction index.
    pub fn unspent_depth(&self, txid: &Hash, vout: u32) -> Result<Option<u32>, BitcoinRpcError> {
        let output = self.call("gettxout", json!([txid_text(txid), vout, false]))?;
        if output.is_null() {
            return Ok(None);
        }
        output["confirmations"]
            .as_u64()
            .map(|depth| Some(u32::try_from(depth).unwrap_or(u32::MAX)))
            .ok_or(BitcoinRpcError::Response)
    }

    /// The hash of the best block, as Bitcoin Core prints it.
    pub fn best_block_hash(&self) -> Result<String, BitcoinRpcError> {
        block_hash(&self.call("getbestblockhash", json!([]))?)
    }

    /// The block `hash` as the node serialized it (`getblock` verbosity
    /// 0). Its hex is at most twice the largest block, which fits the
    /// answer limit; the decoded form of a full block does not. The block
    /// must have that hash and match its transaction root.
    pub fn block(&self, hash: &str) -> Result<bitcoin::Block, BitcoinRpcError> {
        let wanted: bitcoin::BlockHash = hash.parse().map_err(|_| BitcoinRpcError::Response)?;
        let text = self.call("getblock", json!([hash, 0]))?;
        let block = text
            .as_str()
            .filter(|text| text.len() <= 2 * MAX_BLOCK_BYTES)
            .and_then(hex::decode)
            .and_then(|bytes| bitcoin::consensus::deserialize::<bitcoin::Block>(&bytes).ok())
            .ok_or(BitcoinRpcError::Response)?;
        if block.block_hash() != wanted || !block.check_merkle_root() {
            return Err(BitcoinRpcError::Response);
        }
        Ok(block)
    }

    /// The node's feerate estimate for confirmation within `blocks`, in
    /// sat/vB. `None` while the node has too little data, as on regtest.
    pub fn fee_estimate(&self, blocks: u16) -> Result<Option<u64>, BitcoinRpcError> {
        let answer = self.call("estimatesmartfee", json!([blocks, "conservative"]))?;
        Ok(answer["feerate"]
            .as_f64()
            .and_then(crate::runtime::bump::sat_per_vbyte))
    }

    /// The least feerates at which the node takes a transaction.
    pub fn relay_fees(&self) -> Result<RelayFees, BitcoinRpcError> {
        let info = self.call("getmempoolinfo", json!([]))?;
        let feerate = |name: &str| sat_per_kvb(&info[name]).ok_or(BitcoinRpcError::Response);
        Ok(RelayFees {
            floor: feerate("minrelaytxfee")?,
            minimum: feerate("mempoolminfee")?,
        })
    }

    /// The mempool transaction that spends the output, if any.
    ///
    /// From 31.0 on, a node with `-txospenderindex` looks there next, and
    /// fails while that index is being built. It is then asked for its
    /// mempool alone, which an older release cannot be.
    pub fn mempool_spender(&self, txid: &Hash, vout: u32) -> Result<Option<Hash>, BitcoinRpcError> {
        let output = json!([{"txid": txid_text(txid), "vout": vout}]);
        let spends = match self.call("gettxspendingprevout", json!([output])) {
            Err(BitcoinRpcError::Rpc { .. }) => self.call(
                "gettxspendingprevout",
                json!([output, {"mempool_only": true}]),
            )?,
            answer => answer?,
        };
        // One that the index found is in a block.
        let spend = &spends[0];
        let Some(spender) = spend["spendingtxid"]
            .as_str()
            .filter(|_| spend["blockhash"].is_null())
        else {
            return Ok(None);
        };
        let txid: Txid = spender.parse().map_err(|_| BitcoinRpcError::Response)?;
        Ok(Some(txid.to_byte_array()))
    }

    /// When a transaction entered the node's mempool, by the node's clock,
    /// and the height of the chain then.
    pub fn mempool_entry(&self, txid: &Hash) -> Result<(i64, u64), BitcoinRpcError> {
        let entry = self.call("getmempoolentry", json!([txid_text(txid)]))?;
        entry["time"]
            .as_i64()
            .zip(entry["height"].as_u64())
            .ok_or(BitcoinRpcError::Response)
    }

    /// The header of block `hash`.
    pub fn header(&self, hash: &str) -> Result<BlockHeader, BitcoinRpcError> {
        let header = self.call("getblockheader", json!([hash, true]))?;
        Ok(BlockHeader {
            hash: hash.to_owned(),
            time: header["time"].as_i64().ok_or(BitcoinRpcError::Response)?,
            previous: match &header["previousblockhash"] {
                Value::Null => None,
                previous => Some(block_hash(previous)?),
            },
        })
    }

    /// A transaction's bytes, from the mempool or the transaction index.
    pub fn raw_transaction(&self, txid: &Hash) -> Result<Option<Vec<u8>>, BitcoinRpcError> {
        match self.call("getrawtransaction", json!([txid_text(txid), false])) {
            Ok(text) => hex::decode(text.as_str().ok_or(BitcoinRpcError::Response)?)
                .map(Some)
                .ok_or(BitcoinRpcError::Response),
            Err(BitcoinRpcError::Rpc { code, .. }) if code == NO_SUCH_TRANSACTION => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// A new P2TR change address of the wallet.
    pub fn change_address(&self) -> Result<String, BitcoinRpcError> {
        self.wallet_call("getrawchangeaddress", json!(["bech32m"]))?
            .as_str()
            .map(str::to_owned)
            .ok_or(BitcoinRpcError::Response)
    }

    /// Have the wallet sign `transaction`, whose inputs spend the outputs
    /// listed in `spent` as (txid, vout, script, amount). The wallet must
    /// hold every key.
    pub fn sign_with_wallet(
        &self,
        transaction: &[u8],
        spent: &[(Hash, u32, &[u8], u64)],
    ) -> Result<Vec<u8>, BitcoinRpcError> {
        let previous: Vec<Value> = spent
            .iter()
            .map(|(txid, vout, script, amount_sat)| {
                json!({
                    "txid": txid_text(txid),
                    "vout": vout,
                    "scriptPubKey": hex::encode(script),
                    "amount": btc_text(*amount_sat),
                })
            })
            .collect();
        let signed = self.wallet_call(
            "signrawtransactionwithwallet",
            json!([hex::encode(transaction), previous]),
        )?;
        if signed["complete"] != json!(true) {
            return Err(BitcoinRpcError::Response);
        }
        hex::decode(signed["hex"].as_str().ok_or(BitcoinRpcError::Response)?)
            .ok_or(BitcoinRpcError::Response)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs::OpenOptions,
        io::{BufRead, BufReader, Write},
        net::{TcpListener, TcpStream},
        os::unix::fs::OpenOptionsExt,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        thread,
    };

    use super::*;
    use crate::session::tests::directory;

    fn write_cookie(path: &Path, cookie: &str) {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        file.write_all(cookie.as_bytes()).unwrap();
    }

    /// A node that answers `requests` calls and accepts only `cookie`.
    fn node(cookie: &str, requests: usize) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let expected = format!("Basic {}", STANDARD.encode(cookie));
        thread::spawn(move || {
            for stream in listener.incoming().take(requests) {
                let mut stream = stream.unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let (mut authorization, mut length) = (String::new(), 0);
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    let line = line.trim_end();
                    if line.is_empty() {
                        break;
                    }
                    if let Some(value) = line.strip_prefix("Authorization: ") {
                        authorization = value.to_owned();
                    }
                    if let Some(value) = line.strip_prefix("Content-Length: ") {
                        length = value.parse().unwrap();
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let id = serde_json::from_slice::<Value>(&body).unwrap()["id"].clone();
                let (status, answer) = if authorization == expected {
                    (
                        "200 OK",
                        json!({"result": "ok", "error": null, "id": id}).to_string(),
                    )
                } else {
                    ("401 Unauthorized", String::new())
                };
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                    answer.len()
                )
                .unwrap();
            }
        });
        url
    }

    /// A transaction in the mempool has no block hash, and one in the
    /// active chain has confirmations. One that `-txindex` finds in a block
    /// a reorganization left behind has a block hash and no confirmations:
    /// it is in neither, and counts as unknown.
    #[test]
    fn a_transaction_in_a_stale_block_is_unknown() {
        let cookie = directory().join(".cookie");
        write_cookie(&cookie, "__cookie__:node");
        let place = |result: Value| {
            let (url, _) = answering("__cookie__:node", result);
            BitcoinClient::new(&url, &cookie, None)
                .unwrap()
                .transaction_place(&[1; 32])
                .unwrap()
        };
        let hash = "0a".repeat(32);
        assert_eq!(place(json!({"txid": "01"})), Some((0, None)));
        assert_eq!(
            place(json!({"txid": "01", "blockhash": hash, "confirmations": 3})),
            Some((3, Some(hash.clone())))
        );
        assert_eq!(
            place(json!({"txid": "01", "blockhash": hash, "confirmations": 0})),
            None
        );
    }

    /// The runtime keeps the hash of a block as text and shows the first
    /// digits of it. Where those end within a character, that would stop the
    /// process. So only 64 digits pass for a hash.
    #[test]
    fn a_block_hash_is_64_digits() {
        let cookie = directory().join(".cookie");
        write_cookie(&cookie, "__cookie__:node");
        for (hash, reads) in [
            (json!("0a".repeat(32)), true),
            (json!("0A".repeat(32)), false),
            (json!("0a".repeat(31)), false),
            (json!(format!("a{}", "\u{e9}".repeat(32))), false),
            (json!(7), false),
        ] {
            let node = |result: Value| {
                let (url, _) = answering("__cookie__:node", result);
                BitcoinClient::new(&url, &cookie, None).unwrap()
            };
            let place = node(json!({"txid": "01", "blockhash": hash, "confirmations": 3}))
                .transaction_place(&[1; 32]);
            let tip = node(json!({"bestblockhash": hash, "time": 5})).tip();
            let best = node(hash.clone()).best_block_hash();
            assert_eq!(
                [place.is_ok(), tip.is_ok(), best.is_ok()],
                [reads; 3],
                "{hash}"
            );
        }
    }

    /// The cookie is read only from a private file, and only in the form
    /// bitcoind writes it.
    #[test]
    fn a_cookie_must_be_private_and_named_as_bitcoind_writes_it() {
        use std::os::unix::fs::PermissionsExt;

        let url = "http://127.0.0.1:1";
        let folder = directory();
        let cookie = folder.join(".cookie");
        write_cookie(&cookie, "__cookie__:node");
        assert!(BitcoinClient::new(url, &cookie, None).is_ok());
        std::fs::set_permissions(&cookie, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            BitcoinClient::new(url, &cookie, None),
            Err(BitcoinRpcError::Cookie)
        ));
        let password = folder.join("password");
        write_cookie(&password, "user:password");
        assert!(matches!(
            BitcoinClient::new(url, &password, None),
            Err(BitcoinRpcError::Cookie)
        ));
    }

    /// A stopped node leaves no cookie file. The client is built all the
    /// same, sends nothing without a cookie, and reads the file once the
    /// node has written it.
    #[test]
    fn a_missing_cookie_file_is_read_once_it_is_there() {
        let cookie = directory().join(".cookie");
        // It answers one request: one sent without a cookie would use it up.
        let url = node("__cookie__:node", 1);
        let client = BitcoinClient::new(&url, &cookie, None).unwrap();
        assert!(matches!(
            client.call("getblockcount", json!([])),
            Err(BitcoinRpcError::Cookie)
        ));
        write_cookie(&cookie, "__cookie__:node");
        assert_eq!(client.call("getblockcount", json!([])).unwrap(), "ok");
    }

    #[test]
    fn a_restarted_node_s_new_cookie_is_read_again() {
        let cookie = directory().join(".cookie");
        write_cookie(&cookie, "__cookie__:before");
        let url = node("__cookie__:after", 3);
        let client = BitcoinClient::new(&url, &cookie, None).unwrap();
        // The node restarted and wrote a new cookie.
        write_cookie(&cookie, "__cookie__:after");
        assert_eq!(client.call("getblockcount", json!([])).unwrap(), "ok");
        assert_eq!(client.call("getblockcount", json!([])).unwrap(), "ok");
    }

    /// A node that answers one call: `gettxout` for a confirmed output, with
    /// `null` when no block spends it, as Bitcoin Core does.
    fn utxo_node(cookie: &str, spent: bool) -> (String, thread::JoinHandle<Value>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let expected = format!("Basic {}", STANDARD.encode(cookie));
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let (mut authorization, mut length) = (String::new(), 0);
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let line = line.trim_end();
                if line.is_empty() {
                    break;
                }
                if let Some(value) = line.strip_prefix("Authorization: ") {
                    authorization = value.to_owned();
                }
                if let Some(value) = line.strip_prefix("Content-Length: ") {
                    length = value.parse().unwrap();
                }
            }
            assert_eq!(authorization, expected);
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            let request: Value = serde_json::from_slice(&body).unwrap();
            let result = if spent {
                Value::Null
            } else {
                json!({"confirmations": 3})
            };
            let answer = json!({"result": result, "error": null, "id": request["id"]}).to_string();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                answer.len()
            )
            .unwrap();
            request
        });
        (url, handle)
    }

    #[test]
    fn only_a_spend_in_a_block_counts() {
        let cookie = directory().join(".cookie");
        write_cookie(&cookie, "__cookie__:node");
        for spent in [false, true] {
            let (url, node) = utxo_node("__cookie__:node", spent);
            let client = BitcoinClient::new(&url, &cookie, None).unwrap();
            assert_eq!(client.output_spent(&[7; 32], 1).unwrap(), spent);
            let request = node.join().unwrap();
            assert_eq!(request["method"], "gettxout");
            // The mempool is left out: a waiting spend may still drop out.
            assert_eq!(request["params"][1], 1);
            assert_eq!(request["params"][2], false);
        }
    }

    /// A node that answers one call with `result` and returns the request.
    fn answering(cookie: &str, result: Value) -> (String, thread::JoinHandle<Value>) {
        replying(
            cookie,
            move |id| json!({"result": result, "error": null, "id": id}),
        )
    }

    /// A node that answers one call with what `answer` makes of the call's
    /// id, and returns the request.
    fn replying(
        cookie: &str,
        answer: impl FnOnce(Value) -> Value + Send + 'static,
    ) -> (String, thread::JoinHandle<Value>) {
        replying_with(cookie, move |id| answer(id).to_string())
    }

    /// As `replying`, with the answer's body given as text.
    fn replying_with(
        cookie: &str,
        answer: impl FnOnce(Value) -> String + Send + 'static,
    ) -> (String, thread::JoinHandle<Value>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let expected = format!("Basic {}", STANDARD.encode(cookie));
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let (mut authorization, mut length) = (String::new(), 0);
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let line = line.trim_end();
                if line.is_empty() {
                    break;
                }
                if let Some(value) = line.strip_prefix("Authorization: ") {
                    authorization = value.to_owned();
                }
                if let Some(value) = line.strip_prefix("Content-Length: ") {
                    length = value.parse().unwrap();
                }
            }
            assert_eq!(authorization, expected);
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            let request: Value = serde_json::from_slice(&body).unwrap();
            let answer = answer(request["id"].clone());
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                answer.len()
            )
            .unwrap();
            request
        });
        (url, handle)
    }

    /// A claim or refund, alone or in a package, goes out without the RPC's
    /// fee-rate ceiling, whose 0.1 BTC/kvB would refuse a fee both parties
    /// agreed on. Alice's funding and a lone child keep it.
    #[test]
    fn the_engine_s_own_spends_lift_the_node_s_fee_ceiling() {
        let cookie = directory().join(".cookie");
        write_cookie(&cookie, "__cookie__:node");
        let sent = |limit| {
            let (url, node) = answering("__cookie__:node", json!("00"));
            let client = BitcoinClient::new(&url, &cookie, None).unwrap();
            client.send_raw(&[0xab, 0xcd], limit).unwrap();
            node.join().unwrap()
        };
        let request = sent(FeeLimit::Engine);
        assert_eq!(request["method"], "sendrawtransaction");
        assert_eq!(request["params"], json!(["abcd", 0]));
        assert_eq!(sent(FeeLimit::Node)["params"], json!(["abcd"]));
        let (url, node) = answering("__cookie__:node", json!({"package_msg": "success"}));
        let client = BitcoinClient::new(&url, &cookie, None).unwrap();
        client.submit_package(&[&[0xab], &[0xcd]]).unwrap();
        let request = node.join().unwrap();
        assert_eq!(request["method"], "submitpackage");
        assert_eq!(request["params"], json!([["ab", "cd"], 0]));
    }

    /// An answer with neither a result nor an error is refused, while a
    /// `null` result is still an answer.
    #[test]
    fn an_answer_without_a_result_is_refused() {
        let cookie = directory().join(".cookie");
        write_cookie(&cookie, "__cookie__:node");
        let (url, node) = replying("__cookie__:node", |id| json!({"id": id}));
        let client = BitcoinClient::new(&url, &cookie, None).unwrap();
        assert!(matches!(
            client.call("getblockcount", json!([])),
            Err(BitcoinRpcError::Response)
        ));
        node.join().unwrap();
        let (url, node) = replying(
            "__cookie__:node",
            |id| json!({"result": null, "error": null, "id": id}),
        );
        let client = BitcoinClient::new(&url, &cookie, None).unwrap();
        assert_eq!(
            client.call("getblockcount", json!([])).unwrap(),
            Value::Null
        );
        node.join().unwrap();
    }

    /// An answer that nests serde_json's private RawValue key, each level
    /// holding the next as escaped text, is refused without overflowing the
    /// stack. Before serde_json 1.0.157 every level was parsed afresh with
    /// its own depth limit (RUSTSEC-2026-0650), so a node's 8 MiB answer
    /// could crash the engine. The NoM client reads its answer's `id`, and
    /// the runtime an observed block, into a `Value` by the same path.
    #[test]
    fn an_answer_nested_through_raw_values_is_refused() {
        let cookie = directory().join(".cookie");
        write_cookie(&cookie, "__cookie__:node");
        let mut nested = "1".to_owned();
        for _ in 0..200 {
            let text = format!("{}{nested}{}", "[".repeat(120), "]".repeat(120))
                .replace('\\', "\\u005c")
                .replace('"', "\\u0022");
            nested = format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#);
        }
        assert!(nested.len() < 1 << 20);
        let (url, node) = replying_with("__cookie__:node", move |id| {
            format!(r#"{{"result":{nested},"error":null,"id":{id}}}"#)
        });
        let client = BitcoinClient::new(&url, &cookie, None).unwrap();
        assert!(matches!(
            client.call("getblockcount", json!([])),
            Err(BitcoinRpcError::Response)
        ));
        node.join().unwrap();
    }

    /// The node's release comes from `getnetworkinfo`; an answer without
    /// one is refused.
    #[test]
    fn the_node_s_release_is_read_from_its_network_info() {
        let cookie = directory().join(".cookie");
        write_cookie(&cookie, "__cookie__:node");
        let version = |answer| {
            let (url, node) = answering("__cookie__:node", answer);
            let client = BitcoinClient::new(&url, &cookie, None).unwrap();
            let version = client.version();
            assert_eq!(node.join().unwrap()["method"], "getnetworkinfo");
            version
        };
        assert_eq!(
            version(json!({"version": 320100, "subversion": "/Satoshi:32.1.0/"})).unwrap(),
            320_100
        );
        assert!(matches!(
            version(json!({"subversion": "/Satoshi:32.1.0/"})),
            Err(BitcoinRpcError::Response)
        ));
    }

    /// The feerates are read as whole satoshis per kvB, however a float
    /// holds them.
    #[test]
    fn a_node_says_from_which_feerate_on_it_takes_a_transaction() {
        let cookie = directory().join(".cookie");
        write_cookie(&cookie, "__cookie__:node");
        let answer = |floor: Value, minimum: Value| {
            let info = json!({"minrelaytxfee": floor, "mempoolminfee": minimum, "size": 7});
            let (url, node) = answering("__cookie__:node", info);
            let client = BitcoinClient::new(&url, &cookie, None).unwrap();
            let fees = client.relay_fees();
            assert_eq!(node.join().unwrap()["method"], "getmempoolinfo");
            fees
        };
        for (text, sat) in [
            ("0.00001000", 1_000),
            ("0.00000100", 100),
            ("0.00000001", 1),
            ("0.00012345", 12_345),
            ("0.29000001", 29_000_001),
            ("0", 0),
        ] {
            let feerate: Value = serde_json::from_str(text).unwrap();
            let fees = answer(feerate, json!(0.00005)).unwrap();
            assert_eq!((fees.floor, fees.minimum), (sat, 5_000), "{text}");
        }
        for bad in [json!(null), json!("0.00001"), json!(-0.00001), json!(1e300)] {
            assert!(answer(bad.clone(), json!(0.00001)).is_err(), "{bad}");
            assert!(answer(json!(0.00001), bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_node_without_a_synced_transaction_index_is_reported() {
        let cookie = directory().join(".cookie");
        write_cookie(&cookie, "__cookie__:node");
        for (answer, ready) in [
            (
                json!({"txindex": {"synced": true, "best_block_height": 7}}),
                true,
            ),
            (
                json!({"txindex": {"synced": false, "best_block_height": 3}}),
                false,
            ),
            (json!({}), false),
        ] {
            let (url, node) = answering("__cookie__:node", answer);
            let client = BitcoinClient::new(&url, &cookie, None).unwrap();
            assert_eq!(client.transaction_index_ready().unwrap(), ready);
            let request = node.join().unwrap();
            assert_eq!(request["method"], "getindexinfo");
        }
    }

    /// Bitcoin Core reads a decimal string exactly; a float would round
    /// amounts with eight decimals near the supply cap.
    #[test]
    fn funding_amounts_go_out_as_exact_decimal_strings() {
        let cookie = directory().join(".cookie");
        write_cookie(&cookie, "__cookie__:node");
        let (url, node) = answering("__cookie__:node", json!("00"));
        let client = BitcoinClient::new(&url, &cookie, Some("alice")).unwrap();
        // The fake node answers only `createrawtransaction`, so the call
        // fails afterwards; the request is what matters here.
        let _ = client.fund_address("bcrt1qaddress", 2_099_999_999_999_999);
        let request = node.join().unwrap();
        assert_eq!(request["method"], "createrawtransaction");
        assert_eq!(
            request["params"][1][0]["bcrt1qaddress"],
            "20999999.99999999"
        );
    }

    #[test]
    fn a_cookie_the_node_refuses_is_reported_once() {
        let cookie = directory().join(".cookie");
        write_cookie(&cookie, "__cookie__:stale");
        let url = node("__cookie__:other", 1);
        let client = BitcoinClient::new(&url, &cookie, None).unwrap();
        assert!(matches!(
            client.call("getblockcount", json!([])),
            Err(BitcoinRpcError::Cookie)
        ));
    }

    /// A watched client of a node that takes every call and answers only
    /// `getblockcount`, and the calls that the node got.
    fn silent() -> (BitcoinClient, std::sync::Arc<Mutex<Vec<String>>>) {
        let cookie = directory().join(".cookie");
        write_cookie(&cookie, "__cookie__:node");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let asked = std::sync::Arc::new(Mutex::new(Vec::new()));
        let asks = std::sync::Arc::clone(&asked);
        thread::spawn(move || {
            let mut waiting = Vec::new();
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let (_, call) = read_call(&stream);
                let method = call["method"].as_str().unwrap().to_owned();
                asks.lock().unwrap().push(method.clone());
                if method == "getblockcount" {
                    let body = r#"{"result":1,"error":null,"id":0}"#;
                    let head = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: ";
                    write!(stream, "{head}{}\r\n\r\n{body}", body.len()).unwrap();
                } else {
                    waiting.push(stream);
                }
            }
        });
        let mut client = BitcoinClient::new(&url, &cookie, Some("alice")).unwrap();
        client.limits.io_timeout = Duration::from_millis(300);
        client.hang.watch();
        (client, asked)
    }

    /// A wallet can be busy for long while its node answers. Only a node that
    /// does not answer either is left alone.
    #[test]
    fn a_busy_wallet_is_no_node_that_hangs() {
        let (client, asked) = silent();
        for _ in 0..2 {
            assert!(client.fund_address("bcrt1qaddress", 1_000).is_err());
        }
        let (create, count) = ("createrawtransaction", "getblockcount");
        assert_eq!(*asked.lock().unwrap(), [create, count, create]);
    }

    /// The authorization header and the decoded body of one call.
    fn read_call(stream: &TcpStream) -> (String, Value) {
        let mut reader = BufReader::new(stream);
        let (mut authorization, mut length) = (String::new(), 0);
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let line = line.trim_end();
            if line.is_empty() {
                break;
            }
            if let Some(value) = line.strip_prefix("Authorization: ") {
                authorization = value.to_owned();
            }
            if let Some(value) = line.strip_prefix("Content-Length: ") {
                length = value.parse().unwrap();
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        (authorization, serde_json::from_slice(&body).unwrap())
    }

    /// A node that answers one call after another, each with its HTTP status
    /// and its answer, in which `"ID"` stands for the call's id, and returns
    /// the requests.
    fn scripted(answers: Vec<(&'static str, Value)>) -> (String, thread::JoinHandle<Vec<Value>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let handle = thread::spawn(move || {
            let mut requests = Vec::new();
            for (status, answer) in answers {
                let (mut stream, _) = listener.accept().unwrap();
                let (_, request) = read_call(&stream);
                let answer = answer
                    .to_string()
                    .replace("\"ID\"", &request["id"].to_string());
                requests.push(request);
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                    answer.len()
                )
                .unwrap();
            }
            requests
        });
        (url, handle)
    }

    fn client(url: &str) -> BitcoinClient {
        let cookie = directory().join(".cookie");
        write_cookie(&cookie, "__cookie__:node");
        BitcoinClient::new(url, &cookie, Some("alice")).unwrap()
    }

    /// A wallet name goes into the URL's path, so it holds only letters,
    /// digits, dashes and underscores.
    #[test]
    fn a_wallet_name_is_letters_digits_dashes_and_underscores() {
        let cookie = directory().join(".cookie");
        write_cookie(&cookie, "__cookie__:node");
        let url = "http://127.0.0.1:1";
        assert!(BitcoinClient::new(url, &cookie, Some("alice-2_b")).is_ok());
        for name in ["../alice", "a/b", "a%2fb", "a?b", "a#b", "a b", "\u{e4}"] {
            assert!(
                matches!(
                    BitcoinClient::new(url, &cookie, Some(name)),
                    Err(BitcoinRpcError::Response)
                ),
                "{name}"
            );
        }
    }

    /// A node that refuses a cookie read anew is reported, even when its
    /// cookie file changes on every call: one call reads the file again at
    /// most once.
    #[test]
    fn a_call_reads_the_cookie_again_at_most_once() {
        let cookie = directory().join(".cookie");
        write_cookie(&cookie, "__cookie__:0");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let served = Arc::new(AtomicUsize::new(0));
        let (path, count) = (cookie.clone(), served.clone());
        thread::spawn(move || {
            for stream in listener.incoming().take(3) {
                let mut stream = stream.unwrap();
                read_call(&stream);
                // The node restarts, with a new cookie, on every call.
                let calls = count.fetch_add(1, Ordering::SeqCst) + 1;
                write_cookie(&path, &format!("__cookie__:{calls}"));
                write!(
                    stream,
                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .unwrap();
            }
        });
        let client = BitcoinClient::new(&url, &cookie, None).unwrap();
        assert!(matches!(
            client.call("getblockcount", json!([])),
            Err(BitcoinRpcError::Cookie)
        ));
        assert_eq!(served.load(Ordering::SeqCst), 2);
    }

    /// An answer counts only with a status Bitcoin Core answers RPCs with
    /// and the id of its own request.
    #[test]
    fn an_answer_needs_an_rpc_status_and_the_request_s_id() {
        let (url, node) = scripted(vec![
            ("200 OK", json!({"result": 5, "error": null, "id": "ID"})),
            (
                "500 Internal Server Error",
                json!({"result": null, "error": {"code": -5, "message": "No such block"}, "id": "ID"}),
            ),
            (
                "503 Service Unavailable",
                json!({"result": 5, "error": null, "id": "ID"}),
            ),
            ("200 OK", json!({"result": 5, "error": null, "id": 999})),
        ]);
        let client = client(&url);
        assert_eq!(client.call("getblockcount", json!([])).unwrap(), json!(5));
        assert!(matches!(
            client.call("getblockcount", json!([])),
            Err(BitcoinRpcError::Rpc { code: -5, .. })
        ));
        for _ in 0..2 {
            assert!(matches!(
                client.call("getblockcount", json!([])),
                Err(BitcoinRpcError::Response)
            ));
        }
        node.join().unwrap();
    }

    #[test]
    fn a_median_time_past_2_to_the_32_is_refused() {
        let info = |median: u64| {
            json!({"chain": "regtest", "blocks": 7, "mediantime": median,
                "bestblockhash": "ab".repeat(32)})
        };
        let syncing = json!({"chain": "signet", "blocks": 7, "mediantime": 1_765_300_000,
            "initialblockdownload": true});
        let (url, node) = scripted(vec![
            (
                "200 OK",
                json!({"result": info(1_765_300_000), "error": null, "id": "ID"}),
            ),
            (
                "200 OK",
                json!({"result": info(1 << 32), "error": null, "id": "ID"}),
            ),
            (
                "200 OK",
                json!({"result": syncing, "error": null, "id": "ID"}),
            ),
        ]);
        let client = client(&url);
        assert_eq!(
            client.chain_info().unwrap(),
            ChainInfo {
                chain: "regtest".to_owned(),
                blocks: 7,
                median_time: 1_765_300_000,
                best: Some("ab".repeat(32)),
                syncing: false,
            }
        );
        assert!(matches!(
            client.chain_info(),
            Err(BitcoinRpcError::Response)
        ));
        assert!(client.chain_info().unwrap().syncing);
        node.join().unwrap();
    }

    fn result(value: Value) -> Value {
        json!({"result": value, "error": null, "id": "ID"})
    }

    fn rpc_error(code: i64) -> (&'static str, Value) {
        (
            "500 Internal Server Error",
            json!({"result": null, "error": {"code": code, "message": "refused"}, "id": "ID"}),
        )
    }

    #[test]
    fn a_genesis_hash_is_32_bytes() {
        let ok = "200 OK";
        let (url, node) = scripted(vec![
            (ok, result(json!("ab".repeat(32)))),
            (ok, result(json!("ab".repeat(33)))),
            (ok, result(json!("ab".repeat(31)))),
        ]);
        let client = client(&url);
        assert_eq!(client.genesis_hash().unwrap(), [0xab; 32]);
        for _ in 0..2 {
            assert!(matches!(
                client.genesis_hash(),
                Err(BitcoinRpcError::Response)
            ));
        }
        assert_eq!(node.join().unwrap()[0]["params"], json!([0]));
    }

    /// Only the node's "no such transaction" or "no such block" reads as
    /// unknown; any other error stays an error.
    #[test]
    fn only_a_missing_transaction_or_block_reads_as_unknown() {
        let (url, node) = scripted(vec![
            rpc_error(NO_SUCH_TRANSACTION),
            rpc_error(-8),
            rpc_error(NO_SUCH_TRANSACTION),
            rpc_error(-8),
        ]);
        let client = client(&url);
        assert_eq!(client.transaction_place(&[1; 32]).unwrap(), None);
        assert!(matches!(
            client.transaction_place(&[1; 32]),
            Err(BitcoinRpcError::Rpc { code: -8, .. })
        ));
        assert_eq!(client.block_in_active_chain("00ab").unwrap(), None);
        assert!(matches!(
            client.block_in_active_chain("00ab"),
            Err(BitcoinRpcError::Rpc { code: -8, .. })
        ));
        node.join().unwrap();
    }

    /// A block is in the active chain with confirmations of 0 or more. One
    /// with -1 is out only if the active chain reaches its height with
    /// another block there: a chain that does not reach it cannot tell.
    #[test]
    fn a_block_is_out_only_when_another_holds_its_height() {
        let ok = "200 OK";
        let header = |confirmations: i64| {
            (
                ok,
                result(json!({"hash": "00ab", "height": 10, "confirmations": confirmations})),
            )
        };
        let count = |tip: u64| (ok, result(json!(tip)));
        let at_height = |hash: &str| (ok, result(json!(hash)));
        let (url, node) = scripted(vec![
            header(0),
            header(-1),
            count(9),
            header(-1),
            count(10),
            at_height("00ab"),
            header(-1),
            count(12),
            at_height("00cd"),
        ]);
        let client = client(&url);
        assert_eq!(client.block_in_active_chain("00ab").unwrap(), Some(true));
        assert_eq!(client.block_in_active_chain("00ab").unwrap(), None);
        assert_eq!(client.block_in_active_chain("00ab").unwrap(), Some(true));
        assert_eq!(client.block_in_active_chain("00ab").unwrap(), Some(false));
        let requests = node.join().unwrap();
        let methods: Vec<_> = requests.iter().map(|request| &request["method"]).collect();
        assert_eq!(
            methods,
            [
                "getblockheader",
                "getblockheader",
                "getblockcount",
                "getblockheader",
                "getblockcount",
                "getblockhash",
                "getblockheader",
                "getblockcount",
                "getblockhash"
            ]
        );
        assert_eq!(requests[5]["params"], json!([10]));
    }

    /// A node that already holds the transaction accepts it; any other
    /// refusal is an error.
    #[test]
    fn only_an_already_known_transaction_counts_as_sent() {
        let (url, node) = scripted(vec![rpc_error(ALREADY_KNOWN[0]), rpc_error(-26)]);
        let client = client(&url);
        client.send_raw(&[0xab], FeeLimit::Node).unwrap();
        assert!(matches!(
            client.send_raw(&[0xab], FeeLimit::Node),
            Err(BitcoinRpcError::Rpc { code: -26, .. })
        ));
        node.join().unwrap();
    }

    /// A package that fails as a whole still counts when each of its
    /// transactions has a result and each is accepted or already held.
    #[test]
    fn a_package_counts_only_when_each_transaction_is_accepted() {
        let package = |results: Value| {
            (
                "200 OK",
                result(json!({"package_msg": "transaction failed", "tx-results": results})),
            )
        };
        let (url, node) = scripted(vec![
            package(json!({
                "a": {"txid": "01", "error": "txn-already-known"},
                "b": {"txid": "02"}
            })),
            package(json!({
                "a": {"txid": "01", "error": "txn-already-in-mempool"},
                "b": {"txid": "02", "error": null}
            })),
            package(json!({"a": {"txid": "01"}})),
            package(json!({
                "a": {"txid": "01", "error": "txn-already-known"},
                "b": {"txid": "02", "error": "min relay fee not met"}
            })),
            package(json!(null)),
        ]);
        let client = client(&url);
        let submit = || client.submit_package(&[&[0xab], &[0xcd]]);
        submit().unwrap();
        submit().unwrap();
        for _ in 0..3 {
            assert!(matches!(
                submit(),
                Err(BitcoinRpcError::Rpc { code: 0, .. })
            ));
        }
        node.join().unwrap();
    }

    /// A transaction the wallet could not sign completely is refused.
    /// The methods that a scripted node was asked for, one after another.
    fn methods(requests: &[Value]) -> Vec<&str> {
        let names = requests.iter().map(|request| request["method"].as_str());
        names.map(Option::unwrap).collect()
    }

    fn code<T>(answer: Result<T, BitcoinRpcError>) -> Option<i64> {
        match answer {
            Err(BitcoinRpcError::Rpc { code, .. }) => Some(code),
            _ => None,
        }
    }

    /// A node that was started again has not loaded the wallet: it is loaded
    /// once, by the name that the user gave, and the call goes out again.
    #[test]
    fn a_wallet_that_the_node_has_not_loaded_is_loaded_once() {
        let there = || ("200 OK", result(json!({"name": "alice"})));
        let (url, node) = scripted(vec![
            rpc_error(WALLET_NOT_LOADED),
            there(),
            ("200 OK", result(json!("bcrt1p"))),
            // No such wallet.
            rpc_error(WALLET_NOT_LOADED),
            rpc_error(-4),
            // Gone again.
            rpc_error(WALLET_NOT_LOADED),
            there(),
            rpc_error(WALLET_NOT_LOADED),
            // Locked, which loading does not help.
            rpc_error(-13),
        ]);
        let client = client(&url);
        assert_eq!(client.change_address().unwrap(), "bcrt1p");
        for expected in [-4, WALLET_NOT_LOADED, -13] {
            assert_eq!(code(client.change_address()), Some(expected));
        }
        let requests = node.join().unwrap();
        let (ask, load) = ("getrawchangeaddress", "loadwallet");
        assert_eq!(
            methods(&requests),
            [ask, load, ask, ask, load, ask, load, ask, ask]
        );
        assert_eq!(requests[1]["params"], json!(["alice"]));
        assert_eq!(requests[0]["params"], requests[2]["params"]);
    }

    #[test]
    fn a_wallet_says_until_when_it_is_unlocked() {
        let info = |until: Value| ("200 OK", result(json!({"unlocked_until": until})));
        let (url, node) = scripted(vec![
            ("200 OK", result(json!({"walletname": "alice"}))),
            info(json!(0)),
            info(json!(1_765_300_000)),
            info(json!("soon")),
        ]);
        let client = client(&url);
        // One that is not encrypted never locks itself.
        assert_eq!(client.unlocked_until().unwrap(), None);
        assert_eq!(client.unlocked_until().unwrap(), Some(0));
        assert_eq!(client.unlocked_until().unwrap(), Some(1_765_300_000));
        assert!(matches!(
            client.unlocked_until(),
            Err(BitcoinRpcError::Response)
        ));
        node.join().unwrap();
    }

    /// The output's spender is looked for in the mempool alone. While a node
    /// builds its index of spent outputs, it has to be told so.
    #[test]
    fn a_child_is_found_while_the_index_of_spent_outputs_is_built() {
        let ok = "200 OK";
        let output = |more: Value| {
            let mut output = json!({"txid": txid_text(&[7; 32]), "vout": 0});
            output
                .as_object_mut()
                .unwrap()
                .extend(more.as_object().unwrap().clone());
            result(json!([output]))
        };
        let child = json!({"spendingtxid": txid_text(&[8; 32])});
        let mined = json!({"spendingtxid": txid_text(&[8; 32]), "blockhash": "ab".repeat(32)});
        let (url, node) = scripted(vec![
            (ok, output(json!({}))),
            (ok, output(child.clone())),
            (ok, output(mined)),
            rpc_error(-1),
            (ok, output(child)),
            rpc_error(-1),
            rpc_error(-8),
        ]);
        let client = client(&url);
        let spender = || client.mempool_spender(&[7; 32], 0);
        assert_eq!(spender().unwrap(), None);
        assert_eq!(spender().unwrap(), Some([8; 32]));
        // One in a block is not in the mempool.
        assert_eq!(spender().unwrap(), None);
        assert_eq!(spender().unwrap(), Some([8; 32]));
        assert_eq!(code(spender()), Some(-8));
        let requests = node.join().unwrap();
        for (request, alone) in requests.iter().zip([false, false, false, false, true]) {
            let expected = if alone {
                json!({"mempool_only": true})
            } else {
                Value::Null
            };
            assert_eq!(request["params"][1], expected);
        }
    }

    /// A transaction that spends outputs 0 and 5 of `[9; 32]`, unsigned.
    fn two_coins() -> String {
        use bitcoin::{
            Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
            absolute::LockTime, transaction::Version,
        };
        let input = |vout| TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([9; 32]), vout),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        };
        hex::encode(&bitcoin::consensus::serialize(&Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![input(0), input(5)],
            output: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new(),
            }],
        }))
    }

    /// The wallet chooses and signs, and locks nothing by itself.
    #[test]
    fn choosing_coins_locks_none() {
        let ok = |value: Value| ("200 OK", result(value));
        let funded = || ok(json!({"hex": two_coins(), "fee": 0.0001, "changepos": 1}));
        let signed = |complete: bool| ok(json!({"hex": two_coins(), "complete": complete}));
        let (url, node) = scripted(vec![
            ok(json!("00")),
            funded(),
            rpc_error(-13),
            ok(json!("00")),
            funded(),
            signed(true),
        ]);
        let client = client(&url);
        let fund = || client.fund_address("bcrt1qaddress", 1);
        assert_eq!(code(fund()), Some(-13));
        assert_eq!(fund().unwrap(), hex::decode(&two_coins()).unwrap());
        let requests = node.join().unwrap();
        let calls = [
            "createrawtransaction",
            "fundrawtransaction",
            "signrawtransactionwithwallet",
        ];
        assert_eq!(methods(&requests), calls.repeat(2));
        let options = json!({"changePosition": 1, "replaceable": false});
        assert_eq!(requests[1]["params"][1], options);
    }

    /// The wallet locks all coins of a funding at once, and frees each alone, until
    /// it has. If it refuses to lock them, none is freed: something else has locked
    /// one. While it says that one is not locked, a late call may still lock it, so
    /// it is freed again and again for ten minutes, or until another funding has
    /// locked it.
    #[test]
    fn coins_that_may_be_locked_are_freed_until_the_wallet_has() {
        let _world = crate::simulated::enter(1, std::rc::Rc::new(|host, _, _| panic!("{host}")));
        let ok = || ("200 OK", result(json!(true)));
        let lost = || ("502 Bad Gateway", json!(null));
        let coins = [0, 5].map(|vout| OutPoint::new(Txid::from_byte_array([9; 32]), vout));
        let txid = txid_text(&[9; 32]);
        let [first, second] = [0, 5].map(|vout| json!({"txid": txid, "vout": vout}));
        let lock = || json!([false, [first, second]]);
        let free = |coin: &Value| json!([true, [coin]]);
        // What the node is asked, and what it says.
        let (asked, says): (Vec<_>, Vec<_>) = [
            (lock(), ok()),
            (lock(), rpc_error(-8)),
            // Nobody knows whether these are locked.
            (lock(), lost()),
            (free(&first), lost()),
            (free(&first), lost()),
            (free(&first), rpc_error(-28)),
            (free(&first), ok()),
            (free(&second), rpc_error(-8)),
            // The call to lock it came late.
            (free(&second), ok()),
            // Another funding locks them, and then this fails too.
            (lock(), lost()),
            (free(&first), rpc_error(-8)),
            (free(&second), rpc_error(-8)),
            (lock(), ok()),
            (free(&first), rpc_error(-8)),
            (free(&second), rpc_error(-8)),
            (free(&first), rpc_error(-8)),
            (free(&second), rpc_error(-8)),
            (free(&first), rpc_error(-8)),
            (free(&second), rpc_error(-8)),
        ]
        .into_iter()
        .unzip();
        let (url, node) = scripted(says);
        let client = client(&url);
        let free = || client.free_coins();
        client.lock_coins(&coins).unwrap();
        assert_eq!(code(client.lock_coins(&coins)), Some(-8));
        free().unwrap();
        assert!(client.lock_coins(&coins).is_err());
        assert!(matches!(free(), Err(BitcoinRpcError::Response)));
        assert!(client.fund_address("bcrt1qaddress", 1).is_err());
        assert_eq!(code(free()), Some(-28));
        free().unwrap();
        free().unwrap();
        free().unwrap();
        assert!(client.lock_coins(&coins).is_err());
        free().unwrap();
        client.lock_coins(&coins).unwrap();
        free().unwrap();
        client.release_coins(&coins).unwrap();
        crate::simulated::advance(LATE_LOCK - Duration::from_millis(1));
        free().unwrap();
        crate::simulated::advance(Duration::from_millis(1));
        free().unwrap();
        free().unwrap();

        let requests = node.join().unwrap();
        let sent: Vec<_> = requests.iter().map(|call| call["params"].clone()).collect();
        assert_eq!(sent, asked);
    }

    /// The wallet lists what it was paid too, and what never came to anything.
    #[test]
    fn the_wallet_names_its_newest_payment_to_an_address() {
        let ok = |value: Value| ("200 OK", result(value));
        let id = |byte: u8| txid_text(&[byte; 32]);
        let entry = |byte: u8, confirmations: i64| {
            json!({"category": "send", "address": "bcrt1p", "txid": id(byte),
                "confirmations": confirmations, "abandoned": false})
        };
        let with = |byte: u8, key: &str, value: Value| {
            let mut entry = entry(byte, 0);
            entry[key] = value;
            entry
        };
        let (url, node) = scripted(vec![
            ok(json!([entry(1, 5), entry(2, 0), entry(3, -1)])),
            ok(json!([
                with(4, "category", json!("receive")),
                with(5, "address", json!("bcrt1q")),
                with(6, "abandoned", json!(true)),
                with(7, "confirmations", Value::Null),
            ])),
            ok(json!([with(8, "txid", json!("short"))])),
            ok(Value::Null),
        ]);
        let client = client(&url);
        let payment = || client.wallet_payment("bcrt1p");
        assert_eq!(payment().unwrap(), Some([2; 32]));
        assert_eq!(payment().unwrap(), None);
        for _ in 0..2 {
            assert!(matches!(payment(), Err(BitcoinRpcError::Response)));
        }
        let requests = node.join().unwrap();
        assert_eq!(requests[0]["params"], json!(["*", 1_000]));
    }

    /// What took the place of a transaction is named in up to three ways, and
    /// the wallet may not have all of it.
    #[test]
    fn the_wallet_names_what_took_a_transaction_s_place() {
        let ok = |value: Value| ("200 OK", result(value));
        let id = |byte: u8| txid_text(&[byte; 32]);
        let known = json!({"hex": "aa", "walletconflicts": [id(1), id(2)],
            "mempoolconflicts": [id(2), id(3)], "replaced_by_txid": id(1)});
        let (url, node) = scripted(vec![
            ok(known),
            ok(json!({"hex": "01"})),
            rpc_error(NO_SUCH_TRANSACTION),
            ok(json!({"hex": "03"})),
            ok(json!({"hex": "aa", "walletconflicts": []})),
            rpc_error(NO_SUCH_TRANSACTION),
            ok(json!({"hex": "aa", "replaced_by_txid": "short"})),
        ]);
        let client = client(&url);
        let replacements = || client.wallet_replacements(&[7; 32]);
        assert_eq!(
            replacements().unwrap(),
            [([1; 32], vec![1]), ([3; 32], vec![3])]
        );
        assert_eq!(replacements().unwrap(), []);
        assert_eq!(code(replacements()), Some(NO_SUCH_TRANSACTION));
        assert!(matches!(replacements(), Err(BitcoinRpcError::Response)));
        node.join().unwrap();
    }

    #[test]
    fn an_unspent_output_says_how_deep_it_is() {
        let ok = |value: Value| ("200 OK", result(value));
        let (url, node) = scripted(vec![
            ok(Value::Null),
            ok(json!({"confirmations": 3, "value": 0.001})),
            ok(json!({"value": 0.001})),
        ]);
        let client = client(&url);
        let depth = || client.unspent_depth(&[7; 32], 4);
        assert_eq!(depth().unwrap(), None);
        assert_eq!(depth().unwrap(), Some(3));
        assert!(matches!(depth(), Err(BitcoinRpcError::Response)));
        // A spend that waits in the mempool does not count.
        let requests = node.join().unwrap();
        assert_eq!(
            requests[0]["params"],
            json!([txid_text(&[7; 32]), 4, false])
        );
    }

    #[test]
    fn a_transaction_s_entry_in_the_mempool_is_read() {
        let entry = |entry: Value| ("200 OK", result(entry));
        let (url, node) = scripted(vec![
            entry(json!({"time": 1_765_300_000, "height": 7})),
            entry(json!({"height": 7})),
            entry(json!({"time": 1_765_300_000})),
            rpc_error(NO_SUCH_TRANSACTION),
        ]);
        let client = client(&url);
        let read = || client.mempool_entry(&[7; 32]);
        assert_eq!(read().unwrap(), (1_765_300_000, 7));
        for _ in 0..2 {
            assert!(matches!(read(), Err(BitcoinRpcError::Response)));
        }
        assert_eq!(code(read()), Some(NO_SUCH_TRANSACTION));
        node.join().unwrap();
    }

    #[test]
    fn a_header_names_its_time_and_the_block_before() {
        let before = "ab".repeat(32);
        let header = |header: Value| ("200 OK", result(header));
        let (url, node) = scripted(vec![
            header(json!({"time": 1_765_300_000, "previousblockhash": before})),
            header(json!({"time": 1_296_688_602})),
            header(json!({"previousblockhash": before})),
            header(json!({"time": 1_765_300_000, "previousblockhash": "ab"})),
        ]);
        let client = client(&url);
        let read = || client.header("cd");
        let expected = BlockHeader {
            hash: "cd".to_owned(),
            time: 1_765_300_000,
            previous: Some(before.clone()),
        };
        assert_eq!(read().unwrap(), expected);
        // The first block has none before it.
        assert_eq!(read().unwrap().previous, None);
        for _ in 0..2 {
            assert!(matches!(read(), Err(BitcoinRpcError::Response)));
        }
        node.join().unwrap();
    }

    #[test]
    fn only_a_complete_wallet_signature_is_taken() {
        let ok = |value: Value| ("200 OK", result(value));
        let signed = |complete: bool| ok(json!({"hex": two_coins(), "complete": complete}));
        let funded = || ok(json!({"hex": two_coins(), "fee": 0.0001, "changepos": 1}));
        let (url, node) = scripted(vec![
            ok(json!("00")),
            funded(),
            signed(true),
            ok(json!("00")),
            funded(),
            signed(false),
            signed(true),
            signed(false),
        ]);
        let client = client(&url);
        let bytes = hex::decode(&two_coins()).unwrap();
        assert_eq!(client.fund_address("bcrt1qaddress", 1).unwrap(), bytes);
        assert!(matches!(
            client.fund_address("bcrt1qaddress", 1),
            Err(BitcoinRpcError::Response)
        ));
        let spent = [([7; 32], 0, &[0x51][..], 1_000)];
        assert_eq!(client.sign_with_wallet(&[0xab], &spent).unwrap(), bytes);
        assert!(matches!(
            client.sign_with_wallet(&[0xab], &spent),
            Err(BitcoinRpcError::Response)
        ));
        node.join().unwrap();
    }

    /// bitcoind's cookie is `__cookie__:` and 64 hex digits; a file of more
    /// than 200 characters is no cookie.
    #[test]
    fn a_cookie_of_more_than_200_characters_is_refused() {
        let cookie = directory().join(".cookie");
        let url = "http://127.0.0.1:1";
        write_cookie(&cookie, &format!("__cookie__:{}", "a".repeat(189)));
        assert!(BitcoinClient::new(url, &cookie, None).is_ok());
        write_cookie(&cookie, &format!("__cookie__:{}", "a".repeat(190)));
        assert!(matches!(
            BitcoinClient::new(url, &cookie, None),
            Err(BitcoinRpcError::Cookie)
        ));
    }

    /// A block is read as the node serialized it and checked against its
    /// hash and transaction root. The hex of the largest block fits the
    /// answer limit; the decoded form of a full block did not.
    #[test]
    fn a_block_is_read_raw_and_checked() {
        use bitcoin::{
            Network, blockdata::constants::genesis_block, consensus::encode::serialize_hex,
        };

        assert!(2 * MAX_BLOCK_BYTES + 64 <= Limits::default().max_body);
        let block = genesis_block(Network::Regtest);
        let hash = block.block_hash().to_string();
        let mut changed = block.clone();
        changed.txdata[0].output[0].value += bitcoin::Amount::from_sat(1);
        let ok = "200 OK";
        let (url, node) = scripted(vec![
            (ok, result(json!(serialize_hex(&block)))),
            (ok, result(json!(serialize_hex(&block)))),
            (ok, result(json!(serialize_hex(&changed)))),
            (ok, result(json!(serialize_hex(&block).to_uppercase()))),
            (ok, result(json!(format!("{}00", serialize_hex(&block))))),
        ]);
        let client = client(&url);
        assert_eq!(client.block(&hash).unwrap(), block);
        // Another block's hash, a changed transaction, another spelling and
        // a trailing byte are each refused.
        let other = bitcoin::BlockHash::all_zeros().to_string();
        for wanted in [&other, &hash, &hash, &hash] {
            assert!(matches!(
                client.block(wanted),
                Err(BitcoinRpcError::Response)
            ));
        }
        let requests = node.join().unwrap();
        assert_eq!(requests[0]["method"], "getblock");
        assert_eq!(requests[0]["params"], json!([hash, 0]));
    }
}
