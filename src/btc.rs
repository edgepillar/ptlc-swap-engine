//! A Bitcoin Core JSON-RPC client for the v1b runtime.
//!
//! It authenticates with the node's cookie file and uses the standard
//! library HTTP client, so it reaches a local `bitcoind` only. Transaction
//! identifiers cross this API in internal byte order, as `Txid` stores them.

use std::{
    fs::{self, File},
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use bitcoin::{Txid, hashes::Hash as _};
use serde_json::{Value, json};

use crate::{
    http::{self, Endpoint, HttpError, Limits},
    nom::Hash,
    session::wire::hex,
};

/// The oldest Bitcoin Core release a runtime accepts, as `getnetworkinfo`
/// numbers it: 28.0, the first whose `submitpackage` takes `maxfeerate`.
pub const MIN_VERSION: u64 = 280_000;

/// What bounds the fee of a transaction the engine broadcasts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FeeLimit {
    /// The RPC's built-in fee-rate ceiling (`maxfeerate`), 0.1 BTC/kvB when
    /// the call names none. Alice's funding keeps it, since her wallet chose
    /// its fee, and so does a child sent alone, whose fee the engine chose:
    /// it is a backstop against a bump gone wrong.
    Node,
    /// No fee-rate ceiling. A claim or refund pays the fee both parties
    /// signed, which Bob's `fee_sat_at_most` bounds. The ceiling would
    /// refuse such a spend for good, because nothing can lower its fee: a
    /// claim of 161 vB paying more than 1,610,000 sat would never go out,
    /// and Alice would refund after `L`. A fee below the relay floor is
    /// still refused, as before.
    Engine,
}

/// Bitcoin Core's error code for an unknown transaction.
const NO_SUCH_TRANSACTION: i64 = -5;
/// The code for a transaction the node already holds in a block. One it
/// holds in its mempool is accepted again without an error; -26 is a
/// refusal of any kind, such as a fee below the relay floor.
const ALREADY_KNOWN: [i64; 1] = [-27];

#[derive(Debug)]
pub enum BitcoinRpcError {
    Http(HttpError),
    /// The cookie file is missing, not private, or malformed, or the node
    /// refuses the cookie it holds.
    Cookie,
    /// The answer is not a well-formed JSON-RPC response.
    Response,
    Rpc {
        code: i64,
        message: String,
    },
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
    pub median_time: u32,
}

pub struct BitcoinClient {
    endpoint: Endpoint,
    wallet: Option<Endpoint>,
    cookie_file: PathBuf,
    /// The `Authorization` header from the cookie last read. A node writes a
    /// new cookie each time it starts.
    authorization: Mutex<String>,
    limits: Limits,
    next_id: AtomicU64,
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
    pub fn new(
        url: &str,
        cookie_file: &Path,
        wallet: Option<&str>,
    ) -> Result<Self, BitcoinRpcError> {
        let authorization = read_cookie(cookie_file)?;
        let base = url.trim_end_matches('/');
        let wallet = wallet
            .map(|name| {
                if !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
                {
                    return Err(BitcoinRpcError::Response);
                }
                Endpoint::parse(&format!("{base}/wallet/{name}")).map_err(BitcoinRpcError::from)
            })
            .transpose()?;
        Ok(Self {
            endpoint: Endpoint::parse(url)?,
            wallet,
            cookie_file: cookie_file.to_owned(),
            authorization: Mutex::new(authorization),
            limits: Limits::default(),
            next_id: AtomicU64::new(1),
        })
    }

    /// Trust only the node certificate with this SHA-256 digest, for node
    /// and wallet calls alike. Only an `https://` URL takes a pin, and it
    /// needs one.
    pub fn with_pin(mut self, sha256: [u8; 32]) -> Result<Self, BitcoinRpcError> {
        self.endpoint = self.endpoint.pinned(sha256)?;
        self.wallet = self
            .wallet
            .map(|wallet| wallet.pinned(sha256))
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
            let authorization = self
                .authorization
                .lock()
                .map_err(|_| BitcoinRpcError::Response)?
                .clone();
            let response = http::post_json(
                endpoint,
                &[("Authorization", authorization.as_str())],
                &body,
                &self.limits,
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

    /// Call any method of the configured wallet.
    pub fn wallet_call(&self, method: &str, params: Value) -> Result<Value, BitcoinRpcError> {
        let endpoint = self.wallet.as_ref().ok_or(BitcoinRpcError::Response)?;
        self.call_at(endpoint, method, params)
    }

    /// Whether the node keeps a synced transaction index. Without one,
    /// `getrawtransaction` cannot find a confirmed transaction outside the
    /// mempool, so a confirmed claim or refund would read as unknown.
    /// The node's release, as `getnetworkinfo` numbers it: 320100 for
    /// 32.1.0.
    pub fn version(&self) -> Result<u64, BitcoinRpcError> {
        self.call("getnetworkinfo", json!([]))?["version"]
            .as_u64()
            .ok_or(BitcoinRpcError::Response)
    }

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
        })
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
                let block = transaction["blockhash"].as_str().map(str::to_owned);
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
    /// carry a parent the node refuses on its own, for instance one below
    /// the relay floor. The call succeeds even when the package does not,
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
    /// `address` as its first output, with change after it.
    pub fn fund_address(&self, address: &str, amount_sat: u64) -> Result<Vec<u8>, BitcoinRpcError> {
        let outputs = json!([{ address: btc_text(amount_sat) }]);
        let raw = self.wallet_call("createrawtransaction", json!([[], outputs]))?;
        let funded = self.wallet_call(
            "fundrawtransaction",
            json!([raw, {"changePosition": 1, "lockUnspents": true}]),
        )?;
        let signed = self.wallet_call("signrawtransactionwithwallet", json!([funded["hex"]]))?;
        if signed["complete"] != json!(true) {
            return Err(BitcoinRpcError::Response);
        }
        hex::decode(signed["hex"].as_str().ok_or(BitcoinRpcError::Response)?)
            .ok_or(BitcoinRpcError::Response)
    }

    /// The hash of the best block, as Bitcoin Core prints it.
    pub fn best_block_hash(&self) -> Result<String, BitcoinRpcError> {
        self.call("getbestblockhash", json!([]))?
            .as_str()
            .map(str::to_owned)
            .ok_or(BitcoinRpcError::Response)
    }

    /// A block with its transactions decoded (`getblock` verbosity 2).
    pub fn block(&self, hash: &str) -> Result<Value, BitcoinRpcError> {
        self.call("getblock", json!([hash, 2]))
    }

    /// The node's feerate estimate for confirmation within `blocks`, in
    /// sat/vB. `None` while the node has too little data, as on regtest.
    pub fn fee_estimate(&self, blocks: u16) -> Result<Option<u64>, BitcoinRpcError> {
        let answer = self.call("estimatesmartfee", json!([blocks, "conservative"]))?;
        Ok(answer["feerate"]
            .as_f64()
            .and_then(crate::runtime::bump::sat_per_vbyte))
    }

    /// The mempool transaction that spends the output, if any.
    pub fn mempool_spender(&self, txid: &Hash, vout: u32) -> Result<Option<Hash>, BitcoinRpcError> {
        let spends = self.call(
            "gettxspendingprevout",
            json!([[{"txid": txid_text(txid), "vout": vout}]]),
        )?;
        let Some(spender) = spends[0]["spendingtxid"].as_str() else {
            return Ok(None);
        };
        let txid: Txid = spender.parse().map_err(|_| BitcoinRpcError::Response)?;
        Ok(Some(txid.to_byte_array()))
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
        net::TcpListener,
        os::unix::fs::OpenOptionsExt,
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
        assert_eq!(place(json!({"txid": "01"})), Some((0, None)));
        assert_eq!(
            place(json!({"txid": "01", "blockhash": "00ab", "confirmations": 3})),
            Some((3, Some("00ab".to_owned())))
        );
        assert_eq!(
            place(json!({"txid": "01", "blockhash": "00ab", "confirmations": 0})),
            None
        );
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
}
