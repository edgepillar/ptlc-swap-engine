//! Bounded read-only scan for an observed NoM unlock send.

use std::io;

use ptlc_crypto_core::nom_unlock::PTLC_CONTRACT;
use serde::Deserialize;
use serde_json::{json, value::RawValue};
use sha2::{Digest, Sha256};

use crate::{Error, Hash, RecoveryJournal, ReviewJournal, RpcObservation, Signature, Status, rpc};

const MAX_KNOWN_HASHES: usize = 8;
const POOL_PAGE_SIZE: u64 = 16;
const POOL_PAGES: u64 = 4;
const HISTORY_SIZE: u64 = 64;
pub(crate) const MAX_REQUEST_BYTES: usize = 4096;
pub const MAX_REPLY_BYTES: usize = 512 * 1024;

/// An already authenticated, caller-selected observer.
/// The implementation enforces the read cap while receiving the response.
pub trait ObservationSource {
    fn source_id(&self) -> Hash;
    fn read(&mut self, exact_request: &[u8], reply_limit: usize) -> io::Result<Vec<u8>>;

    /// Durably retain the exact matched exchange before returning its receipt.
    fn retain_match(&mut self, receipt: &Receipt, request: &[u8], reply: &[u8]) -> io::Result<()>;
}

/// The known hashes and sender window selected for this bounded scan.
pub struct Window<'a> {
    pub source_id: Hash,
    pub first_request_id: u64,
    pub known_hashes: &'a [Hash],
    pub sender: [u8; 20],
    pub first_account_height: u64,
}

/// Local reference to a retained request, reply and exact selected object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    pub source_id: Hash,
    pub request_digest: Hash,
    pub reply_digest: Hash,
    pub capture_digest: Hash,
    pub block_hash: Hash,
}

impl Receipt {
    pub fn digest(&self) -> Hash {
        let mut hash = Sha256::new();
        hash.update(b"Zenon/PTLC/NoM/read-receipt/v1\0");
        hash.update(self.source_id);
        hash.update(self.request_digest);
        hash.update(self.reply_digest);
        hash.update(self.capture_digest);
        hash.update(self.block_hash);
        hash.finalize().into()
    }
}

#[derive(Debug)]
pub enum ScanError {
    Window,
    SourceMismatch,
    Read(io::Error),
    ReplySize,
    ReplyShape,
    ReplyBinding,
    Retention(io::Error),
    Journal(Error),
}

#[derive(Debug)]
pub enum Outcome {
    Recovered { signature: Signature, receipt: Receipt },
    AlreadyRecorded(Status),
    NoWitnessInReplies { queries: usize, skipped_objects: usize, pool_limit_reached: bool },
}

#[derive(Debug)]
pub enum Inspection {
    Matched(Receipt),
    NoWitnessInReplies { queries: usize, skipped_objects: usize, pool_limit_reached: bool },
}

enum Query<'a> {
    Hash(Hash),
    Pool { sender: &'a str, page: u64 },
    Account { sender: &'a str, height: u64 },
}

impl Query<'_> {
    fn request(&self, id: u64) -> Vec<u8> {
        let (method, params) = match self {
            Self::Hash(hash) => (
                "ledger.getAccountBlockByHash",
                json!([hash.iter().map(|byte| format!("{byte:02x}")).collect::<String>()]),
            ),
            Self::Pool { sender, page } => ("ledger.getUnconfirmedBlocksByAddress", json!([sender, page, POOL_PAGE_SIZE])),
            Self::Account { sender, height } => ("ledger.getAccountBlocksByHeight", json!([sender, height, HISTORY_SIZE])),
        };
        json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
            .to_string().into_bytes()
    }
}

pub(crate) fn account_by_hash_request(id: u64, hash: Hash) -> Vec<u8> {
    Query::Hash(hash).request(id)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    jsonrpc: String,
    id: u64,
    result: Box<RawValue>,
}

pub(crate) fn checked_result(bytes: &[u8], id: u64) -> Result<Box<RawValue>, ScanError> {
    if bytes.len() > MAX_REPLY_BYTES {
        return Err(ScanError::ReplySize);
    }
    let reply: Reply = rpc::decode_object(bytes).map_err(|_| ScanError::ReplyShape)?;
    if reply.jsonrpc != "2.0" || reply.id != id {
        return Err(ScanError::ReplyBinding);
    }
    Ok(reply.result)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadRequest {
    jsonrpc: String,
    id: u64,
    method: ReadMethod,
    params: Vec<Box<RawValue>>,
}

#[derive(Deserialize)]
enum ReadMethod {
    #[serde(rename = "ledger.getAccountBlockByHash")]
    Hash,
    #[serde(rename = "ledger.getUnconfirmedBlocksByAddress")]
    Pool,
    #[serde(rename = "ledger.getAccountBlocksByHeight")]
    Account,
    #[serde(rename = "ledger.getFrontierMomentum")]
    Frontier,
    #[serde(rename = "ledger.getMomentumsByHeight")]
    Momentums,
}

fn read_request(bytes: &[u8]) -> io::Result<ReadRequest> {
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "RPC request exceeds the size limit"));
    }
    let request: ReadRequest = rpc::decode_object(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "unsupported ledger read request"))?;
    let expected = match request.method {
        ReadMethod::Hash => 1,
        ReadMethod::Pool | ReadMethod::Account => 3,
        ReadMethod::Frontier => 0,
        ReadMethod::Momentums => 2,
    };
    if request.jsonrpc != "2.0" || request.id == 0 || request.params.len() != expected {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid ledger read envelope"));
    }
    Ok(request)
}

pub(crate) fn validate_read(bytes: &[u8]) -> io::Result<()> {
    read_request(bytes).map(|_| ())
}

pub(crate) fn checked_by_hash_result(request: &[u8], reply: &[u8], selected: Hash) -> Result<Box<RawValue>, ScanError> {
    let request = read_request(request).map_err(|_| ScanError::ReplyBinding)?;
    if !matches!(request.method, ReadMethod::Hash) {
        return Err(ScanError::ReplyBinding);
    }
    let hash: String = serde_json::from_str(request.params[0].get()).map_err(|_| ScanError::ReplyBinding)?;
    if rpc::as_hex::<32>(&hash).map_err(|_| ScanError::ReplyBinding)? != selected {
        return Err(ScanError::ReplyBinding);
    }
    checked_result(reply, request.id)
}

#[derive(Deserialize)]
struct BlockList {
    list: Box<RawValue>,
    count: u64,
    more: bool,
}

impl BlockList {
    fn captures(&self) -> Result<Vec<Box<RawValue>>, ScanError> {
        let captures: Option<Vec<Box<RawValue>>> = serde_json::from_str(self.list.get())
            .map_err(|_| ScanError::ReplyShape)?;
        Ok(captures.unwrap_or_default())
    }
}

pub(crate) fn contains_capture(receipt: &Receipt, request: &[u8], body: &[u8]) -> io::Result<()> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "retained RPC receipt does not match the exchange");
    let request = read_request(request).map_err(|_| invalid())?;
    let reply: Reply = rpc::decode_object(body).map_err(|_| invalid())?;
    if reply.jsonrpc != "2.0" || reply.id != request.id {
        return Err(invalid());
    }
    let candidates = match request.method {
        ReadMethod::Hash => {
            let hash: String = serde_json::from_str(request.params[0].get()).map_err(|_| invalid())?;
            if rpc::as_hex::<32>(&hash).map_err(|_| invalid())? != receipt.block_hash {
                return Err(invalid());
            }
            vec![reply.result]
        }
        ReadMethod::Pool | ReadMethod::Account => {
            let list: BlockList = rpc::decode_object(reply.result.get().as_bytes()).map_err(|_| invalid())?;
            list.captures().map_err(|_| invalid())?
        }
        ReadMethod::Frontier | ReadMethod::Momentums => return Err(invalid()),
    };
    for candidate in candidates {
        let capture = candidate.get().as_bytes();
        if capture.len() <= rpc::MAX_CAPTURE_BYTES && <Hash>::from(Sha256::digest(capture)) == receipt.capture_digest {
            let hint: BlockHint = rpc::decode_object(capture).map_err(|_| invalid())?;
            if rpc::as_hex::<32>(&hint.hash).map_err(|_| invalid())? == receipt.block_hash {
                return Ok(());
            }
        }
    }
    Err(invalid())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BlockHint {
    hash: String,
    address: String,
    height: u64,
    to_address: String,
}

struct Scan<'a, 't, S> {
    journal: &'a RecoveryJournal<'t>,
    source: &'a mut S,
    source_id: Hash,
    contract: String,
    next_id: u64,
    queries: usize,
    skipped: usize,
}

struct Match {
    capture: Box<RawValue>,
    receipt: Receipt,
}

struct Search {
    matched: Option<Match>,
    queries: usize,
    skipped_objects: usize,
    pool_limit_reached: bool,
}

impl<S: ObservationSource> Scan<'_, '_, S> {
    fn query(&mut self, query: Query<'_>) -> Result<(Option<Match>, u64), ScanError> {
        if self.source.source_id() != self.source_id {
            return Err(ScanError::SourceMismatch);
        }
        let id = self.next_id;
        self.next_id += 1;
        self.queries += 1;
        let request = query.request(id);
        let bytes = self.source.read(&request, MAX_REPLY_BYTES).map_err(ScanError::Read)?;
        if self.source.source_id() != self.source_id {
            return Err(ScanError::SourceMismatch);
        }
        let result = checked_result(&bytes, id)?;
        let (captures, count) = match query {
            Query::Hash(_) if result.get() == "null" => return Ok((None, 0)),
            Query::Hash(_) => (vec![result], 1),
            Query::Pool { page, .. } => {
                let list: BlockList = rpc::decode_object(result.get().as_bytes()).map_err(|_| ScanError::ReplyShape)?;
                let expected = list.count.saturating_sub(page * POOL_PAGE_SIZE).min(POOL_PAGE_SIZE);
                let captures = list.captures()?;
                if captures.len() as u64 != expected || list.more {
                    return Err(ScanError::ReplyBinding);
                }
                (captures, list.count)
            }
            Query::Account { height, .. } => {
                let list: BlockList = rpc::decode_object(result.get().as_bytes()).map_err(|_| ScanError::ReplyShape)?;
                let available = list.count.saturating_sub(height - 1);
                let captures = list.captures()?;
                if captures.len() as u64 > HISTORY_SIZE || captures.len() as u64 > available {
                    return Err(ScanError::ReplyBinding);
                }
                (captures, list.count)
            }
        };

        let request_digest = Sha256::digest(&request).into();
        let reply_digest = Sha256::digest(&bytes).into();
        let mut last_height = 0;
        for raw in captures {
            let capture = raw.get().as_bytes();
            let hint: BlockHint = rpc::decode_object(capture).map_err(|_| ScanError::ReplyShape)?;
            let block_hash = rpc::as_hex(&hint.hash).map_err(|_| ScanError::ReplyShape)?;
            let bound = match &query {
                Query::Hash(expected) => expected == &block_hash,
                Query::Pool { sender, .. } => *sender == hint.address,
                Query::Account { sender, height } => *sender == hint.address && hint.height >= *height
                    && hint.height < *height + HISTORY_SIZE && hint.height <= count && hint.height > last_height,
            };
            if !bound {
                return Err(ScanError::ReplyBinding);
            }
            last_height = hint.height;
            if hint.to_address != self.contract {
                continue;
            }
            let receipt = Receipt {
                source_id: self.source_id,
                request_digest,
                reply_digest,
                capture_digest: Sha256::digest(capture).into(),
                block_hash,
            };
            let matched = rpc::with_verified(capture, &receipt.capture_digest, &block_hash, |send| {
                self.journal.recovery.check_short_send(send).map_err(Error::Recovery)
            });
            if matched.is_err() {
                self.skipped += 1;
                continue;
            }
            self.source.retain_match(&receipt, &request, &bytes).map_err(ScanError::Retention)?;
            return Ok((Some(Match { capture: raw, receipt }), count));
        }
        Ok((None, count))
    }

    fn search(&mut self, window: Window<'_>, sender: &str) -> Result<(Option<Match>, bool), ScanError> {
        for hash in window.known_hashes {
            if let (Some(matched), _) = self.query(Query::Hash(*hash))? {
                return Ok((Some(matched), false));
            }
        }
        let mut pool_limit_reached = false;
        for page in 0..POOL_PAGES {
            let (matched, count) = self.query(Query::Pool { sender, page })?;
            if matched.is_some() {
                return Ok((matched, false));
            }
            pool_limit_reached = count > (page + 1) * POOL_PAGE_SIZE;
            if !pool_limit_reached {
                break;
            }
        }
        let (matched, _) = self.query(Query::Account { sender, height: window.first_account_height })?;
        Ok((matched, pool_limit_reached))
    }
}

fn find_attempt<S: ObservationSource>(
    journal: &RecoveryJournal<'_>,
    source: &mut S,
    window: Window<'_>,
) -> Result<Search, ScanError> {
    if window.first_request_id == 0 || window.first_request_id > u64::MAX - MAX_KNOWN_HASHES as u64 - POOL_PAGES - 1
        || window.first_account_height == 0 || window.first_account_height > u64::MAX - HISTORY_SIZE
        || window.known_hashes.len() > MAX_KNOWN_HASHES || window.known_hashes.contains(&[0; 32])
        || window.sender[0] != 0 || window.sender == [0; 20] || window.source_id == [0; 32]
    {
        return Err(ScanError::Window);
    }
    if source.source_id() != window.source_id {
        return Err(ScanError::SourceMismatch);
    }
    let hrp = bech32::Hrp::parse("z").map_err(|_| ScanError::Window)?;
    let sender = bech32::encode::<bech32::Bech32>(hrp, &window.sender).map_err(|_| ScanError::Window)?;
    let contract = bech32::encode::<bech32::Bech32>(hrp, &PTLC_CONTRACT).map_err(|_| ScanError::Window)?;
    let mut scan = Scan {
        journal, source, source_id: window.source_id, contract, next_id: window.first_request_id, queries: 0, skipped: 0,
    };
    let (matched, pool_limit_reached) = scan.search(window, &sender)?;
    Ok(Search { matched, queries: scan.queries, skipped_objects: scan.skipped, pool_limit_reached })
}

/// Verify and retain a short witness from a bounded scan under a shared read-only journal lock.
/// This path checks the public completion and returns its receipt.
pub fn inspect_attempts<S: ObservationSource>(
    journal: &ReviewJournal<'_>,
    source: &mut S,
    window: Window<'_>,
) -> Result<Inspection, ScanError> {
    journal.status().map_err(ScanError::Journal)?;
    let Search { matched, queries, skipped_objects, pool_limit_reached } = find_attempt(journal.journal(), source, window)?;
    Ok(match matched {
        Some(matched) => Inspection::Matched(matched.receipt),
        None => Inspection::NoWitnessInReplies { queries, skipped_objects, pool_limit_reached },
    })
}

/// Scan known block identifiers, the sender's pool, then one account history window.
/// Failed or empty reads make no statement about disclosure outside these replies.
pub fn scan_attempts<S: ObservationSource>(
    journal: &mut RecoveryJournal<'_>,
    source: &mut S,
    window: Window<'_>,
) -> Result<Outcome, ScanError> {
    let status = journal.status().map_err(ScanError::Journal)?;
    if status != Status::Empty {
        return Ok(Outcome::AlreadyRecorded(status));
    }
    let Search { matched, queries, skipped_objects, pool_limit_reached } = find_attempt(journal, source, window)?;
    let Some(Match { capture, receipt }) = matched else {
        return Ok(Outcome::NoWitnessInReplies { queries, skipped_objects, pool_limit_reached });
    };
    let signature = journal.recover_from_rpc(RpcObservation {
        block_json: capture.get().as_bytes(),
        capture_digest: receipt.capture_digest,
        block_hash: receipt.block_hash,
        receipt_digest: receipt.digest(),
    }).map_err(ScanError::Journal)?;
    Ok(Outcome::Recovered { signature, receipt })
}
