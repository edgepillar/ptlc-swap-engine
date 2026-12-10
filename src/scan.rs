//! Bounded read-only scan for an observed NoM unlock send.

use std::io;

use ptlc_crypto_core::nom_unlock::PTLC_CONTRACT;
use serde::Deserialize;
use serde_json::{json, value::RawValue};
use sha2::{Digest, Sha256};

use crate::{
    Error, Hash, RecoveryJournal, ReviewJournal, RpcObservation, ShortEvidence, Signature, Status,
    archive::ExchangeArchive, rpc, view::AccountHeader,
};

pub mod progress;
pub mod trace;

const MAX_KNOWN_HASHES: usize = 8;
const POOL_PAGE_SIZE: u64 = 16;
const POOL_PAGES: u64 = 4;
const HISTORY_SIZE: u64 = 64;
pub const MAX_REQUEST_BYTES: usize = 4096;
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
    Transcript,
    IncompleteTranscript,
    ScanAttemptExists,
    TranscriptReceipt,
    Retention(io::Error),
    Journal(Error),
}

#[derive(Debug)]
#[allow(
    clippy::large_enum_variant,
    reason = "Phase 1 code, frozen: the change would alter its public API"
)]
pub enum Outcome {
    Recovered {
        signature: Signature,
        receipt: Receipt,
    },
    AlreadyRecorded(Status),
    NoWitnessInReplies {
        queries: usize,
        skipped_objects: usize,
        pool_limit_reached: bool,
    },
}

#[derive(Debug)]
pub enum Inspection {
    Matched(Receipt),
    NoWitnessInReplies {
        queries: usize,
        skipped_objects: usize,
        pool_limit_reached: bool,
    },
}

/// The retained short witness rechecked against the selected scan and terms.
#[derive(Debug)]
pub struct VerifiedShortReceipt {
    pub receipt: Receipt,
    pub block: AccountHeader,
    pub journal_status: Status,
    pub journal_match: ShortJournalMatch,
}

/// How the verified RPC receipt relates to the short charge in the reviewed journal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShortJournalMatch {
    Unrecorded,
    ExactCharge,
    DifferentCharge,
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
                json!([hash
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()]),
            ),
            Self::Pool { sender, page } => (
                "ledger.getUnconfirmedBlocksByAddress",
                json!([sender, page, POOL_PAGE_SIZE]),
            ),
            Self::Account { sender, height } => (
                "ledger.getAccountBlocksByHeight",
                json!([sender, height, HISTORY_SIZE]),
            ),
        };
        json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
            .to_string()
            .into_bytes()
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
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "RPC request exceeds the size limit",
        ));
    }
    let request: ReadRequest = rpc::decode_object(bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsupported ledger read request",
        )
    })?;
    let expected = match request.method {
        ReadMethod::Hash => 1,
        ReadMethod::Pool | ReadMethod::Account => 3,
        ReadMethod::Frontier => 0,
        ReadMethod::Momentums => 2,
    };
    if request.jsonrpc != "2.0" || request.id == 0 || request.params.len() != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid ledger read envelope",
        ));
    }
    Ok(request)
}

pub(crate) fn validate_read(bytes: &[u8]) -> io::Result<()> {
    read_request(bytes).map(|_| ())
}

pub(crate) fn check_momentum_page_request(
    bytes: &[u8],
    id: u64,
    start: u64,
    count: u64,
) -> Result<(), ScanError> {
    let request = read_request(bytes).map_err(|_| ScanError::ReplyBinding)?;
    if request.id != id || !matches!(request.method, ReadMethod::Momentums) {
        return Err(ScanError::ReplyBinding);
    }
    for (value, expected) in request.params.iter().zip([start, count]) {
        if serde_json::from_str::<u64>(value.get()).ok() != Some(expected) {
            return Err(ScanError::ReplyBinding);
        }
    }
    Ok(())
}

pub(crate) fn checked_by_hash_result(
    request: &[u8],
    reply: &[u8],
    selected: Hash,
) -> Result<Box<RawValue>, ScanError> {
    let request = read_request(request).map_err(|_| ScanError::ReplyBinding)?;
    if !matches!(request.method, ReadMethod::Hash) {
        return Err(ScanError::ReplyBinding);
    }
    let hash: String =
        serde_json::from_str(request.params[0].get()).map_err(|_| ScanError::ReplyBinding)?;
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
        let captures: Option<Vec<Box<RawValue>>> =
            serde_json::from_str(self.list.get()).map_err(|_| ScanError::ReplyShape)?;
        Ok(captures.unwrap_or_default())
    }
}

pub(crate) fn contains_capture(receipt: &Receipt, request: &[u8], body: &[u8]) -> io::Result<()> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "retained RPC receipt does not match the exchange",
        )
    };
    let request = read_request(request).map_err(|_| invalid())?;
    let reply: Reply = rpc::decode_object(body).map_err(|_| invalid())?;
    if reply.jsonrpc != "2.0" || reply.id != request.id {
        return Err(invalid());
    }
    let candidates = match request.method {
        ReadMethod::Hash => {
            let hash: String =
                serde_json::from_str(request.params[0].get()).map_err(|_| invalid())?;
            if rpc::as_hex::<32>(&hash).map_err(|_| invalid())? != receipt.block_hash {
                return Err(invalid());
            }
            vec![reply.result]
        }
        ReadMethod::Pool | ReadMethod::Account => {
            let list: BlockList =
                rpc::decode_object(reply.result.get().as_bytes()).map_err(|_| invalid())?;
            list.captures().map_err(|_| invalid())?
        }
        ReadMethod::Frontier | ReadMethod::Momentums => return Err(invalid()),
    };
    for candidate in candidates {
        let capture = candidate.get().as_bytes();
        if capture.len() <= rpc::MAX_CAPTURE_BYTES
            && <Hash>::from(Sha256::digest(capture)) == receipt.capture_digest
        {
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

struct Scan<'a, 't, 'trace, S> {
    verifier: ReplyVerifier<'a, 't>,
    source: &'a mut S,
    next_id: u64,
    queries: usize,
    skipped: usize,
    trace: Option<TraceSink<'trace>>,
}

type TraceSink<'a> = &'a mut dyn FnMut(trace::CapturedExchange) -> io::Result<()>;

struct Match {
    capture: Box<RawValue>,
    receipt: Receipt,
    block: AccountHeader,
}

impl Match {
    fn review(self, journal: &ReviewJournal<'_>) -> Result<VerifiedShortReceipt, ScanError> {
        let journal_status = journal.status().map_err(ScanError::Journal)?;
        let journal_match = match journal.journal().state.short.as_ref() {
            None => ShortJournalMatch::Unrecorded,
            Some((
                charge,
                ShortEvidence::Rpc {
                    block_json,
                    capture_digest,
                    block_hash,
                },
            )) if charge == &self.receipt.digest()
                && capture_digest == &self.receipt.capture_digest
                && block_hash == &self.receipt.block_hash
                && block_json.as_slice() == self.capture.get().as_bytes() =>
            {
                ShortJournalMatch::ExactCharge
            }
            Some(_) => ShortJournalMatch::DifferentCharge,
        };
        Ok(VerifiedShortReceipt {
            receipt: self.receipt,
            block: self.block,
            journal_status,
            journal_match,
        })
    }
}

struct ReplyVerifier<'a, 't> {
    journal: &'a RecoveryJournal<'t>,
    source_id: Hash,
    contract: String,
}

struct CheckedReply {
    matched: Option<Match>,
    count: u64,
    skipped: usize,
}

struct Search {
    matched: Option<Match>,
    queries: usize,
    skipped_objects: usize,
    pool_limit_reached: bool,
}

impl Search {
    fn inspection(&self) -> Inspection {
        match &self.matched {
            Some(matched) => Inspection::Matched(matched.receipt),
            None => Inspection::NoWitnessInReplies {
                queries: self.queries,
                skipped_objects: self.skipped_objects,
                pool_limit_reached: self.pool_limit_reached,
            },
        }
    }
}

impl ReplyVerifier<'_, '_> {
    fn check(
        &self,
        query: Query<'_>,
        id: u64,
        request: &[u8],
        reply: &[u8],
    ) -> Result<CheckedReply, ScanError> {
        let result = checked_result(reply, id)?;
        let (captures, count) = match query {
            Query::Hash(_) if result.get() == "null" => {
                return Ok(CheckedReply {
                    matched: None,
                    count: 0,
                    skipped: 0,
                });
            }
            Query::Hash(_) => (vec![result], 1),
            Query::Pool { page, .. } => {
                let list: BlockList = rpc::decode_object(result.get().as_bytes())
                    .map_err(|_| ScanError::ReplyShape)?;
                let expected = list
                    .count
                    .saturating_sub(page * POOL_PAGE_SIZE)
                    .min(POOL_PAGE_SIZE);
                let captures = list.captures()?;
                if captures.len() as u64 != expected || list.more {
                    return Err(ScanError::ReplyBinding);
                }
                (captures, list.count)
            }
            Query::Account { height, .. } => {
                let list: BlockList = rpc::decode_object(result.get().as_bytes())
                    .map_err(|_| ScanError::ReplyShape)?;
                let available = list.count.saturating_sub(height - 1);
                let captures = list.captures()?;
                if list.more || captures.len() as u64 != available.min(HISTORY_SIZE) {
                    return Err(ScanError::ReplyBinding);
                }
                (captures, list.count)
            }
        };

        let request_digest = Sha256::digest(request).into();
        let reply_digest = Sha256::digest(reply).into();
        let mut skipped = 0;
        let mut matched = None;
        for (position, raw) in captures.into_iter().enumerate() {
            let capture = raw.get().as_bytes();
            let hint: BlockHint = rpc::decode_object(capture).map_err(|_| ScanError::ReplyShape)?;
            let block_hash = rpc::as_hex(&hint.hash).map_err(|_| ScanError::ReplyShape)?;
            let bound = match &query {
                Query::Hash(expected) => expected == &block_hash,
                Query::Pool { sender, .. } => *sender == hint.address,
                Query::Account { sender, height } => {
                    *sender == hint.address && hint.height == *height + position as u64
                }
            };
            if !bound {
                return Err(ScanError::ReplyBinding);
            }
            if matched.is_some() || hint.to_address != self.contract {
                continue;
            }
            let receipt = Receipt {
                source_id: self.source_id,
                request_digest,
                reply_digest,
                capture_digest: Sha256::digest(capture).into(),
                block_hash,
            };
            let block = rpc::with_verified(capture, &receipt.capture_digest, &block_hash, |send| {
                self.journal
                    .recovery
                    .check_short_send(send)
                    .map_err(Error::Recovery)?;
                let (address, height) = send.account_position();
                Ok(AccountHeader {
                    address,
                    height,
                    hash: *send.block_hash(),
                })
            });
            let Ok(block) = block else {
                skipped += 1;
                continue;
            };
            matched = Some(Match {
                capture: raw,
                receipt,
                block,
            });
        }
        Ok(CheckedReply {
            matched,
            count,
            skipped,
        })
    }
}

impl<S: ObservationSource> Scan<'_, '_, '_, S> {
    fn query(&mut self, query: Query<'_>) -> Result<(Option<Match>, u64), ScanError> {
        if self.source.source_id() != self.verifier.source_id {
            return Err(ScanError::SourceMismatch);
        }
        let id = self.next_id;
        self.next_id += 1;
        self.queries += 1;
        let request = query.request(id);
        let reply = self
            .source
            .read(&request, MAX_REPLY_BYTES)
            .map_err(ScanError::Read)?;
        if self.source.source_id() != self.verifier.source_id {
            return Err(ScanError::SourceMismatch);
        }
        let checked = self.verifier.check(query, id, &request, &reply);
        let checked = if let Some(trace) = &mut self.trace {
            if reply.len() <= MAX_REPLY_BYTES {
                trace(trace::CapturedExchange { request, reply }).map_err(ScanError::Retention)?;
            }
            checked?
        } else {
            let checked = checked?;
            if let Some(ref matched) = checked.matched {
                self.source
                    .retain_match(&matched.receipt, &request, &reply)
                    .map_err(ScanError::Retention)?;
            }
            checked
        };
        self.skipped += checked.skipped;
        Ok((checked.matched, checked.count))
    }

    fn search(
        &mut self,
        window: Window<'_>,
        sender: &str,
    ) -> Result<(Option<Match>, bool), ScanError> {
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
        let (matched, _) = self.query(Query::Account {
            sender,
            height: window.first_account_height,
        })?;
        Ok((matched, pool_limit_reached))
    }
}

fn scan_addresses(window: &Window<'_>) -> Result<(String, String), ScanError> {
    if window.first_request_id == 0
        || window.first_request_id > u64::MAX - MAX_KNOWN_HASHES as u64 - POOL_PAGES - 1
        || window.first_account_height == 0
        || window.first_account_height > u64::MAX - HISTORY_SIZE
        || window.known_hashes.len() > MAX_KNOWN_HASHES
        || window.known_hashes.contains(&[0; 32])
        || window.sender[0] != 0
        || window.sender == [0; 20]
        || window.source_id == [0; 32]
    {
        return Err(ScanError::Window);
    }
    let hrp = bech32::Hrp::parse("z").map_err(|_| ScanError::Window)?;
    let sender =
        bech32::encode::<bech32::Bech32>(hrp, &window.sender).map_err(|_| ScanError::Window)?;
    let contract =
        bech32::encode::<bech32::Bech32>(hrp, &PTLC_CONTRACT).map_err(|_| ScanError::Window)?;
    Ok((sender, contract))
}

fn find_attempt<S: ObservationSource>(
    journal: &RecoveryJournal<'_>,
    source: &mut S,
    window: Window<'_>,
    trace: Option<TraceSink<'_>>,
) -> Result<Search, ScanError> {
    let (sender, contract) = scan_addresses(&window)?;
    if source.source_id() != window.source_id {
        return Err(ScanError::SourceMismatch);
    }
    let verifier = ReplyVerifier {
        journal,
        source_id: window.source_id,
        contract,
    };
    let mut scan = Scan {
        verifier,
        source,
        next_id: window.first_request_id,
        queries: 0,
        skipped: 0,
        trace,
    };
    let (matched, pool_limit_reached) = scan.search(window, &sender)?;
    journal.log.check().map_err(ScanError::Journal)?;
    Ok(Search {
        matched,
        queries: scan.queries,
        skipped_objects: scan.skipped,
        pool_limit_reached,
    })
}

fn retained_query<'a>(
    request: &[u8],
    window: &Window<'_>,
    sender: &'a str,
) -> Result<(Query<'a>, u64), ScanError> {
    let parsed = read_request(request).map_err(|_| ScanError::ReplyBinding)?;
    let offset = parsed
        .id
        .checked_sub(window.first_request_id)
        .ok_or(ScanError::ReplyBinding)?;
    let known = window.known_hashes.len() as u64;
    let query = match parsed.method {
        ReadMethod::Hash if offset < known => Query::Hash(window.known_hashes[offset as usize]),
        ReadMethod::Pool if (known..known + POOL_PAGES).contains(&offset) => Query::Pool {
            sender,
            page: offset - known,
        },
        ReadMethod::Account if (known + 1..=known + POOL_PAGES).contains(&offset) => {
            Query::Account {
                sender,
                height: window.first_account_height,
            }
        }
        _ => return Err(ScanError::ReplyBinding),
    };
    if query.request(parsed.id) != request {
        return Err(ScanError::ReplyBinding);
    }
    Ok((query, parsed.id))
}

/// Recheck one retained exchange and compare it with the journal's selected short charge.
pub fn verify_short_receipt(
    journal: &ReviewJournal<'_>,
    archive: &ExchangeArchive,
    window: Window<'_>,
    digest: &Hash,
) -> Result<VerifiedShortReceipt, ScanError> {
    journal.status().map_err(ScanError::Journal)?;
    let (sender, contract) = scan_addresses(&window)?;
    let retained = archive.load(digest).map_err(ScanError::Retention)?;
    if retained.receipt.source_id != window.source_id {
        return Err(ScanError::SourceMismatch);
    }
    let (query, id) = retained_query(&retained.request, &window, &sender)?;
    let verifier = ReplyVerifier {
        journal: journal.journal(),
        source_id: window.source_id,
        contract,
    };
    let checked = verifier.check(query, id, &retained.request, &retained.reply)?;
    let matched = checked.matched.ok_or(ScanError::ReplyBinding)?;
    if matched.receipt != retained.receipt {
        return Err(ScanError::ReplyBinding);
    }
    matched.review(journal)
}

/// Verify and retain a short witness from a bounded scan under a shared read-only journal lock.
/// This path checks the public completion and returns its receipt.
pub fn inspect_attempts<S: ObservationSource>(
    journal: &ReviewJournal<'_>,
    source: &mut S,
    window: Window<'_>,
) -> Result<Inspection, ScanError> {
    inspect_using(journal, source, window, None)
}

fn inspect_using<S: ObservationSource>(
    journal: &ReviewJournal<'_>,
    source: &mut S,
    window: Window<'_>,
    trace: Option<TraceSink<'_>>,
) -> Result<Inspection, ScanError> {
    journal.status().map_err(ScanError::Journal)?;
    Ok(find_attempt(journal.journal(), source, window, trace)?.inspection())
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
    let Search {
        matched,
        queries,
        skipped_objects,
        pool_limit_reached,
    } = find_attempt(journal, source, window, None)?;
    let Some(Match {
        capture, receipt, ..
    }) = matched
    else {
        return Ok(Outcome::NoWitnessInReplies {
            queries,
            skipped_objects,
            pool_limit_reached,
        });
    };
    let signature = journal
        .recover_from_rpc(RpcObservation {
            block_json: capture.get().as_bytes(),
            capture_digest: receipt.capture_digest,
            block_hash: receipt.block_hash,
            receipt_digest: receipt.digest(),
        })
        .map_err(ScanError::Journal)?;
    Ok(Outcome::Recovered { signature, receipt })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_pool_and_account_requests_require_exact_window_positions() {
        let sender = "synthetic";
        let window = Window {
            source_id: [1; 32],
            first_request_id: 100,
            known_hashes: &[[2; 32]],
            sender: [0; 20],
            first_account_height: 9,
        };
        let pool = Query::Pool { sender, page: 3 }.request(104);
        assert!(matches!(
            retained_query(&pool, &window, sender),
            Ok((Query::Pool { page: 3, .. }, 104))
        ));
        let wrong_page = Query::Pool { sender, page: 2 }.request(104);
        assert!(matches!(
            retained_query(&wrong_page, &window, sender),
            Err(ScanError::ReplyBinding)
        ));
        let wrong_pool_sender = Query::Pool {
            sender: "other",
            page: 3,
        }
        .request(104);
        assert!(matches!(
            retained_query(&wrong_pool_sender, &window, sender),
            Err(ScanError::ReplyBinding)
        ));
        let account = Query::Account { sender, height: 9 }.request(105);
        assert!(matches!(
            retained_query(&account, &window, sender),
            Ok((Query::Account { height: 9, .. }, 105))
        ));
        let wrong_height = Query::Account { sender, height: 10 }.request(105);
        assert!(matches!(
            retained_query(&wrong_height, &window, sender),
            Err(ScanError::ReplyBinding)
        ));
        let outside = Query::Account { sender, height: 9 }.request(106);
        assert!(matches!(
            retained_query(&outside, &window, sender),
            Err(ScanError::ReplyBinding)
        ));
    }
}
