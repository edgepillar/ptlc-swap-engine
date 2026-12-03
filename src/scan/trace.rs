//! Content-addressed evidence for one complete bounded scan.

use std::{collections::VecDeque, io, path::Path};

use sha2::{Digest, Sha256};

use crate::{Hash, ReviewJournal, archive::PrivateDirectory};

use super::{Inspection, MAX_KNOWN_HASHES, MAX_REPLY_BYTES, MAX_REQUEST_BYTES, ObservationSource,
    POOL_PAGES, Receipt, ScanError, Search, VerifiedShortReceipt, Window, find_attempt, inspect_using};

const MAGIC: &[u8] = b"PTLC-NOM-SHORT-SCAN-v1\0";
const MAX_EXCHANGES: usize = MAX_KNOWN_HASHES + POOL_PAGES as usize + 1;
const MAX_BYTES: usize = MAGIC.len() + 32 + 1 + MAX_EXCHANGES * (8 + MAX_REQUEST_BYTES + MAX_REPLY_BYTES);

pub(super) struct CapturedExchange {
    pub(super) request: Vec<u8>,
    pub(super) reply: Vec<u8>,
}

/// Private storage for completed scans, including those with no matching witness.
pub struct ScanArchive(PrivateDirectory);

#[derive(Debug)]
pub struct RecordedScan {
    pub digest: Hash,
    pub queries: usize,
    pub inspection: Inspection,
}

fn scope(journal: &ReviewJournal<'_>, window: &Window<'_>) -> Result<Hash, ScanError> {
    if window.known_hashes.len() > MAX_KNOWN_HASHES {
        return Err(ScanError::Window);
    }
    let mut hash = Sha256::new();
    hash.update(b"Zenon/PTLC/NoM/short-scan-scope/v1\0");
    hash.update(journal.journal().terms.binding_digest());
    hash.update(window.source_id);
    hash.update(window.first_request_id.to_be_bytes());
    hash.update(window.sender);
    hash.update(window.first_account_height.to_be_bytes());
    hash.update([window.known_hashes.len() as u8]);
    for selected in window.known_hashes {
        hash.update(selected);
    }
    Ok(hash.finalize().into())
}

fn encode(scope: &Hash, exchanges: &[CapturedExchange]) -> Vec<u8> {
    let mut raw = Vec::from(MAGIC);
    raw.extend(scope);
    raw.push(exchanges.len() as u8);
    for exchange in exchanges {
        raw.extend((exchange.request.len() as u32).to_be_bytes());
        raw.extend((exchange.reply.len() as u32).to_be_bytes());
        raw.extend(&exchange.request);
        raw.extend(&exchange.reply);
    }
    raw
}

type Exchange<'a> = (&'a [u8], &'a [u8]);

fn decode<'a>(raw: &'a [u8], scope: &Hash) -> Result<VecDeque<Exchange<'a>>, ScanError> {
    let rest = raw.strip_prefix(MAGIC).and_then(|rest| rest.strip_prefix(scope.as_slice())).ok_or(ScanError::Transcript)?;
    let (&count, mut rest) = rest.split_first().ok_or(ScanError::Transcript)?;
    if count == 0 || usize::from(count) > MAX_EXCHANGES {
        return Err(ScanError::Transcript);
    }
    let mut exchanges = VecDeque::with_capacity(count.into());
    for _ in 0..count {
        let (lengths, payload) = rest.split_at_checked(8).ok_or(ScanError::Transcript)?;
        let request_len = u32::from_be_bytes(lengths[..4].try_into().map_err(|_| ScanError::Transcript)?) as usize;
        let reply_len = u32::from_be_bytes(lengths[4..].try_into().map_err(|_| ScanError::Transcript)?) as usize;
        if request_len == 0 || request_len > MAX_REQUEST_BYTES || reply_len == 0 || reply_len > MAX_REPLY_BYTES {
            return Err(ScanError::Transcript);
        }
        let (request, payload) = payload.split_at_checked(request_len).ok_or(ScanError::Transcript)?;
        let (reply, remaining) = payload.split_at_checked(reply_len).ok_or(ScanError::Transcript)?;
        exchanges.push_back((request, reply));
        rest = remaining;
    }
    if !rest.is_empty() {
        return Err(ScanError::Transcript);
    }
    Ok(exchanges)
}

struct Replay<'a> {
    source_id: Hash,
    exchanges: VecDeque<Exchange<'a>>,
    mismatched: bool,
}

impl ObservationSource for Replay<'_> {
    fn source_id(&self) -> Hash {
        self.source_id
    }

    fn read(&mut self, exact_request: &[u8], limit: usize) -> io::Result<Vec<u8>> {
        if let Some((request, reply)) = self.exchanges.pop_front() {
            if request == exact_request && reply.len() <= limit {
                return Ok(reply.to_vec());
            }
        }
        self.mismatched = true;
        Err(io::Error::new(io::ErrorKind::InvalidData, "scan transcript request mismatch"))
    }

    fn retain_match(&mut self, _: &Receipt, _: &[u8], _: &[u8]) -> io::Result<()> {
        // The matched exchange was read from the verified retained transcript.
        Ok(())
    }
}

impl ScanArchive {
    pub fn open(directory: &Path) -> io::Result<Self> {
        PrivateDirectory::open(directory).map(Self)
    }

    /// Complete a bounded scan and retain all exact exchanges before returning its result.
    pub fn record<S: ObservationSource>(&self, journal: &ReviewJournal<'_>, source: &mut S, window: Window<'_>)
        -> Result<RecordedScan, ScanError>
    {
        let scope = scope(journal, &window)?;
        let mut exchanges = Vec::new();
        let inspection = inspect_using(journal, source, window, Some(&mut exchanges))?;
        let raw = encode(&scope, &exchanges);
        let digest = Sha256::digest(&raw).into();
        let path = self.0.digest_path(&digest, "nscan");
        self.0.retain(&path, &raw, MAX_BYTES).map_err(ScanError::Retention)?;
        Ok(RecordedScan { digest, queries: exchanges.len(), inspection })
    }

    /// Re-run the same bounds over the exact retained replies without connecting to a source.
    pub fn verify(&self, journal: &ReviewJournal<'_>, window: Window<'_>, digest: &Hash)
        -> Result<RecordedScan, ScanError>
    {
        journal.status().map_err(ScanError::Journal)?;
        let checked = self.replay(journal, window, digest)?;
        Ok(RecordedScan { digest: *digest, queries: checked.queries, inspection: checked.inspection() })
    }

    /// Replay the complete transcript and review the independently selected witness receipt.
    pub fn verify_witness(&self, journal: &ReviewJournal<'_>, window: Window<'_>, transcript: &Hash, receipt: &Hash)
        -> Result<VerifiedShortReceipt, ScanError>
    {
        let status = journal.status().map_err(ScanError::Journal)?;
        let matched = self.replay(journal, window, transcript)?.matched.ok_or(ScanError::TranscriptReceipt)?;
        if &matched.receipt.digest() != receipt {
            return Err(ScanError::TranscriptReceipt);
        }
        Ok(matched.review(journal, status))
    }

    fn replay(&self, journal: &ReviewJournal<'_>, window: Window<'_>, digest: &Hash) -> Result<Search, ScanError>
    {
        let scope = scope(journal, &window)?;
        let path = self.0.digest_path(digest, "nscan");
        let file = self.0.open_read(&path).map_err(ScanError::Retention)?;
        let raw = self.0.read_file(&path, &file, MAX_BYTES).map_err(ScanError::Retention)?;
        if &<Hash>::from(Sha256::digest(&raw)) != digest {
            return Err(ScanError::Transcript);
        }
        let exchanges = decode(&raw, &scope)?;
        let mut source = Replay { source_id: window.source_id, exchanges, mismatched: false };
        let checked = find_attempt(journal.journal(), &mut source, window, None);
        if source.mismatched {
            return Err(ScanError::Transcript);
        }
        let checked = checked?;
        if !source.exchanges.is_empty() {
            return Err(ScanError::Transcript);
        }
        Ok(checked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PreparedTerms, RecoveryJournal, scan::{Query, scan_addresses}, tests::{directory, fixtures}};
    use serde_json::json;

    #[test]
    fn replay_refuses_missing_and_unconsumed_exchange_frames() {
        let fixtures = fixtures();
        let terms = PreparedTerms::new(&fixtures.terms).unwrap();
        let journal_path = directory();
        drop(RecoveryJournal::create(&journal_path, &terms).unwrap());
        let journal = RecoveryJournal::open_for_review(&journal_path, &terms).unwrap();
        let window = || {
            let mut sender = [2; 20];
            sender[0] = 0;
            Window { source_id: [1; 32], first_request_id: 41, known_hashes: &[], sender, first_account_height: 2 }
        };
        let (sender, _) = scan_addresses(&window()).unwrap();
        let empty = |id| serde_json::to_vec(&json!({"jsonrpc":"2.0","id":id,
            "result":{"list":[],"count":0,"more":false}})).unwrap();
        let exchanges = [
            CapturedExchange { request: Query::Pool { sender: &sender, page: 0 }.request(41), reply: empty(41) },
            CapturedExchange { request: Query::Account { sender: &sender, height: 2 }.request(42), reply: empty(42) },
            CapturedExchange { request: Query::Account { sender: &sender, height: 2 }.request(43), reply: empty(43) },
        ];
        let archive = ScanArchive::open(&directory()).unwrap();
        let binding = scope(&journal, &window()).unwrap();
        for count in [1, 3] {
            let raw = encode(&binding, &exchanges[..count]);
            let digest = Sha256::digest(&raw).into();
            let path = archive.0.digest_path(&digest, "nscan");
            archive.0.retain(&path, &raw, MAX_BYTES).unwrap();
            assert!(matches!(archive.verify(&journal, window(), &digest), Err(ScanError::Transcript)));
            assert_eq!(std::fs::read(path).unwrap(), raw);
        }
    }
}
