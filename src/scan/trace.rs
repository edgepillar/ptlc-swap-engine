//! Content-addressed evidence for one complete bounded scan.

use std::{collections::VecDeque, io, path::Path};

use sha2::{Digest, Sha256};

use crate::{Hash, ReviewJournal, archive::PrivateDirectory};

use super::{
    Inspection, MAX_KNOWN_HASHES, MAX_REPLY_BYTES, MAX_REQUEST_BYTES, ObservationSource,
    POOL_PAGES, Receipt, ScanError, Search, VerifiedShortReceipt, Window, find_attempt,
    inspect_using,
};

const MAGIC: &[u8] = b"PTLC-NOM-SHORT-SCAN-v1\0";
const INCOMPLETE_MAGIC: &[u8] = b"PTLC-NOM-INCOMPLETE-SHORT-SCAN-v1\0";
pub(super) const MAX_EXCHANGES: usize = MAX_KNOWN_HASHES + POOL_PAGES as usize + 1;
const MAX_BYTES: usize =
    INCOMPLETE_MAGIC.len() + 32 + 1 + MAX_EXCHANGES * (8 + MAX_REQUEST_BYTES + MAX_REPLY_BYTES);

pub(super) struct CapturedExchange {
    pub(super) request: Vec<u8>,
    pub(super) reply: Vec<u8>,
}

/// Private storage for completed scans, including those with no matching witness.
pub struct ScanArchive(pub(super) PrivateDirectory);

#[derive(Debug)]
pub struct RecordedScan {
    pub digest: Hash,
    pub queries: usize,
    pub inspection: Inspection,
}

#[derive(Debug)]
pub enum RecordError {
    Scan(ScanError),
    Incomplete {
        digest: Hash,
        responses: usize,
        cause: ScanError,
    },
}

pub(super) fn scope(journal: &ReviewJournal<'_>, window: &Window<'_>) -> Result<Hash, ScanError> {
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

fn encode(magic: &[u8], scope: &Hash, exchanges: &[CapturedExchange]) -> Vec<u8> {
    let mut raw = Vec::from(magic);
    raw.extend(scope);
    raw.push(exchanges.len() as u8);
    for exchange in exchanges {
        encode_exchange(&mut raw, exchange);
    }
    raw
}

pub(super) fn encode_exchange(raw: &mut Vec<u8>, exchange: &CapturedExchange) {
    raw.extend((exchange.request.len() as u32).to_be_bytes());
    raw.extend((exchange.reply.len() as u32).to_be_bytes());
    raw.extend(&exchange.request);
    raw.extend(&exchange.reply);
}

pub(super) type Exchange<'a> = (&'a [u8], &'a [u8]);

pub(super) fn decode_exchange(
    raw: &[u8],
    complete: bool,
) -> Result<(Exchange<'_>, &[u8]), ScanError> {
    let (lengths, payload) = raw.split_at_checked(8).ok_or(ScanError::Transcript)?;
    let request_len =
        u32::from_be_bytes(lengths[..4].try_into().map_err(|_| ScanError::Transcript)?) as usize;
    let reply_len =
        u32::from_be_bytes(lengths[4..].try_into().map_err(|_| ScanError::Transcript)?) as usize;
    if request_len == 0
        || request_len > MAX_REQUEST_BYTES
        || (complete && reply_len == 0)
        || reply_len > MAX_REPLY_BYTES
    {
        return Err(ScanError::Transcript);
    }
    let (request, payload) = payload
        .split_at_checked(request_len)
        .ok_or(ScanError::Transcript)?;
    let (reply, remaining) = payload
        .split_at_checked(reply_len)
        .ok_or(ScanError::Transcript)?;
    Ok(((request, reply), remaining))
}

fn decode<'a>(raw: &'a [u8], scope: &Hash) -> Result<VecDeque<Exchange<'a>>, ScanError> {
    let (complete, rest) = if let Some(rest) = raw.strip_prefix(INCOMPLETE_MAGIC) {
        (false, rest)
    } else {
        (true, raw.strip_prefix(MAGIC).ok_or(ScanError::Transcript)?)
    };
    let rest = rest
        .strip_prefix(scope.as_slice())
        .ok_or(ScanError::Transcript)?;
    let (&count, mut rest) = rest.split_first().ok_or(ScanError::Transcript)?;
    if count == 0 || usize::from(count) > MAX_EXCHANGES {
        return Err(ScanError::Transcript);
    }
    let mut exchanges = VecDeque::with_capacity(count.into());
    for _ in 0..count {
        let (exchange, remaining) = decode_exchange(rest, complete)?;
        exchanges.push_back(exchange);
        rest = remaining;
    }
    if !rest.is_empty() {
        return Err(ScanError::Transcript);
    }
    if !complete {
        return Err(ScanError::IncompleteTranscript);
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
        if let Some((request, reply)) = self.exchanges.pop_front()
            && request == exact_request
            && reply.len() <= limit
        {
            return Ok(reply.to_vec());
        }
        self.mismatched = true;
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "scan transcript request mismatch",
        ))
    }

    fn retain_match(&mut self, _: &Receipt, _: &[u8], _: &[u8]) -> io::Result<()> {
        // The matched exchange was read from the verified retained transcript.
        Ok(())
    }
}

pub(super) fn replay_exchanges(
    journal: &ReviewJournal<'_>,
    window: Window<'_>,
    exchanges: VecDeque<Exchange<'_>>,
) -> Result<Search, ScanError> {
    let mut source = Replay {
        source_id: window.source_id,
        exchanges,
        mismatched: false,
    };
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

impl ScanArchive {
    pub fn open(directory: &Path) -> io::Result<Self> {
        PrivateDirectory::open(directory).map(Self)
    }

    /// Retain the bounded exchanges before returning a completed or incomplete scan result.
    pub fn record<S: ObservationSource>(
        &self,
        journal: &ReviewJournal<'_>,
        source: &mut S,
        window: Window<'_>,
    ) -> Result<RecordedScan, RecordError> {
        let scope = scope(journal, &window).map_err(RecordError::Scan)?;
        let mut exchanges = Vec::new();
        let (magic, inspection) = match inspect_using(
            journal,
            source,
            window,
            Some(&mut |exchange| {
                exchanges.push(exchange);
                Ok(())
            }),
        ) {
            Ok(inspection) => (MAGIC, Ok(inspection)),
            Err(cause) if exchanges.is_empty() => return Err(RecordError::Scan(cause)),
            Err(cause) => (INCOMPLETE_MAGIC, Err(cause)),
        };
        let raw = encode(magic, &scope, &exchanges);
        let digest = Sha256::digest(&raw).into();
        let path = self.0.digest_path(&digest, "nscan");
        self.0
            .retain(&path, &raw, MAX_BYTES)
            .map_err(|error| RecordError::Scan(ScanError::Retention(error)))?;
        match inspection {
            Ok(inspection) => Ok(RecordedScan {
                digest,
                queries: exchanges.len(),
                inspection,
            }),
            Err(cause) => Err(RecordError::Incomplete {
                digest,
                responses: exchanges.len(),
                cause,
            }),
        }
    }

    /// Re-run the same bounds over the exact retained replies without connecting to a source.
    pub fn verify(
        &self,
        journal: &ReviewJournal<'_>,
        window: Window<'_>,
        digest: &Hash,
    ) -> Result<RecordedScan, ScanError> {
        journal.status().map_err(ScanError::Journal)?;
        let checked = self.replay(journal, window, digest)?;
        Ok(RecordedScan {
            digest: *digest,
            queries: checked.queries,
            inspection: checked.inspection(),
        })
    }

    /// Replay the complete transcript and review the independently selected witness receipt.
    pub fn verify_witness(
        &self,
        journal: &ReviewJournal<'_>,
        window: Window<'_>,
        transcript: &Hash,
        receipt: &Hash,
    ) -> Result<VerifiedShortReceipt, ScanError> {
        journal.status().map_err(ScanError::Journal)?;
        let matched = self
            .replay(journal, window, transcript)?
            .matched
            .ok_or(ScanError::TranscriptReceipt)?;
        if &matched.receipt.digest() != receipt {
            return Err(ScanError::TranscriptReceipt);
        }
        matched.review(journal)
    }

    fn replay(
        &self,
        journal: &ReviewJournal<'_>,
        window: Window<'_>,
        digest: &Hash,
    ) -> Result<Search, ScanError> {
        let scope = scope(journal, &window)?;
        let path = self.0.digest_path(digest, "nscan");
        let file = self.0.open_read(&path).map_err(ScanError::Retention)?;
        let raw = self
            .0
            .read_file(&path, &file, MAX_BYTES)
            .map_err(ScanError::Retention)?;
        if &<Hash>::from(Sha256::digest(&raw)) != digest {
            return Err(ScanError::Transcript);
        }
        let exchanges = decode(&raw, &scope)?;
        replay_exchanges(journal, window, exchanges)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        PreparedTerms, RecoveryJournal,
        scan::{Query, scan_addresses},
        tests::{directory, fixtures},
    };
    use serde_json::json;

    #[test]
    fn interrupted_recording_retains_a_bounded_prefix_and_refuses_completed_replay() {
        struct OneReply(Option<Vec<u8>>);

        impl ObservationSource for OneReply {
            fn source_id(&self) -> Hash {
                [1; 32]
            }

            fn read(&mut self, _: &[u8], _: usize) -> io::Result<Vec<u8>> {
                self.0
                    .take()
                    .ok_or_else(|| io::Error::other("synthetic transport stopped"))
            }

            fn retain_match(&mut self, _: &Receipt, _: &[u8], _: &[u8]) -> io::Result<()> {
                panic!("an empty reply has no matching witness")
            }
        }

        let fixtures = fixtures();
        let terms = PreparedTerms::new(&fixtures.terms).unwrap();
        let path = directory();
        drop(RecoveryJournal::create(&path, &terms).unwrap());
        let journal = RecoveryJournal::open_for_review(&path, &terms).unwrap();
        let window = || {
            let mut sender = [2; 20];
            sender[0] = 0;
            Window {
                source_id: [1; 32],
                first_request_id: 41,
                known_hashes: &[],
                sender,
                first_account_height: 2,
            }
        };
        let (sender, _) = scan_addresses(&window()).unwrap();
        let reply = serde_json::to_vec(&json!({"jsonrpc":"2.0","id":41,
            "result":{"list":[],"count":0,"more":false}}))
        .unwrap();
        let mut source = OneReply(Some(reply.clone()));
        let archive_path = directory();
        let archive = ScanArchive::open(&archive_path).unwrap();
        let recorded = archive.record(&journal, &mut source, window()).unwrap_err();
        let RecordError::Incomplete {
            digest,
            responses: 1,
            cause: ScanError::Read(_),
        } = recorded
        else {
            panic!("the first response should remain available after the transport error");
        };
        let captured = [CapturedExchange {
            request: Query::Pool {
                sender: &sender,
                page: 0,
            }
            .request(41),
            reply,
        }];
        let binding = scope(&journal, &window()).unwrap();
        let expected = encode(INCOMPLETE_MAGIC, &binding, &captured);
        let file = archive.0.digest_path(&digest, "nscan");
        assert_eq!(std::fs::read(&file).unwrap(), expected);
        assert!(matches!(
            archive.verify(&journal, window(), &digest),
            Err(ScanError::IncompleteTranscript)
        ));
        assert!(matches!(
            archive.verify_witness(&journal, window(), &digest, &[8; 32]),
            Err(ScanError::IncompleteTranscript)
        ));
        assert!(matches!(
            archive.record(&journal, &mut OneReply(None), window()),
            Err(RecordError::Scan(ScanError::Read(_)))
        ));
        assert_eq!(std::fs::read(&file).unwrap(), expected);
        assert_eq!(std::fs::read_dir(archive_path).unwrap().count(), 1);
    }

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
            Window {
                source_id: [1; 32],
                first_request_id: 41,
                known_hashes: &[],
                sender,
                first_account_height: 2,
            }
        };
        let (sender, _) = scan_addresses(&window()).unwrap();
        let empty = |id| {
            serde_json::to_vec(&json!({"jsonrpc":"2.0","id":id,
            "result":{"list":[],"count":0,"more":false}}))
            .unwrap()
        };
        let exchanges = [
            CapturedExchange {
                request: Query::Pool {
                    sender: &sender,
                    page: 0,
                }
                .request(41),
                reply: empty(41),
            },
            CapturedExchange {
                request: Query::Account {
                    sender: &sender,
                    height: 2,
                }
                .request(42),
                reply: empty(42),
            },
            CapturedExchange {
                request: Query::Account {
                    sender: &sender,
                    height: 2,
                }
                .request(43),
                reply: empty(43),
            },
        ];
        let archive = ScanArchive::open(&directory()).unwrap();
        let binding = scope(&journal, &window()).unwrap();
        for count in [1, 3] {
            let raw = encode(MAGIC, &binding, &exchanges[..count]);
            let digest = Sha256::digest(&raw).into();
            let path = archive.0.digest_path(&digest, "nscan");
            archive.0.retain(&path, &raw, MAX_BYTES).unwrap();
            assert!(matches!(
                archive.verify(&journal, window(), &digest),
                Err(ScanError::Transcript)
            ));
            assert_eq!(std::fs::read(path).unwrap(), raw);
        }
    }
}
