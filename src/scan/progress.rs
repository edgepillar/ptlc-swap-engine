//! Durable short scan evidence with a caller-selected attempt identifier.

use std::{
    collections::VecDeque,
    io::{self, Write},
    path::PathBuf,
};

use sha2::{Digest, Sha256};

use super::{
    MAX_REPLY_BYTES, MAX_REQUEST_BYTES, ObservationSource, ScanError, Search, VerifiedShortReceipt,
    Window, inspect_using,
    trace::{
        CapturedExchange, Exchange, MAX_EXCHANGES, RecordError, RecordedScan, ScanArchive,
        decode_exchange, encode_exchange, replay_exchanges, scope,
    },
};
use crate::{Hash, ReviewJournal, archive::PrivateDirectory, log::LockedFile};

const MAGIC: &[u8] = b"PTLC-NOM-SHORT-SCAN-ATTEMPT-v1\0";
const HEADER: usize = MAGIC.len() + 64;
const MAX_FRAME: usize = 1 + 8 + MAX_REQUEST_BYTES + MAX_REPLY_BYTES;
const MAX_BYTES: usize = HEADER + MAX_EXCHANGES * (4 + MAX_FRAME + 32) + 37;
const RESPONSE: u8 = 1;
const COMPLETE: u8 = 2;
const INCOMPLETE: u8 = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttemptState {
    Unsealed,
    TornTail,
    Complete,
    Incomplete,
}

#[derive(Debug)]
pub struct AttemptProgress {
    pub state: AttemptState,
    pub responses: usize,
    pub transcript: Option<Hash>,
}

fn header(binding: &Hash, attempt: &Hash) -> Result<Vec<u8>, ScanError> {
    if *attempt == [0; 32] {
        return Err(ScanError::Transcript);
    }
    let mut raw = Vec::from(MAGIC);
    raw.extend(binding);
    raw.extend(attempt);
    Ok(raw)
}

fn link(previous: &Hash, length: &[u8; 4], body: &[u8]) -> Hash {
    let mut hash = Sha256::new();
    hash.update(b"Zenon/PTLC/NoM/short-scan-attempt-frame/v1\0");
    hash.update(previous);
    hash.update(length);
    hash.update(body);
    hash.finalize().into()
}

struct AttemptWriter<'a> {
    directory: &'a PrivateDirectory,
    path: PathBuf,
    file: LockedFile,
    tail: Hash,
    digest: Sha256,
    responses: usize,
}

impl<'a> AttemptWriter<'a> {
    fn create(
        directory: &'a PrivateDirectory,
        path: PathBuf,
        header: &[u8],
    ) -> Result<Self, ScanError> {
        let mut file = directory
            .open_file(&path, true)
            .map_err(|error| match error.kind() {
                io::ErrorKind::AlreadyExists => ScanError::ScanAttemptExists,
                _ => ScanError::Retention(error),
            })?;
        file.write_all(header)
            .and_then(|_| file.sync_all())
            .and_then(|_| directory.sync())
            .map_err(ScanError::Retention)?;
        directory
            .check_file(&path, &file)
            .map_err(ScanError::Retention)?;
        let digest = Sha256::new_with_prefix(header);
        let tail = digest.clone().finalize().into();
        Ok(Self {
            directory,
            path,
            file,
            tail,
            digest,
            responses: 0,
        })
    }

    fn append(&mut self, body: &[u8]) -> io::Result<()> {
        self.directory.check_file(&self.path, &self.file)?;
        let length = (body.len() as u32).to_be_bytes();
        let tail = link(&self.tail, &length, body);
        let mut frame = Vec::from(length);
        frame.extend(body);
        frame.extend(tail);
        self.file.write_all(&frame)?;
        self.file.sync_all()?;
        self.directory.check_file(&self.path, &self.file)?;
        self.tail = tail;
        self.digest.update(&frame);
        Ok(())
    }

    fn response(&mut self, exchange: CapturedExchange) -> io::Result<()> {
        if self.responses == MAX_EXCHANGES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "scan attempt response limit",
            ));
        }
        let mut body = vec![RESPONSE];
        encode_exchange(&mut body, &exchange);
        self.append(&body)?;
        self.responses += 1;
        Ok(())
    }

    fn seal(mut self, marker: u8) -> Result<Hash, ScanError> {
        self.append(&[marker]).map_err(ScanError::Retention)?;
        let raw = self
            .directory
            .read_file(&self.path, &self.file, MAX_BYTES)
            .map_err(ScanError::Retention)?;
        let expected: Hash = self.digest.finalize().into();
        if <Hash>::from(Sha256::digest(&raw)) != expected {
            return Err(ScanError::Retention(io::Error::new(
                io::ErrorKind::InvalidData,
                "scan attempt readback mismatch",
            )));
        }
        Ok(expected)
    }
}

struct Decoded<'a> {
    state: AttemptState,
    exchanges: VecDeque<Exchange<'a>>,
}

fn decode<'a>(raw: &'a [u8], header: &[u8]) -> Result<Decoded<'a>, ScanError> {
    let mut rest = raw.strip_prefix(header).ok_or(ScanError::Transcript)?;
    let mut tail = Sha256::digest(header).into();
    let mut exchanges = VecDeque::new();
    while !rest.is_empty() {
        let Some((length, payload)) = rest.split_at_checked(4) else {
            return Ok(Decoded {
                state: AttemptState::TornTail,
                exchanges,
            });
        };
        let length = crate::fixed(length).map_err(|_| ScanError::Transcript)?;
        let size = u32::from_be_bytes(length) as usize;
        if size == 0 || size > MAX_FRAME {
            return Err(ScanError::Transcript);
        }
        let Some((body, after_body)) = payload.split_at_checked(size) else {
            return Ok(Decoded {
                state: AttemptState::TornTail,
                exchanges,
            });
        };
        let Some((expected, remaining)) = after_body.split_at_checked(32) else {
            return Ok(Decoded {
                state: AttemptState::TornTail,
                exchanges,
            });
        };
        tail = link(&tail, &length, body);
        if expected != tail {
            return Err(ScanError::Transcript);
        }
        match body {
            [COMPLETE] if remaining.is_empty() && !exchanges.is_empty() => {
                return Ok(Decoded {
                    state: AttemptState::Complete,
                    exchanges,
                });
            }
            [INCOMPLETE] if remaining.is_empty() => {
                return Ok(Decoded {
                    state: AttemptState::Incomplete,
                    exchanges,
                });
            }
            [RESPONSE, payload @ ..] if exchanges.len() < MAX_EXCHANGES => {
                let (exchange, trailing) = decode_exchange(payload, false)?;
                if !trailing.is_empty() {
                    return Err(ScanError::Transcript);
                }
                exchanges.push_back(exchange);
            }
            _ => return Err(ScanError::Transcript),
        }
        rest = remaining;
    }
    Ok(Decoded {
        state: AttemptState::Unsealed,
        exchanges,
    })
}

impl ScanArchive {
    /// Record each bounded response before the next read and seal a completed attempt.
    pub fn record_attempt<S: ObservationSource>(
        &self,
        journal: &ReviewJournal<'_>,
        source: &mut S,
        window: Window<'_>,
        attempt: &Hash,
    ) -> Result<RecordedScan, RecordError> {
        journal
            .status()
            .map_err(|error| RecordError::Scan(ScanError::Journal(error)))?;
        super::scan_addresses(&window).map_err(RecordError::Scan)?;
        let binding = scope(journal, &window).map_err(RecordError::Scan)?;
        let header = header(&binding, attempt).map_err(RecordError::Scan)?;
        let path = self.0.digest_path(attempt, "nscan-attempt");
        let mut writer =
            AttemptWriter::create(&self.0, path, &header).map_err(RecordError::Scan)?;
        let inspected = inspect_using(
            journal,
            source,
            window,
            Some(&mut |exchange| writer.response(exchange)),
        );
        let responses = writer.responses;
        match inspected {
            Ok(inspection) => {
                let digest = writer.seal(COMPLETE).map_err(RecordError::Scan)?;
                Ok(RecordedScan {
                    digest,
                    queries: responses,
                    inspection,
                })
            }
            Err(error @ ScanError::Retention(_)) => Err(RecordError::Scan(error)),
            Err(cause) => {
                let digest = writer.seal(INCOMPLETE).map_err(RecordError::Scan)?;
                Err(RecordError::Incomplete {
                    digest,
                    responses,
                    cause,
                })
            }
        }
    }

    /// Check retained frames and expose their status without reconnecting.
    pub fn attempt_progress(
        &self,
        journal: &ReviewJournal<'_>,
        window: &Window<'_>,
        attempt: &Hash,
    ) -> Result<AttemptProgress, ScanError> {
        journal.status().map_err(ScanError::Journal)?;
        let raw = self.read_attempt(attempt)?;
        let decoded = decode(&raw, &header(&scope(journal, window)?, attempt)?)?;
        let transcript = matches!(
            decoded.state,
            AttemptState::Complete | AttemptState::Incomplete
        )
        .then(|| Sha256::digest(&raw).into());
        Ok(AttemptProgress {
            state: decoded.state,
            responses: decoded.exchanges.len(),
            transcript,
        })
    }

    /// Replay a completed durable attempt at the independently selected transcript digest.
    pub fn verify_attempt(
        &self,
        journal: &ReviewJournal<'_>,
        window: Window<'_>,
        attempt: &Hash,
        digest: &Hash,
    ) -> Result<RecordedScan, ScanError> {
        journal.status().map_err(ScanError::Journal)?;
        let checked = self.replay_attempt(journal, window, attempt, digest)?;
        Ok(RecordedScan {
            digest: *digest,
            queries: checked.queries,
            inspection: checked.inspection(),
        })
    }

    /// Check the selected witness receipt against a completed durable attempt.
    pub fn verify_attempt_witness(
        &self,
        journal: &ReviewJournal<'_>,
        window: Window<'_>,
        attempt: &Hash,
        transcript: &Hash,
        receipt: &Hash,
    ) -> Result<VerifiedShortReceipt, ScanError> {
        journal.status().map_err(ScanError::Journal)?;
        let matched = self
            .replay_attempt(journal, window, attempt, transcript)?
            .matched
            .ok_or(ScanError::TranscriptReceipt)?;
        if &matched.receipt.digest() != receipt {
            return Err(ScanError::TranscriptReceipt);
        }
        matched.review(journal)
    }

    fn read_attempt(&self, attempt: &Hash) -> Result<Vec<u8>, ScanError> {
        let path = self.0.digest_path(attempt, "nscan-attempt");
        let file = self.0.open_read(&path).map_err(ScanError::Retention)?;
        self.0
            .read_file(&path, &file, MAX_BYTES)
            .map_err(ScanError::Retention)
    }

    fn replay_attempt(
        &self,
        journal: &ReviewJournal<'_>,
        window: Window<'_>,
        attempt: &Hash,
        digest: &Hash,
    ) -> Result<Search, ScanError> {
        let raw = self.read_attempt(attempt)?;
        let decoded = decode(&raw, &header(&scope(journal, &window)?, attempt)?)?;
        if decoded.state != AttemptState::Complete {
            return Err(ScanError::IncompleteTranscript);
        }
        if &<Hash>::from(Sha256::digest(&raw)) != digest {
            return Err(ScanError::Transcript);
        }
        replay_exchanges(journal, window, decoded.exchanges)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        env, fs,
        io::{BufRead, BufReader},
        process::{Command, Stdio},
        thread,
    };

    use serde_json::json;

    use super::*;
    use crate::{
        PreparedTerms, RecoveryJournal,
        scan::Receipt,
        tests::{directory, fixtures},
    };

    const ATTEMPT: Hash = [7; 32];

    fn window() -> Window<'static> {
        let mut sender = [2; 20];
        sender[0] = 0;
        Window {
            source_id: [1; 32],
            first_request_id: 41,
            known_hashes: &[],
            sender,
            first_account_height: 2,
        }
    }

    struct EmptyHistory {
        reads: u64,
        stop: bool,
    }

    impl ObservationSource for EmptyHistory {
        fn source_id(&self) -> Hash {
            window().source_id
        }

        fn read(&mut self, _: &[u8], _: usize) -> io::Result<Vec<u8>> {
            if self.stop && self.reads == 1 {
                println!("second scan read");
                io::stdout().flush()?;
                loop {
                    thread::park();
                }
            }
            let id = window().first_request_id + self.reads;
            self.reads += 1;
            Ok(serde_json::to_vec(&json!({"jsonrpc":"2.0","id":id,
                "result":{"list":[],"count":0,"more":false}}))
            .unwrap())
        }

        fn retain_match(&mut self, _: &Receipt, _: &[u8], _: &[u8]) -> io::Result<()> {
            panic!("the empty history has no matching witness")
        }
    }

    #[test]
    fn attempt_child() {
        let Some(root) = env::var_os("PTLC_SCAN_ATTEMPT_TEST_ROOT").map(PathBuf::from) else {
            return;
        };
        let fixtures = fixtures();
        let terms = PreparedTerms::new(&fixtures.terms).unwrap();
        let journal = RecoveryJournal::open_for_review(&root, &terms).unwrap();
        let archive = ScanArchive::open(&root).unwrap();
        archive
            .record_attempt(
                &journal,
                &mut EmptyHistory {
                    reads: 0,
                    stop: true,
                },
                window(),
                &ATTEMPT,
            )
            .unwrap();
    }

    #[test]
    fn killed_scan_keeps_synced_responses_and_leaves_the_attempt_unsealed() {
        let root = directory();
        let fixtures = fixtures();
        let terms = PreparedTerms::new(&fixtures.terms).unwrap();
        drop(RecoveryJournal::create(&root, &terms).unwrap());
        let journal = RecoveryJournal::open_for_review(&root, &terms).unwrap();
        let archive = ScanArchive::open(&root).unwrap();
        let mut child = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "scan::progress::tests::attempt_child",
                "--nocapture",
            ])
            .env("PTLC_SCAN_ATTEMPT_TEST_ROOT", &root)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let started_next = BufReader::new(stdout)
            .lines()
            .any(|line| line.unwrap() == "second scan read");
        let held = archive.attempt_progress(&journal, &window(), &ATTEMPT);
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success());
        assert!(started_next);
        assert!(
            matches!(held, Err(ScanError::Retention(error)) if error.kind() == io::ErrorKind::WouldBlock)
        );

        let progress = archive
            .attempt_progress(&journal, &window(), &ATTEMPT)
            .unwrap();
        assert_eq!(progress.state, AttemptState::Unsealed);
        assert_eq!(progress.responses, 1);
        assert!(progress.transcript.is_none());
        let path = archive.0.digest_path(&ATTEMPT, "nscan-attempt");
        let raw = fs::read(&path).unwrap();
        let digest = Sha256::digest(&raw).into();
        assert!(matches!(
            archive.verify_attempt(&journal, window(), &ATTEMPT, &digest),
            Err(ScanError::IncompleteTranscript)
        ));
        assert!(matches!(
            archive.record_attempt(
                &journal,
                &mut EmptyHistory {
                    reads: 0,
                    stop: false
                },
                window(),
                &ATTEMPT
            ),
            Err(RecordError::Scan(ScanError::ScanAttemptExists))
        ));
        assert_eq!(fs::read(&path).unwrap(), raw);

        let torn = ScanArchive::open(&directory()).unwrap();
        let mut damaged = raw;
        damaged.extend([0, 0]);
        let torn_path = torn.0.digest_path(&ATTEMPT, "nscan-attempt");
        torn.0.retain(&torn_path, &damaged, MAX_BYTES).unwrap();
        let progress = torn
            .attempt_progress(&journal, &window(), &ATTEMPT)
            .unwrap();
        assert_eq!(progress.state, AttemptState::TornTail);
        assert_eq!(progress.responses, 1);
        assert!(progress.transcript.is_none());
        assert_eq!(fs::read(torn_path).unwrap(), damaged);
        assert_eq!(journal.status().unwrap(), crate::Status::Empty);
    }

    #[test]
    fn a_completed_attempt_has_a_digest_and_replays_every_response() {
        let root = directory();
        let fixtures = fixtures();
        let terms = PreparedTerms::new(&fixtures.terms).unwrap();
        drop(RecoveryJournal::create(&root, &terms).unwrap());
        let journal = RecoveryJournal::open_for_review(&root, &terms).unwrap();
        let archive = ScanArchive::open(&root).unwrap();
        let recorded = archive
            .record_attempt(
                &journal,
                &mut EmptyHistory {
                    reads: 0,
                    stop: false,
                },
                window(),
                &ATTEMPT,
            )
            .unwrap();
        let progress = archive
            .attempt_progress(&journal, &window(), &ATTEMPT)
            .unwrap();
        assert_eq!(progress.state, AttemptState::Complete);
        assert_eq!(progress.responses, 2);
        assert_eq!(progress.transcript, Some(recorded.digest));
        let verified = archive
            .verify_attempt(&journal, window(), &ATTEMPT, &recorded.digest)
            .unwrap();
        assert_eq!(verified.queries, 2);
        assert!(matches!(
            verified.inspection,
            crate::scan::Inspection::NoWitnessInReplies { queries: 2, .. }
        ));
        assert!(matches!(
            archive.verify_attempt(&journal, window(), &ATTEMPT, &[9; 32]),
            Err(ScanError::Transcript)
        ));
    }

    #[test]
    fn sealing_refuses_a_mismatch_in_the_synced_bytes() {
        let root = directory();
        let archive = ScanArchive::open(&root).unwrap();
        let path = archive.0.digest_path(&ATTEMPT, "nscan-attempt");
        let header = header(&[3; 32], &ATTEMPT).unwrap();
        let mut writer = AttemptWriter::create(&archive.0, path.clone(), &header).unwrap();
        writer
            .response(CapturedExchange {
                request: b"{}".to_vec(),
                reply: b"null".to_vec(),
            })
            .unwrap();
        let mut changed = fs::read(&path).unwrap();
        *changed.last_mut().unwrap() ^= 1;
        fs::write(&path, &changed).unwrap();

        assert!(
            matches!(writer.seal(COMPLETE), Err(ScanError::Retention(error))
            if error.kind() == io::ErrorKind::InvalidData)
        );
        let stored = fs::read(&path).unwrap();
        assert!(stored.starts_with(&changed));
        assert!(matches!(
            decode(&stored, &header),
            Err(ScanError::Transcript)
        ));
    }

    #[test]
    fn a_journal_change_during_scan_retains_replies_as_incomplete() {
        struct InterruptedJournal {
            history: EmptyHistory,
            log: PathBuf,
        }

        impl ObservationSource for InterruptedJournal {
            fn source_id(&self) -> Hash {
                self.history.source_id()
            }

            fn read(&mut self, request: &[u8], limit: usize) -> io::Result<Vec<u8>> {
                let response = self.history.read(request, limit)?;
                if self.history.reads == 2 {
                    let mut synthetic = fs::read(&self.log)?;
                    *synthetic.last_mut().unwrap() ^= 1;
                    fs::write(&self.log, synthetic)?;
                }
                Ok(response)
            }

            fn retain_match(
                &mut self,
                receipt: &Receipt,
                request: &[u8],
                reply: &[u8],
            ) -> io::Result<()> {
                self.history.retain_match(receipt, request, reply)
            }
        }

        let root = directory();
        let fixtures = fixtures();
        let terms = PreparedTerms::new(&fixtures.terms).unwrap();
        drop(RecoveryJournal::create(&root, &terms).unwrap());
        let journal_path = root.join("nom-recovery-v1.log");
        let original = fs::read(&journal_path).unwrap();
        let journal = RecoveryJournal::open_for_review(&root, &terms).unwrap();
        let archive = ScanArchive::open(&root).unwrap();
        let mut source = InterruptedJournal {
            history: EmptyHistory {
                reads: 0,
                stop: false,
            },
            log: journal_path.clone(),
        };
        let result = archive.record_attempt(&journal, &mut source, window(), &ATTEMPT);
        let Err(RecordError::Incomplete {
            digest,
            responses: 2,
            cause: ScanError::Journal(crate::Error::InvalidJournal),
        }) = result
        else {
            panic!("the observed replies must be retained as incomplete");
        };
        drop(journal);
        fs::write(journal_path, original).unwrap();
        let journal = RecoveryJournal::open_for_review(&root, &terms).unwrap();
        let progress = archive
            .attempt_progress(&journal, &window(), &ATTEMPT)
            .unwrap();
        assert_eq!(progress.state, AttemptState::Incomplete);
        assert_eq!(progress.responses, 2);
        assert_eq!(progress.transcript, Some(digest));
        assert!(matches!(
            archive.verify_attempt(&journal, window(), &ATTEMPT, &digest),
            Err(ScanError::IncompleteTranscript)
        ));
    }
}
