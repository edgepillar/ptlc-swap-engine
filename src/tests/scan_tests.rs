use std::collections::VecDeque;

use serde_json::json;

use super::*;
use crate::scan::{
    Inspection, MAX_REPLY_BYTES, ObservationSource, Outcome, Receipt, ScanError, ShortJournalMatch,
    Window, account_by_hash_request, inspect_attempts, scan_attempts, trace::ScanArchive,
    verify_short_receipt,
};

const SOURCE_ID: Hash = [3; 32];
const FIRST_ID: u64 = 100;

struct Exchange {
    method: &'static str,
    params: Value,
    body: Vec<u8>,
}

struct Source {
    directory: PathBuf,
    exchanges: VecDeque<Exchange>,
    calls: u64,
    retention_fails: bool,
    changes_source_after_read: bool,
}

impl Source {
    fn new(directory: &Path, exchanges: Vec<Exchange>) -> Self {
        Self {
            directory: directory.to_owned(),
            exchanges: exchanges.into(),
            calls: 0,
            retention_fails: false,
            changes_source_after_read: false,
        }
    }
}

impl ObservationSource for Source {
    fn source_id(&self) -> Hash {
        if self.changes_source_after_read && self.calls > 0 {
            [4; 32]
        } else {
            SOURCE_ID
        }
    }

    fn read(&mut self, request: &[u8], reply_limit: usize) -> io::Result<Vec<u8>> {
        assert_eq!(reply_limit, MAX_REPLY_BYTES);
        let request: Value = serde_json::from_slice(request).unwrap();
        let response = self.exchanges.pop_front().expect("unexpected RPC read");
        assert_eq!(
            request,
            json!({ "jsonrpc": "2.0", "id": FIRST_ID + self.calls,
            "method": response.method, "params": response.params })
        );
        self.calls += 1;
        Ok(response.body)
    }

    fn retain_match(&mut self, receipt: &Receipt, request: &[u8], reply: &[u8]) -> io::Result<()> {
        if self.retention_fails {
            return Err(io::Error::other("synthetic retention failure"));
        }
        assert_eq!(receipt.source_id, SOURCE_ID);
        let request_digest: Hash = Sha256::digest(request).into();
        let reply_digest: Hash = Sha256::digest(reply).into();
        assert_eq!(receipt.request_digest, request_digest);
        assert_eq!(receipt.reply_digest, reply_digest);
        for (name, bytes) in [
            ("matched-request.json", request),
            ("matched-reply.json", reply),
        ] {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(self.directory.join(name))?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        fs::File::open(&self.directory)?.sync_all()
    }
}

fn sender() -> String {
    serde_json::from_slice::<Value>(SHORT_RPC).unwrap()["address"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn plan(hashes: &[Hash]) -> Window<'_> {
    Window {
        source_id: SOURCE_ID,
        first_request_id: FIRST_ID,
        known_hashes: hashes,
        sender: bech32::decode(&sender()).unwrap().1.try_into().unwrap(),
        first_account_height: 2,
    }
}

fn envelope(id: u64, result: &str) -> Vec<u8> {
    format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{result}}}"#).into_bytes()
}

fn hash_query(id: u64, reply: &str) -> Exchange {
    let hash = serde_json::from_slice::<Value>(SHORT_RPC).unwrap()["hash"].clone();
    Exchange {
        method: "ledger.getAccountBlockByHash",
        params: json!([hash]),
        body: envelope(id, reply),
    }
}

fn pool(id: u64, page: u64, count: u64, blocks: &[&str]) -> Exchange {
    Exchange {
        method: "ledger.getUnconfirmedBlocksByAddress",
        params: json!([sender(), page, 16]),
        body: envelope(
            id,
            &format!(
                r#"{{"list":[{}],"count":{count},"more":false}}"#,
                blocks.join(",")
            ),
        ),
    }
}

fn account(id: u64, count: u64, blocks: &[&str]) -> Exchange {
    let mut exchange = pool(id, 0, count, blocks);
    exchange.method = "ledger.getAccountBlocksByHeight";
    exchange.params = json!([sender(), 2, 64]);
    exchange
}

pub(super) fn short_json() -> &'static str {
    std::str::from_utf8(SHORT_RPC).unwrap().trim()
}

fn unrelated() -> String {
    short_json().replace("z1qxemdeddedxptlcxxxxxxxxxxxxxxxxx6lqady", &sender())
}

#[test]
fn short_receipt_review_binds_the_exact_charge_without_advancing_recovery() {
    let fixtures = fixtures();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let path = directory();
    let archive = crate::archive::ExchangeArchive::open(&directory()).unwrap();
    let hashes = [fixtures.short.block_hash];
    let retain = |id| {
        let request = account_by_hash_request(id, hashes[0]);
        let reply = envelope(id, short_json());
        let receipt = Receipt {
            source_id: SOURCE_ID,
            block_hash: hashes[0],
            request_digest: Sha256::digest(&request).into(),
            reply_digest: Sha256::digest(&reply).into(),
            capture_digest: Sha256::digest(short_json()).into(),
        };
        archive.retain(&receipt, &request, &reply).unwrap();
        receipt
    };
    let selected = retain(FIRST_ID);
    let second = retain(FIRST_ID + 1);
    let check = |path: &Path, id, receipt: Receipt, status, relation| {
        let log_path = path.join("nom-recovery-v1.log");
        let before = fs::read(&log_path).unwrap();
        let journal = RecoveryJournal::open_for_review(path, &terms).unwrap();
        let mut window = plan(&hashes);
        window.first_request_id = id;
        let verified = verify_short_receipt(&journal, &archive, window, &receipt.digest()).unwrap();
        assert_eq!(verified.receipt, receipt);
        assert_eq!(verified.journal_status, status);
        assert_eq!(verified.journal_match, relation);
        assert_eq!(fs::read(log_path).unwrap(), before);
    };
    drop(RecoveryJournal::create(&path, &terms).unwrap());
    check(
        &path,
        FIRST_ID,
        selected,
        Status::Empty,
        ShortJournalMatch::Unrecorded,
    );

    let mut journal = RecoveryJournal::open(&path, &terms).unwrap();
    journal
        .append(Event::Charge(
            selected.digest(),
            ShortEvidence::Rpc {
                block_json: short_json().as_bytes().to_vec(),
                capture_digest: selected.capture_digest,
                block_hash: selected.block_hash,
            },
        ))
        .unwrap();
    drop(journal);
    check(
        &path,
        FIRST_ID,
        selected,
        Status::RecoveryOutcomeUnknown,
        ShortJournalMatch::ExactCharge,
    );
    check(
        &path,
        FIRST_ID + 1,
        second,
        Status::RecoveryOutcomeUnknown,
        ShortJournalMatch::DifferentCharge,
    );

    let mut journal = RecoveryJournal::open(&path, &terms).unwrap();
    journal
        .append(Event::Completion(fixtures.completion))
        .unwrap();
    drop(journal);
    check(
        &path,
        FIRST_ID,
        selected,
        Status::LongCompletionRetained,
        ShortJournalMatch::ExactCharge,
    );

    let alternate_path = directory();
    let mut journal = RecoveryJournal::create(&alternate_path, &terms).unwrap();
    let alternate =
        serde_json::to_vec_pretty(&serde_json::from_str::<Value>(short_json()).unwrap()).unwrap();
    assert_ne!(alternate.as_slice(), short_json().as_bytes());
    let alternate_digest = Sha256::digest(&alternate).into();
    journal
        .append(Event::Charge(
            selected.digest(),
            ShortEvidence::Rpc {
                block_json: alternate,
                capture_digest: alternate_digest,
                block_hash: selected.block_hash,
            },
        ))
        .unwrap();
    drop(journal);
    check(
        &alternate_path,
        FIRST_ID,
        selected,
        Status::RecoveryOutcomeUnknown,
        ShortJournalMatch::DifferentCharge,
    );
}

#[test]
fn retained_scan_receipt_reports_unknown_after_process_termination() {
    let fixtures = fixtures();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let path = directory();
    let journal = RecoveryJournal::create(&path, &terms).unwrap();
    let opening = journal.checkpoint().unwrap();
    drop(journal);

    let archive = ScanArchive::open(&directory()).unwrap();
    let mut source = Source::new(&path, vec![hash_query(FIRST_ID, short_json())]);
    let hashes = [fixtures.short.block_hash];
    let attempt = [6; 32];
    let review =
        RecoveryJournal::open_for_review_with_checkpoint(&path, &terms, Some(opening)).unwrap();
    let recorded = archive
        .record_attempt(&review, &mut source, plan(&hashes), &attempt)
        .unwrap();
    let Inspection::Matched(receipt) = recorded.inspection else {
        panic!("the synthetic scan must contain its selected witness");
    };
    assert_eq!(source.calls, 1);
    drop(review);

    kill_after_sync(&path, "rpc-receipt", &terms, Some(receipt.digest()));
    let log = path.join("nom-recovery-v1.log");
    let retained = fs::read(&log).unwrap();
    let review =
        RecoveryJournal::open_for_review_with_checkpoint(&path, &terms, Some(opening)).unwrap();
    assert_ne!(review.checkpoint().unwrap(), opening);
    let checked = archive
        .verify_attempt_witness(
            &review,
            plan(&hashes),
            &attempt,
            &recorded.digest,
            &receipt.digest(),
        )
        .unwrap();
    assert_eq!(checked.receipt, receipt);
    assert_eq!(checked.journal_status, Status::RecoveryOutcomeUnknown);
    assert_eq!(checked.journal_match, ShortJournalMatch::ExactCharge);
    drop(review);

    let mut journal = RecoveryJournal::open_with_checkpoint(&path, &terms, Some(opening)).unwrap();
    let observed = RpcObservation {
        receipt_digest: receipt.digest(),
        ..rpc_observation(short_json().as_bytes(), fixtures.short.block_hash)
    };
    assert_eq!(journal.retained_completion().unwrap(), None);
    assert!(matches!(
        journal.recover_from_rpc(observed),
        Err(Error::RecoveryOutcomeUnknown)
    ));
    assert_eq!(fs::read(log).unwrap(), retained);
}

#[test]
fn read_only_scan_refuses_a_source_changed_while_receiving_a_reply() {
    let fixtures = fixtures();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let path = directory();
    drop(RecoveryJournal::create(&path, &terms).unwrap());
    let journal = RecoveryJournal::open_for_review(&path, &terms).unwrap();
    let mut source = Source::new(&path, vec![hash_query(FIRST_ID, short_json())]);
    source.changes_source_after_read = true;
    let hashes = [fixtures.short.block_hash];
    assert!(matches!(
        inspect_attempts(&journal, &mut source, plan(&hashes)),
        Err(ScanError::SourceMismatch)
    ));
    assert_eq!(source.calls, 1);
    assert_eq!(journal.status().unwrap(), Status::Empty);
    assert_eq!(fs::read_dir(path).unwrap().count(), 1);
}

#[test]
fn scan_transcript_replays_a_match_and_checks_its_complete_scope() {
    use crate::scan::trace::ScanArchive;

    let fixtures = fixtures();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let journal_path = directory();
    drop(RecoveryJournal::create(&journal_path, &terms).unwrap());
    let journal = RecoveryJournal::open_for_review(&journal_path, &terms).unwrap();
    let archive_path = directory();
    let archive = ScanArchive::open(&archive_path).unwrap();
    let source_path = directory();
    let mut source = Source::new(
        &source_path,
        vec![
            hash_query(FIRST_ID, "null"),
            pool(FIRST_ID + 1, 0, 1, &[short_json()]),
        ],
    );
    let hashes = [fixtures.short.block_hash];
    let recorded = archive
        .record(&journal, &mut source, plan(&hashes))
        .unwrap();
    let Inspection::Matched(receipt) = recorded.inspection else {
        panic!("a short witness was expected");
    };
    assert_eq!(receipt.block_hash, hashes[0]);
    assert_eq!(recorded.queries, 2);
    assert_eq!(source.calls, 2);
    assert_eq!(fs::read_dir(source_path).unwrap().count(), 0);
    let replayed = archive
        .verify(&journal, plan(&hashes), &recorded.digest)
        .unwrap();
    assert_eq!(replayed.queries, 2);
    assert!(matches!(replayed.inspection, Inspection::Matched(other) if other == receipt));
    let verified = archive
        .verify_witness(&journal, plan(&hashes), &recorded.digest, &receipt.digest())
        .unwrap();
    assert_eq!(verified.receipt, receipt);
    assert_eq!(verified.block.hash, hashes[0]);
    assert_eq!(verified.journal_match, ShortJournalMatch::Unrecorded);
    assert!(matches!(
        archive.verify_witness(&journal, plan(&hashes), &recorded.digest, &[9; 32]),
        Err(ScanError::TranscriptReceipt)
    ));

    let different_unused_height = Window {
        first_account_height: 3,
        ..plan(&hashes)
    };
    assert!(matches!(
        archive.verify(&journal, different_unused_height, &recorded.digest),
        Err(ScanError::Transcript)
    ));
    let stored = fs::read_dir(&archive_path)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut copy = fs::read(&stored).unwrap();
    assert_eq!(<Hash>::from(Sha256::digest(&copy)), recorded.digest);
    *copy.last_mut().unwrap() ^= 1;
    let changed_path = directory();
    let changed_file = changed_path.join(stored.file_name().unwrap());
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&changed_file)
        .unwrap()
        .write_all(&copy)
        .unwrap();
    let changed = ScanArchive::open(&changed_path).unwrap();
    assert!(matches!(
        changed.verify(&journal, plan(&hashes), &recorded.digest),
        Err(ScanError::Transcript)
    ));
    assert_eq!(fs::read(changed_file).unwrap(), copy);
    assert_eq!(journal.status().unwrap(), Status::Empty);
}

#[test]
fn discovers_and_retains_a_later_pool_page_even_with_more_false() {
    let fixtures = fixtures();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let path = directory();
    let irrelevant = unrelated();
    let mut source = Source::new(
        &path,
        vec![
            hash_query(FIRST_ID, "null"),
            pool(FIRST_ID + 1, 0, 17, &[irrelevant.as_str(); 16]),
            pool(FIRST_ID + 2, 1, 17, &[short_json()]),
        ],
    );
    let hashes = [fixtures.short.block_hash];
    let mut journal = RecoveryJournal::create(&path, &terms).unwrap();
    let outcome = scan_attempts(&mut journal, &mut source, plan(&hashes)).unwrap();
    let Outcome::Recovered { signature, receipt } = outcome else {
        panic!("witness not recovered");
    };
    assert_eq!(signature, fixtures.completion);
    assert_eq!(receipt.block_hash, hashes[0]);
    assert_eq!(
        receipt.capture_digest,
        <Hash>::from(Sha256::digest(short_json()))
    );
    assert_eq!(
        receipt.reply_digest,
        <Hash>::from(Sha256::digest(
            fs::read(path.join("matched-reply.json")).unwrap()
        ))
    );
    drop(journal);

    let mut journal = RecoveryJournal::open(&path, &terms).unwrap();
    assert!(matches!(
        scan_attempts(&mut journal, &mut source, plan(&hashes)).unwrap(),
        Outcome::AlreadyRecorded(Status::LongCompletionRetained)
    ));
    assert_eq!(
        journal.retained_completion().unwrap(),
        Some(fixtures.completion)
    );
    assert_eq!(source.calls, 3);
}

#[test]
fn finds_a_witness_in_account_history_without_pool_visibility() {
    let fixtures = fixtures();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let path = directory();
    let mut source = Source::new(
        &path,
        vec![
            pool(FIRST_ID, 0, 0, &[]),
            account(FIRST_ID + 1, 2, &[short_json()]),
        ],
    );
    let mut journal = RecoveryJournal::create(&path, &terms).unwrap();
    let outcome = scan_attempts(&mut journal, &mut source, plan(&[])).unwrap();
    assert!(
        matches!(outcome, Outcome::Recovered { signature, .. } if signature == fixtures.completion)
    );
    assert_eq!(source.calls, 2);
}

#[test]
fn list_receipts_replay_the_first_witness_with_a_complete_response() {
    let fixtures = fixtures();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let journal_path = directory();
    drop(RecoveryJournal::create(&journal_path, &terms).unwrap());
    let journal = RecoveryJournal::open_for_review(&journal_path, &terms).unwrap();
    let later = json!({"hash":"03".repeat(32),"address":sender(),"height":3,"toAddress":sender()})
        .to_string();
    for exchanges in [
        vec![pool(FIRST_ID, 0, 2, &[short_json(), &later])],
        vec![
            pool(FIRST_ID, 0, 0, &[]),
            account(FIRST_ID + 1, 3, &[short_json(), &later]),
        ],
    ] {
        let source_path = directory();
        let expected_queries = exchanges.len() as u64;
        let mut source = Source::new(&source_path, exchanges);
        let Inspection::Matched(receipt) =
            inspect_attempts(&journal, &mut source, plan(&[])).unwrap()
        else {
            panic!("the list should contain the selected witness");
        };
        assert_eq!(source.calls, expected_queries);
        assert_eq!(receipt.block_hash, fixtures.short.block_hash);
        assert_eq!(
            receipt.capture_digest,
            <Hash>::from(Sha256::digest(short_json()))
        );
        let request = fs::read(source_path.join("matched-request.json")).unwrap();
        let reply = fs::read(source_path.join("matched-reply.json")).unwrap();
        let archive = crate::archive::ExchangeArchive::open(&directory()).unwrap();
        archive.retain(&receipt, &request, &reply).unwrap();
        let checked =
            verify_short_receipt(&journal, &archive, plan(&[]), &receipt.digest()).unwrap();
        assert_eq!(checked.receipt, receipt);
        assert_eq!(checked.block.height, 2);
        assert_eq!(checked.journal_match, ShortJournalMatch::Unrecorded);
    }
    assert_eq!(journal.status().unwrap(), Status::Empty);
}

#[test]
fn history_accepts_empty_windows_and_a_full_slice_before_the_frontier() {
    let fixtures = fixtures();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let path = directory();
    drop(RecoveryJournal::create(&path, &terms).unwrap());
    let journal = RecoveryJournal::open_for_review(&path, &terms).unwrap();
    let rows: Vec<_> = (2..66).map(|height| {
        json!({"hash":format!("{height:064x}"),"address":sender(),"height":height,"toAddress":sender()}).to_string()
    }).collect();
    let rows: Vec<_> = rows.iter().map(String::as_str).collect();
    for (frontier, list) in [
        (0, &[][..]),
        (1, &[][..]),
        (65, rows.as_slice()),
        (70, rows.as_slice()),
    ] {
        let mut source = Source::new(
            &path,
            vec![
                pool(FIRST_ID, 0, 0, &[]),
                account(FIRST_ID + 1, frontier, list),
            ],
        );
        assert!(matches!(
            inspect_attempts(&journal, &mut source, plan(&[])).unwrap(),
            Inspection::NoWitnessInReplies {
                queries: 2,
                skipped_objects: 0,
                pool_limit_reached: false
            }
        ));
        assert_eq!(journal.status().unwrap(), Status::Empty);
        assert_eq!(fs::read_dir(&path).unwrap().count(), 1);
    }
}

#[test]
fn list_replies_require_every_row_and_the_expected_pagination_flag() {
    let fixtures = fixtures();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let path = directory();
    let mut journal = RecoveryJournal::create(&path, &terms).unwrap();
    let wrong_sender =
        json!({"hash":"03".repeat(32),"address":"other","height":3,"toAddress":sender()})
            .to_string();
    let wrong_height =
        json!({"hash":"03".repeat(32),"address":sender(),"height":2,"toAddress":sender()})
            .to_string();
    let mut unexpected_more = account(FIRST_ID + 1, 2, &[short_json()]);
    let mut body: Value = serde_json::from_slice(&unexpected_more.body).unwrap();
    body["result"]["more"] = json!(true);
    unexpected_more.body = serde_json::to_vec(&body).unwrap();
    for (exchanges, malformed) in [
        (vec![pool(FIRST_ID, 0, 2, &[short_json(), "{}"])], true),
        (
            vec![pool(FIRST_ID, 0, 2, &[short_json(), &wrong_sender])],
            false,
        ),
        (
            vec![
                pool(FIRST_ID, 0, 0, &[]),
                account(FIRST_ID + 1, 3, &[short_json(), &wrong_height]),
            ],
            false,
        ),
        (vec![pool(FIRST_ID, 0, 0, &[]), unexpected_more], false),
        (
            vec![pool(FIRST_ID, 0, 0, &[]), account(FIRST_ID + 1, 3, &[])],
            false,
        ),
        (
            vec![
                pool(FIRST_ID, 0, 0, &[]),
                account(FIRST_ID + 1, 3, &[short_json()]),
            ],
            false,
        ),
    ] {
        let mut source = Source::new(&path, exchanges);
        let result = scan_attempts(&mut journal, &mut source, plan(&[]));
        if malformed {
            assert!(matches!(result, Err(ScanError::ReplyShape)));
        } else {
            assert!(matches!(result, Err(ScanError::ReplyBinding)));
        }
        assert_eq!(journal.status().unwrap(), Status::Empty);
        assert_eq!(fs::read_dir(&path).unwrap().count(), 1);
    }
    drop(journal);

    let archive = crate::archive::ExchangeArchive::open(&directory()).unwrap();
    let request = serde_json::to_vec(&json!({"jsonrpc":"2.0","id":FIRST_ID + 1,
        "method":"ledger.getAccountBlocksByHeight","params":[sender(), 2, 64]}))
    .unwrap();
    let retained_reply = account(FIRST_ID + 1, 3, &[short_json()]).body;
    let receipt = Receipt {
        source_id: SOURCE_ID,
        block_hash: fixtures.short.block_hash,
        request_digest: Sha256::digest(&request).into(),
        reply_digest: Sha256::digest(&retained_reply).into(),
        capture_digest: Sha256::digest(short_json()).into(),
    };
    archive.retain(&receipt, &request, &retained_reply).unwrap();
    let journal = RecoveryJournal::open_for_review(&path, &terms).unwrap();
    assert!(matches!(
        verify_short_receipt(&journal, &archive, plan(&[]), &receipt.digest()),
        Err(ScanError::ReplyBinding)
    ));
    assert_eq!(
        archive.load(&receipt.digest()).unwrap().reply,
        retained_reply
    );
    assert_eq!(journal.status().unwrap(), Status::Empty);
}

#[test]
fn refuses_wrong_request_id_wrong_block_and_malformed_envelope() {
    let fixtures = fixtures();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let path = directory();
    let mut journal = RecoveryJournal::create(&path, &terms).unwrap();
    let hashes = [fixtures.short.block_hash];
    let mut wrong_id = Source::new(&path, vec![hash_query(FIRST_ID + 1, short_json())]);
    assert!(matches!(
        scan_attempts(&mut journal, &mut wrong_id, plan(&hashes)),
        Err(ScanError::ReplyBinding)
    ));
    let long = std::str::from_utf8(LONG_RPC).unwrap().trim();
    let mut wrong_hash = Source::new(&path, vec![hash_query(FIRST_ID, long)]);
    assert!(matches!(
        scan_attempts(&mut journal, &mut wrong_hash, plan(&hashes)),
        Err(ScanError::ReplyBinding)
    ));
    let mut envelope_with_error = hash_query(FIRST_ID, short_json());
    envelope_with_error.body.pop();
    envelope_with_error
        .body
        .extend(br#", "error":{"code":-1,"message":"synthetic fault"}}"#);
    let mut malformed = Source::new(&path, vec![envelope_with_error]);
    assert!(matches!(
        scan_attempts(&mut journal, &mut malformed, plan(&hashes)),
        Err(ScanError::ReplyShape)
    ));
    assert_eq!(journal.status().unwrap(), Status::Empty);
}

#[test]
fn refuses_over_limit_replies_and_stops_at_the_pool_bound() {
    let fixtures = fixtures();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let path = directory();
    let mut journal = RecoveryJournal::create(&path, &terms).unwrap();
    let over = Exchange {
        body: vec![b' '; MAX_REPLY_BYTES + 1],
        ..pool(FIRST_ID, 0, 0, &[])
    };
    let mut source = Source::new(&path, vec![over]);
    assert!(matches!(
        scan_attempts(&mut journal, &mut source, plan(&[])),
        Err(ScanError::ReplySize)
    ));
    let irrelevant = unrelated();
    let mut exchanges: Vec<_> = (0..4)
        .map(|page| pool(FIRST_ID + page, page, 70, &[irrelevant.as_str(); 16]))
        .collect();
    exchanges.push(account(FIRST_ID + 4, 0, &[]));
    let mut source = Source::new(&path, exchanges);
    assert!(matches!(
        scan_attempts(&mut journal, &mut source, plan(&[])).unwrap(),
        Outcome::NoWitnessInReplies {
            queries: 5,
            skipped_objects: 0,
            pool_limit_reached: true
        }
    ));
    assert_eq!(journal.status().unwrap(), Status::Empty);
}

#[test]
fn requires_the_selected_observer_and_retention_before_the_charge() {
    let fixtures = fixtures();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let path = directory();
    let mut journal = RecoveryJournal::create(&path, &terms).unwrap();
    let hashes = [fixtures.short.block_hash];
    let mut source = Source::new(&path, vec![hash_query(FIRST_ID, short_json())]);
    let wrong_source = Window {
        source_id: [4; 32],
        ..plan(&hashes)
    };
    assert!(matches!(
        scan_attempts(&mut journal, &mut source, wrong_source),
        Err(ScanError::SourceMismatch)
    ));
    assert_eq!(source.calls, 0);
    source.retention_fails = true;
    assert!(matches!(
        scan_attempts(&mut journal, &mut source, plan(&hashes)),
        Err(ScanError::Retention(_))
    ));
    assert_eq!(journal.status().unwrap(), Status::Empty);
    assert_eq!(journal.retained_completion().unwrap(), None);
}
