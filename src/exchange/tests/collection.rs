use std::{
    collections::VecDeque,
    env, fs,
    io::{self, BufRead, BufReader, Write},
    os::unix::process::ExitStatusExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

use super::*;
use crate::{
    archive::ExchangeArchive,
    local_http::LoopbackHttpSource,
    scan::{MAX_REPLY_BYTES, ObservationSource, Receipt, ScanError, validate_read},
    tests::transport_tests::{normal_http, scripted_exchanges, selected_curl},
    view::Transcript,
    view_history::{
        AnchorPin,
        tests::{FIRST_ID, pin, transcript, vectors},
    },
};

struct Source<'a> {
    source: Hash,
    pending: VecDeque<(Value, Vec<u8>)>,
    archive: &'a ExchangeArchive,
}

impl ObservationSource for Source<'_> {
    fn source_id(&self) -> Hash {
        self.source
    }

    fn read(&mut self, request: &[u8], limit: usize) -> io::Result<Vec<u8>> {
        validate_read(request)?;
        assert_eq!(limit, MAX_REPLY_BYTES);
        let (selected, reply) = self
            .pending
            .pop_front()
            .expect("unexpected capture request");
        assert_eq!(serde_json::from_slice::<Value>(request).unwrap(), selected);
        Ok(reply)
    }

    fn retain_match(&mut self, receipt: &Receipt, request: &[u8], reply: &[u8]) -> io::Result<()> {
        self.archive.retain(receipt, request, reply)
    }
}

fn request(id: u64, method: &str, params: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
}

fn account(id: u64, hash: Hash, value: &Value) -> (Value, Vec<u8>) {
    let request = request(id, "ledger.getAccountBlockByHash", json!([hex(&hash)]));
    (
        request,
        wire(&json!({"jsonrpc":"2.0","id":id,"result":value})),
    )
}

fn opening(anchor: MomentumId, transcript: &Transcript, count: u64) -> VecDeque<(Value, Vec<u8>)> {
    vec![
        (
            request(FIRST_ID, "ledger.getFrontierMomentum", json!([])),
            transcript.frontier_before.clone(),
        ),
        (
            request(
                FIRST_ID + 1,
                "ledger.getMomentumsByHeight",
                json!([anchor.height + 1, count]),
            ),
            transcript.momentums.clone().unwrap(),
        ),
    ]
    .into()
}

fn close(transcript: &Transcript) -> (Value, Vec<u8>) {
    (
        request(FIRST_ID + 2, "ledger.getFrontierMomentum", json!([])),
        transcript.frontier_after.clone(),
    )
}

struct Lane {
    rpc_path: PathBuf,
    capture_path: PathBuf,
    history_path: PathBuf,
    rpc: ExchangeArchive,
    captures: CaptureArchive,
    history: ViewHistory,
    anchor: AnchorPin,
    producers: [view::ProducerPin; 2],
}

fn lane(data: &Value) -> Lane {
    lane_for(pin(data, "signed_anchor"), directory())
}

fn producer_policy(anchor: AnchorPin, producers: &[view::ProducerPin]) -> view::ProducerPins {
    let selection = view::Selection {
        source_id: anchor.source_id,
        chain_id: anchor.chain_id,
        anchor: anchor.anchor,
        first_request_id: FIRST_ID,
    };
    view::ProducerPins::new(selection, producers).unwrap()
}

fn lane_for(anchor: AnchorPin, rpc_path: PathBuf) -> Lane {
    let producers = crate::tests::signed_view_producers();
    let capture_path = directory();
    let history_path = directory();
    let history =
        ViewHistory::create_pinned(&history_path, anchor, producer_policy(anchor, &producers))
            .unwrap();
    Lane {
        rpc: ExchangeArchive::open(&rpc_path).unwrap(),
        captures: CaptureArchive::open(&capture_path).unwrap(),
        history,
        rpc_path,
        capture_path,
        history_path,
        anchor,
        producers,
    }
}

fn only_digest(path: &Path, extension: &str) -> Hash {
    let mut entries = fs::read_dir(path).unwrap();
    let object = entries.next().unwrap().unwrap().path();
    assert!(entries.next().is_none());
    assert_eq!(object.extension().unwrap(), extension);
    fixed_hex(&Value::from(object.file_stem().unwrap().to_str().unwrap()))
}

fn retained_exchange(path: &Path, archive: &ExchangeArchive) -> crate::archive::StoredExchange {
    archive.load(&only_digest(path, "nrpc")).unwrap()
}

fn selected_create(value: &Value) -> LegBlocks {
    LegBlocks {
        create: rpc_header(value).hash,
        create_receive: None,
        unlock_receive: None,
        recipient_receive: None,
        reclaim: None,
    }
}

#[test]
fn complete_capture_brackets_the_account_reads_and_retains_exact_receipts() {
    let data = vectors();
    let test = scenario();
    let journal = test.journal();
    let mut lane = lane(&data);
    let transcript = transcript(&data, "signed_extension");
    let short: Value = serde_json::from_slice(&test.short.create).unwrap();
    let long: Value = serde_json::from_slice(&test.long.create).unwrap();
    let short_unlock = &test.short.unlock_receive;
    let mut pending = opening(lane.anchor.anchor, &transcript, 2);
    pending.extend([
        account(22, rpc_header(&short).hash, &short),
        account(23, rpc_header(short_unlock).hash, short_unlock),
        account(24, rpc_header(&long).hash, &long),
        close(&transcript),
    ]);
    let mut source = Source {
        source: lane.anchor.source_id,
        pending,
        archive: &lane.rpc,
    };
    let mut collection = Collection {
        journal: &journal,
        history: &mut lane.history,
        rpc_archive: &lane.rpc,
        captures: &lane.captures,
    };
    let selected = CollectionPlan {
        expected_tip: lane.producers[1].momentum,
        first_request_id: FIRST_ID,
        short: Some(LegBlocks {
            unlock_receive: Some(rpc_header(short_unlock).hash),
            ..selected_create(&short)
        }),
        long: Some(selected_create(&long)),
    };
    let retained = collection
        .observe(&mut source, selected, &test.funding, &test.assets)
        .unwrap();
    assert_eq!(retained.checkpoint.tip, lane.producers[1].momentum);
    assert!(source.pending.is_empty());
    assert_eq!(fs::read_dir(lane.rpc_path).unwrap().count(), 3);
    assert_eq!(fs::read_dir(lane.capture_path).unwrap().count(), 1);
    let (_, held) = lane
        .history
        .retained_transcript(&retained.checkpoint.snapshot)
        .unwrap();
    assert_eq!(held.frontier_after, transcript.frontier_after);
    let review = lane
        .captures
        .reconcile_resolution(
            &lane.rpc,
            &journal,
            &lane.history,
            &retained.digest,
            &test.funding,
            &test.assets,
        )
        .unwrap();
    assert_eq!(review.current, retained.observation);
    assert_eq!(journal.status().unwrap(), Status::LongOriginalRetained);
}

#[test]
fn changed_frontier_keeps_matched_reads_without_committing_a_mixed_view() {
    let test = scenario();
    let journal = test.journal();
    let data = vectors();
    let mut lane = lane(&data);
    let first = transcript(&data, "signed_first");
    let extension = transcript(&data, "signed_extension");
    let short: Value = serde_json::from_slice(&test.short.create).unwrap();
    let mut pending = opening(lane.anchor.anchor, &first, 1);
    pending.extend([
        account(22, rpc_header(&short).hash, &short),
        close(&extension),
    ]);
    let mut source = Source {
        source: lane.anchor.source_id,
        pending,
        archive: &lane.rpc,
    };
    let mut collection = Collection {
        journal: &journal,
        history: &mut lane.history,
        rpc_archive: &lane.rpc,
        captures: &lane.captures,
    };
    let selected = CollectionPlan {
        expected_tip: lane.producers[0].momentum,
        first_request_id: FIRST_ID,
        short: Some(selected_create(&short)),
        long: None,
    };
    assert!(matches!(
        collection.observe(&mut source, selected, &test.funding, &test.assets),
        Err(CollectionError::View(view::Error::ChangedFrontier))
    ));
    assert!(lane.history.latest().unwrap().is_none());
    assert_eq!(fs::read_dir(lane.rpc_path).unwrap().count(), 1);
    assert_eq!(fs::read_dir(lane.capture_path).unwrap().count(), 0);
}

#[test]
fn missing_selected_block_neither_advances_history_nor_reports_a_resolution() {
    let test = scenario();
    let journal = test.journal();
    let data = vectors();
    let mut lane = lane(&data);
    let short: Value = serde_json::from_slice(&test.short.create).unwrap();
    let missing = rpc_header(&test.short.unlock_receive).hash;
    let mut pending = opening(lane.anchor.anchor, &transcript(&data, "signed_first"), 1);
    pending.extend([
        account(22, rpc_header(&short).hash, &short),
        account(23, missing, &Value::Null),
    ]);
    let mut source = Source {
        source: lane.anchor.source_id,
        pending,
        archive: &lane.rpc,
    };
    let mut collection = Collection {
        journal: &journal,
        history: &mut lane.history,
        rpc_archive: &lane.rpc,
        captures: &lane.captures,
    };
    let selected = CollectionPlan {
        expected_tip: lane.producers[0].momentum,
        first_request_id: FIRST_ID,
        short: Some(LegBlocks {
            unlock_receive: Some(missing),
            ..selected_create(&short)
        }),
        long: None,
    };
    assert!(
        matches!(collection.observe(&mut source, selected, &test.funding, &test.assets),
        Err(CollectionError::MissingBlock(hash)) if hash == missing)
    );
    assert!(source.pending.is_empty());
    assert!(lane.history.latest().unwrap().is_none());
    assert_eq!(fs::read_dir(lane.rpc_path).unwrap().count(), 1);
    assert_eq!(fs::read_dir(lane.capture_path).unwrap().count(), 0);
}

#[test]
fn a_checked_window_is_not_committed_for_cross_leg_funding_evidence() {
    let test = scenario();
    let journal = test.journal();
    let data = vectors();
    let mut lane = lane(&data);
    let transcript = transcript(&data, "signed_first");
    let other: Value = serde_json::from_slice(&test.long.create).unwrap();
    let mut pending = opening(lane.anchor.anchor, &transcript, 1);
    pending.extend([
        account(22, rpc_header(&other).hash, &other),
        close(&transcript),
    ]);
    let mut source = Source {
        source: lane.anchor.source_id,
        pending,
        archive: &lane.rpc,
    };
    let mut collection = Collection {
        journal: &journal,
        history: &mut lane.history,
        rpc_archive: &lane.rpc,
        captures: &lane.captures,
    };
    let selected = CollectionPlan {
        expected_tip: lane.producers[0].momentum,
        first_request_id: FIRST_ID,
        short: Some(selected_create(&other)),
        long: None,
    };
    assert!(matches!(
        collection.observe(&mut source, selected, &test.funding, &test.assets),
        Err(CollectionError::Evidence(CaptureError::Resolution(
            resolution::Error {
                leg: Leg::Short,
                ..
            }
        )))
    ));
    assert!(lane.history.latest().unwrap().is_none());
    assert_eq!(fs::read_dir(lane.capture_path).unwrap().count(), 0);
}

#[test]
fn loopback_collection_replays_after_transport_and_writer_handles_are_closed() {
    let test = scenario();
    let journal_path = directory();
    let journal = test.journal_at(&journal_path);
    let data = vectors();
    let mut anchor = pin(&data, "signed_anchor");
    let transcript = transcript(&data, "signed_first");
    let short: Value = serde_json::from_slice(&test.short.create).unwrap();
    let selected_short = selected_create(&short);
    let (query, reply) = account(FIRST_ID + 3, selected_short.create, &short);
    let mut script = opening(anchor.anchor, &transcript, 1);
    script.extend([(query, reply.clone()), close(&transcript)]);
    let (endpoint, server) = scripted_exchanges(
        script
            .into_iter()
            .map(|(query, reply)| {
                (
                    query,
                    normal_http("200 OK", "Content-Type: application/json\r\n", &reply),
                )
            })
            .collect(),
    );
    let rpc_path = directory();
    let mut source = LoopbackHttpSource::new(
        &selected_curl(),
        endpoint,
        [12; 32],
        ExchangeArchive::open(&rpc_path).unwrap(),
    )
    .unwrap();
    anchor.source_id = source.source_id();
    let Lane {
        rpc,
        captures,
        mut history,
        capture_path,
        history_path,
        producers,
        ..
    } = lane_for(anchor, rpc_path.clone());
    let plan = CollectionPlan {
        expected_tip: producers[0].momentum,
        first_request_id: FIRST_ID,
        short: Some(selected_short),
        long: None,
    };
    let mut collection = Collection {
        journal: &journal,
        history: &mut history,
        rpc_archive: &rpc,
        captures: &captures,
    };
    let retained = collection
        .observe(&mut source, plan, &test.funding, &test.assets)
        .unwrap();
    let requests = server.join().unwrap();
    let tip_time = history
        .latest()
        .unwrap()
        .unwrap()
        .1
        .tip_timestamp()
        .unwrap();
    drop((source, history, journal, rpc, captures));

    let rpc = ExchangeArchive::open(&rpc_path).unwrap();
    let exchanged = retained_exchange(&rpc_path, &rpc);
    assert_eq!(exchanged.receipt.source_id, anchor.source_id);
    assert_eq!(
        (exchanged.request, exchanged.reply),
        (requests[2].clone(), reply)
    );
    let checkpoint = retained.checkpoint;
    let producer_policy = producer_policy(anchor, &producers);
    let policy = resolution::review::Policy {
        expected_head: checkpoint.digest,
        producer_selection: producer_policy.digest(),
        reference_time: tip_time,
        maximum_age_seconds: 0,
        minimum_successors: 1,
    };
    let history = ViewHistory::open_pinned_for_review(
        &history_path,
        anchor,
        producer_policy,
        Some(checkpoint.digest),
    )
    .unwrap();
    let (id, replayed) = history
        .history()
        .retained_transcript(&checkpoint.snapshot)
        .unwrap();
    assert_eq!(id, FIRST_ID);
    assert_eq!(replayed.frontier_before, transcript.frontier_before);
    assert_eq!(replayed.momentums, transcript.momentums);
    assert_eq!(replayed.frontier_after, transcript.frontier_after);
    let journal = RecoveryJournal::open_for_review(&journal_path, &test.terms).unwrap();
    let reviewed = CaptureArchive::open(&capture_path)
        .unwrap()
        .review_read_only(
            &rpc,
            &journal,
            &history,
            &retained.digest,
            policy,
            &test.funding,
            &test.assets,
        )
        .unwrap();
    assert_eq!(reviewed.reconciliation.current, retained.observation);
    assert_eq!(
        journal.journal().status().unwrap(),
        Status::LongOriginalRetained
    );
}

#[test]
fn closing_http_failure_keeps_the_account_exchange_and_refuses_a_checkpoint() {
    let test = scenario();
    let journal = test.journal();
    let data = vectors();
    let mut anchor = pin(&data, "signed_anchor");
    let transcript = transcript(&data, "signed_first");
    let short: Value = serde_json::from_slice(&test.short.create).unwrap();
    let selected_short = selected_create(&short);
    let (query, reply) = account(FIRST_ID + 3, selected_short.create, &short);
    let mut script: Vec<_> = opening(anchor.anchor, &transcript, 1)
        .into_iter()
        .map(|(query, reply)| {
            (
                query,
                normal_http("200 OK", "Content-Type: application/json\r\n", &reply),
            )
        })
        .collect();
    script.push((
        query,
        normal_http("200 OK", "Content-Type: application/json\r\n", &reply),
    ));
    script.push((
        close(&transcript).0,
        normal_http("503 Unavailable", "", b""),
    ));
    let (endpoint, server) = scripted_exchanges(script);
    let rpc_path = directory();
    let mut source = LoopbackHttpSource::new(
        &selected_curl(),
        endpoint,
        [12; 32],
        ExchangeArchive::open(&rpc_path).unwrap(),
    )
    .unwrap();
    anchor.source_id = source.source_id();
    let mut lane = lane_for(anchor, rpc_path);
    let plan = CollectionPlan {
        expected_tip: lane.producers[0].momentum,
        first_request_id: FIRST_ID,
        short: Some(selected_short),
        long: None,
    };
    let mut collection = Collection {
        journal: &journal,
        history: &mut lane.history,
        rpc_archive: &lane.rpc,
        captures: &lane.captures,
    };
    let id = [37; 32];
    let result = collection.observe_attempt(&mut source, id, plan, &test.funding, &test.assets);
    assert!(
        matches!(result, Err(CollectionError::View(view::Error::Rpc(ScanError::Read(error))))
        if error.kind() == io::ErrorKind::InvalidData)
    );
    let requests = server.join().unwrap();
    let exchanged = retained_exchange(&lane.rpc_path, &lane.rpc);
    assert_eq!(
        (exchanged.request, exchanged.reply),
        (requests[2].clone(), reply)
    );
    assert!(lane.history.latest().unwrap().is_none());
    assert_eq!(only_digest(&lane.capture_path, "ncollect"), id);
    assert_eq!(fs::read_dir(lane.capture_path).unwrap().count(), 1);
    assert_eq!(journal.status().unwrap(), Status::LongOriginalRetained);
}

#[test]
fn interrupted_collection_finishes_locally_only_with_the_matching_checkpoint() {
    let test = scenario();
    let journal_path = directory();
    let journal = test.journal_at(&journal_path);
    let data = vectors();
    let first = transcript(&data, "signed_first");
    let extension = transcript(&data, "signed_extension");
    let Lane {
        rpc_path,
        capture_path,
        history_path,
        rpc,
        captures,
        mut history,
        anchor,
        producers,
    } = lane(&data);
    let short: Value = serde_json::from_slice(&test.short.create).unwrap();
    let selected_short = selected_create(&short);
    let mut script = opening(anchor.anchor, &first, 1);
    script.extend([
        account(FIRST_ID + 3, selected_short.create, &short),
        close(&first),
    ]);
    let mut source = Source {
        source: anchor.source_id,
        pending: script,
        archive: &rpc,
    };
    let plan = CollectionPlan {
        expected_tip: producers[0].momentum,
        first_request_id: FIRST_ID,
        short: Some(selected_short),
        long: None,
    };
    let mut collection = Collection {
        journal: &journal,
        history: &mut history,
        rpc_archive: &rpc,
        captures: &captures,
    };
    let (pending, retained) = collection
        .stage(&mut source, plan, &test.funding, &test.assets)
        .unwrap();
    assert!(source.pending.is_empty());
    drop(pending);
    assert!(history.latest().unwrap().is_none());
    drop((history, journal, rpc, captures));

    let journal = RecoveryJournal::open(&journal_path, &test.terms).unwrap();
    let rpc = ExchangeArchive::open(&rpc_path).unwrap();
    let captures = CaptureArchive::open(&capture_path).unwrap();
    let mut history = ViewHistory::open_pinned(
        &history_path,
        anchor,
        producer_policy(anchor, &producers),
        None,
    )
    .unwrap();
    let manifest = only_digest(&capture_path, "nswap");
    assert_eq!(manifest, retained.digest);
    let checkpoint = retained.checkpoint;
    let capture_journal_checkpoint = journal.checkpoint().unwrap();
    assert_eq!(
        retained.capture_journal_checkpoint,
        Some(capture_journal_checkpoint)
    );
    assert!(matches!(
        history.checked_view(&checkpoint.digest),
        Err(view_history::Error::MissingCheckpoint)
    ));
    assert!(matches!(
        captures.reconcile_resolution(
            &rpc,
            &journal,
            &history,
            &manifest,
            &test.funding,
            &test.assets
        ),
        Err(CaptureError::ResolutionReplay(
            resolution::ReplayError::EmptyHistory
        ))
    ));

    let alternative = history
        .prepare_append(FIRST_ID, &extension)
        .unwrap()
        .checkpoint()
        .snapshot;
    let mut collection = Collection {
        journal: &journal,
        history: &mut history,
        rpc_archive: &rpc,
        captures: &captures,
    };
    assert!(matches!(
        collection.finish_retained(&alternative, &manifest, &test.funding, &test.assets),
        Err(CollectionError::Evidence(CaptureError::SnapshotSelection))
    ));
    assert!(collection.history.latest().unwrap().is_none());
    for _ in 0..2 {
        let finished = collection
            .finish_manifest(&manifest, &test.funding, &test.assets)
            .unwrap();
        assert_eq!(
            (finished.digest, finished.checkpoint, finished.observation),
            (retained.digest, checkpoint, retained.observation)
        );
    }
    let direct = captures
        .retain_resolution_at(
            &rpc,
            &journal,
            &history,
            &checkpoint.digest,
            &test.funding,
            &test.assets,
            ResolutionRpcEvidence {
                short: Some(ResolutionRpcLegEvidence {
                    unlock: RpcLegEvidence {
                        create: only_digest(&rpc_path, "nrpc"),
                        create_receive: None,
                        unlock_receive: None,
                        recipient_receive: None,
                    },
                    reclaim: None,
                }),
                long: None,
            },
        )
        .unwrap();
    assert_ne!(direct.digest, manifest);
    let mut collection = Collection {
        journal: &journal,
        history: &mut history,
        rpc_archive: &rpc,
        captures: &captures,
    };
    assert!(matches!(
        collection.finish_manifest(&direct.digest, &test.funding, &test.assets),
        Err(CollectionError::Evidence(CaptureError::SnapshotSelection))
    ));
    let direct_replayed = collection
        .finish_retained(
            &checkpoint.snapshot,
            &direct.digest,
            &test.funding,
            &test.assets,
        )
        .unwrap();
    assert_eq!(
        (direct_replayed.checkpoint, direct_replayed.observation),
        (retained.checkpoint, retained.observation)
    );
    let advanced = history.append(FIRST_ID, &extension).unwrap();
    let mut collection = Collection {
        journal: &journal,
        history: &mut history,
        rpc_archive: &rpc,
        captures: &captures,
    };
    assert!(matches!(
        collection.finish_manifest(&manifest, &test.funding, &test.assets),
        Err(CollectionError::Evidence(CaptureError::History(
            view_history::Error::MissingCheckpoint
        )))
    ));
    assert_eq!(history.latest().unwrap().unwrap().0, advanced);
    assert_eq!(journal.status().unwrap(), Status::LongOriginalRetained);

    // Recreate the uncommitted view in an independent synthetic history.
    let mut deferred =
        ViewHistory::create_pinned(&directory(), anchor, producer_policy(anchor, &producers))
            .unwrap();
    assert_eq!(
        deferred
            .prepare_append(FIRST_ID, &first)
            .unwrap()
            .checkpoint(),
        checkpoint
    );
    let mut journal = journal;
    journal.prepare_handoff().unwrap();
    assert_ne!(journal.checkpoint().unwrap(), capture_journal_checkpoint);
    let mut collection = Collection {
        journal: &journal,
        history: &mut deferred,
        rpc_archive: &rpc,
        captures: &captures,
    };
    assert!(matches!(
        collection.finish_manifest(&manifest, &test.funding, &test.assets),
        Err(CollectionError::Evidence(CaptureError::JournalSelection))
    ));
    assert!(collection.history.latest().unwrap().is_none());
    assert_eq!(journal.status().unwrap(), Status::HandoffOutcomeUnknown);
}

#[test]
fn recorded_attempt_replays_its_original_checkpoint_and_journal_after_both_advance() {
    let test = scenario();
    let journal_path = directory();
    let mut journal = RecoveryJournal::create(&journal_path, &test.terms).unwrap();
    let captured_journal = journal.checkpoint().unwrap();
    let data = vectors();
    let Lane {
        rpc_path,
        capture_path,
        history_path,
        rpc,
        captures,
        mut history,
        anchor,
        producers,
    } = lane(&data);
    let short: Value = serde_json::from_slice(&test.short.create).unwrap();
    let plan = |index: usize| CollectionPlan {
        expected_tip: producers[index].momentum,
        first_request_id: FIRST_ID,
        short: Some(selected_create(&short)),
        long: None,
    };
    let first = transcript(&data, "signed_first");
    let extension = transcript(&data, "signed_extension");
    let script = |window: &Transcript, count| {
        let mut script = opening(anchor.anchor, window, count);
        script.extend([
            account(FIRST_ID + 3, selected_create(&short).create, &short),
            close(window),
        ]);
        Source {
            source: anchor.source_id,
            pending: script,
            archive: &rpc,
        }
    };
    let original_id = [40; 32];
    let pending_id = [41; 32];
    let mut collection = Collection {
        journal: &journal,
        history: &mut history,
        rpc_archive: &rpc,
        captures: &captures,
    };
    let (pending, uncommitted) = collection
        .stage_attempt(
            &mut script(&extension, 2),
            pending_id,
            plan(1),
            &test.funding,
            &test.assets,
            false,
        )
        .unwrap();
    drop(pending);
    let recorded = collection
        .observe_attempt(
            &mut script(&first, 1),
            original_id,
            plan(0),
            &test.funding,
            &test.assets,
        )
        .unwrap();
    assert_eq!(recorded.capture_journal_checkpoint, Some(captured_journal));
    journal
        .recover(ShortObservation {
            selection: test.short.selection(),
            receipt_digest: [8; 32],
        })
        .unwrap();
    let current_journal = journal.checkpoint().unwrap();
    assert_ne!(current_journal, captured_journal);
    assert_eq!(journal.status().unwrap(), Status::LongCompletionRetained);
    let head = history.append(FIRST_ID, &extension).unwrap();
    assert_eq!(head.snapshot, uncommitted.checkpoint.snapshot);
    assert_ne!(head.digest, uncommitted.checkpoint.digest);
    drop((history, journal, rpc, captures));

    let log = history_path.join("views-v1.log");
    let raw = fs::read(&log).unwrap();
    let journal = RecoveryJournal::open_for_review(&journal_path, &test.terms).unwrap();
    let captures = CaptureArchive::open(&capture_path).unwrap();
    let rpc = ExchangeArchive::open(&rpc_path).unwrap();
    let reviewed = ViewHistory::open_pinned_for_review(
        &history_path,
        anchor,
        producer_policy(anchor, &producers),
        Some(head.digest),
    )
    .unwrap();
    let preview = captures
        .preview_attempt(
            &rpc,
            &journal,
            &reviewed,
            original_id,
            &plan(0),
            &test.funding,
            &test.assets,
        )
        .unwrap()
        .unwrap();
    assert!(preview.already_recorded);
    assert_eq!(preview.current_head, Some(head.digest));
    assert_eq!(preview.retained.digest, recorded.digest);
    assert_eq!(preview.retained.checkpoint, recorded.checkpoint);
    assert_eq!(
        preview.retained.capture_journal_checkpoint,
        Some(captured_journal)
    );
    assert_eq!(preview.retained.observation, recorded.observation);
    assert!(matches!(
        captures.preview_attempt(
            &rpc,
            &journal,
            &reviewed,
            pending_id,
            &plan(1),
            &test.funding,
            &test.assets
        ),
        Err(CollectionError::Evidence(CaptureError::History(
            view_history::Error::MissingCheckpoint
        )))
    ));
    assert_eq!(fs::read(&log).unwrap(), raw);
    drop(reviewed);

    let mut history = ViewHistory::open_pinned(
        &history_path,
        anchor,
        producer_policy(anchor, &producers),
        Some(head.digest),
    )
    .unwrap();
    let mut collection =
        Collection::with_read_only_journal(&journal, &mut history, &rpc, &captures);
    let (result, already_recorded) = collection
        .finish_attempt(original_id, &plan(0), &test.funding, &test.assets)
        .unwrap();
    assert!(already_recorded);
    assert_eq!(result.checkpoint, recorded.checkpoint);
    assert_eq!(result.observation, recorded.observation);
    assert!(matches!(
        collection.finish_attempt(pending_id, &plan(1), &test.funding, &test.assets),
        Err(CollectionError::Evidence(CaptureError::History(
            view_history::Error::MissingCheckpoint
        )))
    ));
    assert_eq!(collection.history.latest().unwrap().unwrap().0, head);
    assert_eq!(fs::read(&log).unwrap(), raw);
    assert_eq!(journal.checkpoint().unwrap(), current_journal);
}

#[test]
fn failed_manifest_retention_preserves_the_reads_before_checkpoint_commit() {
    let test = scenario();
    let journal = test.journal();
    let data = vectors();
    let mut lane = lane(&data);
    let transcript = transcript(&data, "signed_first");
    let short: Value = serde_json::from_slice(&test.short.create).unwrap();
    let selected_short = selected_create(&short);
    let mut script = opening(lane.anchor.anchor, &transcript, 1);
    script.extend([
        account(FIRST_ID + 3, selected_short.create, &short),
        close(&transcript),
    ]);
    let mut source = Source {
        source: lane.anchor.source_id,
        pending: script,
        archive: &lane.rpc,
    };
    let plan = CollectionPlan {
        expected_tip: lane.producers[0].momentum,
        first_request_id: FIRST_ID,
        short: Some(selected_short),
        long: None,
    };
    let moved_archive = directory().join("offline-capture-fixture");
    fs::rename(&lane.capture_path, &moved_archive).unwrap();
    let mut collection = Collection {
        journal: &journal,
        history: &mut lane.history,
        rpc_archive: &lane.rpc,
        captures: &lane.captures,
    };
    assert!(
        matches!(collection.observe(&mut source, plan, &test.funding, &test.assets),
        Err(CollectionError::Evidence(CaptureError::Storage(error))) if error.kind() == io::ErrorKind::NotFound)
    );
    assert!(source.pending.is_empty());
    assert!(lane.history.latest().unwrap().is_none());
    assert_eq!(
        retained_exchange(&lane.rpc_path, &lane.rpc)
            .receipt
            .block_hash,
        rpc_header(&short).hash
    );
    assert_eq!(fs::read_dir(moved_archive).unwrap().count(), 0);
    assert_eq!(fs::read_dir(&lane.history_path).unwrap().count(), 2);
}

const CRASH_READY: &str = "collection sync point reached";
const CRASH_ATTEMPT: Hash = [38; 32];

fn stop_at_collection_cut() -> ! {
    println!("{CRASH_READY}");
    io::stdout().flush().unwrap();
    loop {
        thread::park();
    }
}

#[test]
fn collection_crash_child() {
    let Ok(cut) = env::var("PTLC_COLLECTION_TEST_CUT") else {
        return;
    };
    let path = |name| PathBuf::from(env::var_os(name).unwrap());
    let test = scenario();
    let data = vectors();
    let anchor = pin(&data, "signed_anchor");
    let producers = crate::tests::signed_view_producers();
    let mut history = ViewHistory::open_pinned(
        &path("PTLC_COLLECTION_TEST_HISTORY"),
        anchor,
        producer_policy(anchor, &producers),
        None,
    )
    .unwrap();
    let journal =
        RecoveryJournal::open_for_review(&path("PTLC_COLLECTION_TEST_JOURNAL"), &test.terms)
            .unwrap();
    let rpc = ExchangeArchive::open(&path("PTLC_COLLECTION_TEST_RPC")).unwrap();
    let captures = CaptureArchive::open(&path("PTLC_COLLECTION_TEST_CAPTURES")).unwrap();
    let window = transcript(&data, "signed_extension");
    let short: Value = serde_json::from_slice(&test.short.create).unwrap();
    let selected = selected_create(&short);
    let mut script = opening(anchor.anchor, &window, 2);
    script.extend([
        account(FIRST_ID + 3, selected.create, &short),
        close(&window),
    ]);
    let mut source = Source {
        source: anchor.source_id,
        pending: script,
        archive: &rpc,
    };
    let plan = CollectionPlan {
        expected_tip: producers[1].momentum,
        first_request_id: FIRST_ID,
        short: Some(selected),
        long: None,
    };
    let mut collection =
        Collection::with_read_only_journal(&journal, &mut history, &rpc, &captures);

    match cut.as_str() {
        "reference" => {
            let (_pending, _) = collection
                .prepare_attempt(
                    &mut source,
                    CRASH_ATTEMPT,
                    plan,
                    &test.funding,
                    &test.assets,
                    false,
                )
                .unwrap();
            assert!(source.pending.is_empty());
            stop_at_collection_cut();
        }
        "manifest" => {
            let (_pending, _) = collection
                .stage_attempt(
                    &mut source,
                    CRASH_ATTEMPT,
                    plan,
                    &test.funding,
                    &test.assets,
                    false,
                )
                .unwrap();
            assert!(source.pending.is_empty());
            stop_at_collection_cut();
        }
        "checkpoint" => {
            collection
                .observe_attempt(
                    &mut source,
                    CRASH_ATTEMPT,
                    plan,
                    &test.funding,
                    &test.assets,
                )
                .unwrap();
            assert!(source.pending.is_empty());
            stop_at_collection_cut();
        }
        _ => panic!("unknown collection cut"),
    }
}

#[test]
fn sigkill_at_collection_sync_points_recovers_the_exact_manifest() {
    for (cut, has_manifest, committed) in [
        ("reference", false, false),
        ("manifest", true, false),
        ("checkpoint", true, true),
    ] {
        let test = scenario();
        let journal_path = directory();
        drop(test.journal_at(&journal_path));
        let data = vectors();
        let Lane {
            rpc_path,
            capture_path,
            history_path,
            rpc,
            captures,
            mut history,
            anchor,
            producers,
        } = lane(&data);
        let prior = history
            .append(FIRST_ID, &transcript(&data, "signed_first"))
            .unwrap();
        let log = history_path.join("views-v1.log");
        let baseline = fs::read(&log).unwrap();
        drop(history);

        let mut child = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "exchange::tests::collection::collection_crash_child",
                "--nocapture",
            ])
            .env("PTLC_COLLECTION_TEST_CUT", cut)
            .env("PTLC_COLLECTION_TEST_HISTORY", &history_path)
            .env("PTLC_COLLECTION_TEST_JOURNAL", &journal_path)
            .env("PTLC_COLLECTION_TEST_RPC", &rpc_path)
            .env("PTLC_COLLECTION_TEST_CAPTURES", &capture_path)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (ready, observed) = mpsc::channel();
        let reader = thread::spawn(move || {
            let reached = BufReader::new(stdout)
                .lines()
                .map_while(Result::ok)
                .any(|line| line == CRASH_READY);
            let _ = ready.send(reached);
        });
        let synced = observed.recv_timeout(Duration::from_secs(10)).ok() == Some(true);
        let refused = synced
            && matches!(ViewHistory::open_pinned_for_review(&history_path, anchor,
            producer_policy(anchor, &producers), Some(prior.digest)),
            Err(view_history::Error::Storage(error)) if error.kind() == io::ErrorKind::WouldBlock);
        let killed = child.kill();
        let status = child.wait().unwrap();
        reader.join().unwrap();
        assert!(synced, "collection missed the {cut} sync point");
        killed.unwrap();
        assert_eq!(status.signal(), Some(9));
        assert!(refused);

        let raw_at_reopen = fs::read(&log).unwrap();
        assert!(raw_at_reopen.starts_with(&baseline));
        assert_eq!(
            raw_at_reopen.len(),
            baseline.len() + if committed { 64 } else { 0 }
        );
        let journal = RecoveryJournal::open_for_review(&journal_path, &test.terms).unwrap();
        let mut reviewed = ViewHistory::open_pinned_for_review(
            &history_path,
            anchor,
            producer_policy(anchor, &producers),
            Some(prior.digest),
        )
        .unwrap();
        let short: Value = serde_json::from_slice(&test.short.create).unwrap();
        let plan = || CollectionPlan {
            expected_tip: producers[1].momentum,
            first_request_id: FIRST_ID,
            short: Some(selected_create(&short)),
            long: None,
        };
        let attempt_path = capture_path.join(format!("{}.ncollect", hex(&CRASH_ATTEMPT)));
        let original_attempt = fs::read(&attempt_path).unwrap();
        if !has_manifest {
            let preview = captures
                .preview_attempt(
                    &rpc,
                    &journal,
                    &reviewed,
                    CRASH_ATTEMPT,
                    &plan(),
                    &test.funding,
                    &test.assets,
                )
                .unwrap();
            assert!(preview.is_none());
            assert_eq!(fs::read_dir(&capture_path).unwrap().count(), 1);
            assert_eq!(fs::read_dir(&rpc_path).unwrap().count(), 1);
            drop(reviewed);

            let mut history = ViewHistory::open_pinned(
                &history_path,
                anchor,
                producer_policy(anchor, &producers),
                Some(prior.digest),
            )
            .unwrap();
            let mut collection =
                Collection::with_read_only_journal(&journal, &mut history, &rpc, &captures);
            assert!(matches!(
                collection.finish_attempt(CRASH_ATTEMPT, &plan(), &test.funding, &test.assets),
                Err(CollectionError::Attempt(
                    crate::exchange::CollectionAttemptError::Incomplete
                ))
            ));
            assert_eq!(fs::read(&log).unwrap(), baseline);

            let window = transcript(&data, "signed_extension");
            let mut script = opening(anchor.anchor, &window, 2);
            script.extend([
                account(FIRST_ID + 3, selected_create(&short).create, &short),
                close(&window),
            ]);
            let mut source = Source {
                source: anchor.source_id,
                pending: script,
                archive: &rpc,
            };
            let (pending, identical) = collection
                .stage_attempt(
                    &mut source,
                    [39; 32],
                    plan(),
                    &test.funding,
                    &test.assets,
                    false,
                )
                .unwrap();
            drop(pending);
            assert!(source.pending.is_empty());
            assert!(
                capture_path
                    .join(format!("{}.nswap", hex(&identical.digest)))
                    .is_file()
            );
            assert_eq!(fs::read(&attempt_path).unwrap(), original_attempt);
            assert_eq!(fs::read(&log).unwrap(), baseline);
            drop(history);
            reviewed = ViewHistory::open_pinned_for_review(
                &history_path,
                anchor,
                producer_policy(anchor, &producers),
                Some(prior.digest),
            )
            .unwrap();
        }
        let preview = captures
            .preview_attempt(
                &rpc,
                &journal,
                &reviewed,
                CRASH_ATTEMPT,
                &plan(),
                &test.funding,
                &test.assets,
            )
            .unwrap()
            .unwrap();
        let manifest = preview.retained.digest;
        assert_eq!(preview.already_recorded, committed);
        assert_eq!(preview.retained.checkpoint.tip, producers[1].momentum);
        assert_eq!(
            preview.current_head,
            Some(if committed {
                preview.retained.checkpoint.digest
            } else {
                prior.digest
            })
        );
        assert_eq!(fs::read(&log).unwrap(), raw_at_reopen);
        drop(reviewed);

        let mut history = ViewHistory::open_pinned(
            &history_path,
            anchor,
            producer_policy(anchor, &producers),
            Some(prior.digest),
        )
        .unwrap();
        let mut collection =
            Collection::with_read_only_journal(&journal, &mut history, &rpc, &captures);
        let (finished, already_recorded) = collection
            .finish_attempt(CRASH_ATTEMPT, &plan(), &test.funding, &test.assets)
            .unwrap();
        assert_eq!(already_recorded, committed);
        assert_eq!(finished.digest, manifest);
        assert_eq!(finished.checkpoint, preview.retained.checkpoint);
        assert_eq!(finished.observation, preview.retained.observation);
        let raw_at_finish = fs::read(&log).unwrap();
        assert_eq!(raw_at_finish.len(), baseline.len() + 64);
        assert!(raw_at_finish.starts_with(&raw_at_reopen));
        let (repeated, already_recorded) = collection
            .finish_attempt(CRASH_ATTEMPT, &plan(), &test.funding, &test.assets)
            .unwrap();
        assert!(already_recorded);
        assert_eq!(repeated.digest, manifest);
        assert_eq!(fs::read(&log).unwrap(), raw_at_finish);
        assert_eq!(
            fs::read_dir(&capture_path).unwrap().count(),
            if has_manifest { 2 } else { 3 }
        );
        assert_eq!(fs::read(&attempt_path).unwrap(), original_attempt);
        assert_eq!(journal.status().unwrap(), Status::LongOriginalRetained);
    }
}
