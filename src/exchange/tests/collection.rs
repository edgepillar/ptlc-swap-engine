use std::{collections::VecDeque, fs, io};

use super::*;
use crate::{archive::ExchangeArchive, scan::{MAX_REPLY_BYTES, ObservationSource, Receipt, validate_read}, view::Transcript,
    view_history::tests::{FIRST_ID, pin, transcript, vectors}};

struct Source<'a> {
    source: Hash,
    pending: VecDeque<(Value, Vec<u8>)>,
    archive: &'a ExchangeArchive,
}

impl ObservationSource for Source<'_> {
    fn source_id(&self) -> Hash { self.source }

    fn read(&mut self, request: &[u8], limit: usize) -> io::Result<Vec<u8>> {
        validate_read(request)?;
        assert_eq!(limit, MAX_REPLY_BYTES);
        let (selected, reply) = self.pending.pop_front().expect("unexpected capture request");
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
    (request, wire(&json!({"jsonrpc":"2.0","id":id,"result":value})))
}

fn opening(anchor: MomentumId, transcript: &Transcript, count: u64) -> VecDeque<(Value, Vec<u8>)> {
    vec![(request(FIRST_ID, "ledger.getFrontierMomentum", json!([])), transcript.frontier_before.clone()),
        (request(FIRST_ID + 1, "ledger.getMomentumsByHeight", json!([anchor.height + 1, count])),
            transcript.momentums.clone().unwrap())].into()
}

fn close(transcript: &Transcript) -> (Value, Vec<u8>) {
    (request(FIRST_ID + 2, "ledger.getFrontierMomentum", json!([])), transcript.frontier_after.clone())
}

struct Lane {
    rpc_path: std::path::PathBuf,
    capture_path: std::path::PathBuf,
    rpc: ExchangeArchive,
    captures: CaptureArchive,
    history: ViewHistory,
    anchor: crate::view_history::AnchorPin,
    producers: [view::ProducerPin; 2],
}

fn lane(data: &Value) -> Lane {
    let anchor = pin(data, "signed_anchor");
    let producers = crate::tests::signed_view_producers();
    let selection = view::Selection { source_id: anchor.source_id, chain_id: anchor.chain_id, anchor: anchor.anchor,
        first_request_id: FIRST_ID };
    let policy = view::ProducerPins::new(selection, &producers).unwrap();
    let rpc_path = directory();
    let capture_path = directory();
    Lane { rpc: ExchangeArchive::open(&rpc_path).unwrap(), captures: CaptureArchive::open(&capture_path).unwrap(),
        history: ViewHistory::create_pinned(&directory(), anchor, policy).unwrap(), rpc_path, capture_path,
        anchor, producers }
}

fn selected_create(value: &Value) -> LegBlocks {
    LegBlocks { create: rpc_header(value).hash, create_receive: None, unlock_receive: None,
        recipient_receive: None, reclaim: None }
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
    pending.extend([account(22, rpc_header(&short).hash, &short), account(23, rpc_header(short_unlock).hash, short_unlock),
        account(24, rpc_header(&long).hash, &long), close(&transcript)]);
    let mut source = Source { source: lane.anchor.source_id, pending, archive: &lane.rpc };
    let mut collection = Collection { journal: &journal, history: &mut lane.history, rpc_archive: &lane.rpc, captures: &lane.captures };
    let selected = CollectionPlan { expected_tip: lane.producers[1].momentum, first_request_id: FIRST_ID,
        short: Some(LegBlocks { unlock_receive: Some(rpc_header(short_unlock).hash), ..selected_create(&short) }),
        long: Some(selected_create(&long)) };
    let retained = collection.observe(&mut source, selected, &test.funding, &test.assets).unwrap();
    assert_eq!(retained.checkpoint.tip, lane.producers[1].momentum);
    assert!(source.pending.is_empty());
    assert_eq!(fs::read_dir(lane.rpc_path).unwrap().count(), 3);
    assert_eq!(fs::read_dir(lane.capture_path).unwrap().count(), 1);
    let (_, held) = lane.history.retained_transcript(&retained.checkpoint.snapshot).unwrap();
    assert_eq!(held.frontier_after, transcript.frontier_after);
    let review = lane.captures.reconcile_resolution(&lane.rpc, &journal, &lane.history,
        &retained.digest, &test.funding, &test.assets).unwrap();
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
    pending.extend([account(22, rpc_header(&short).hash, &short), close(&extension)]);
    let mut source = Source { source: lane.anchor.source_id, pending, archive: &lane.rpc };
    let mut collection = Collection { journal: &journal, history: &mut lane.history, rpc_archive: &lane.rpc, captures: &lane.captures };
    let selected = CollectionPlan { expected_tip: lane.producers[0].momentum, first_request_id: FIRST_ID,
        short: Some(selected_create(&short)), long: None };
    assert!(matches!(collection.observe(&mut source, selected, &test.funding, &test.assets),
        Err(CollectionError::View(view::Error::ChangedFrontier))));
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
    pending.extend([account(22, rpc_header(&short).hash, &short), account(23, missing, &Value::Null)]);
    let mut source = Source { source: lane.anchor.source_id, pending, archive: &lane.rpc };
    let mut collection = Collection { journal: &journal, history: &mut lane.history, rpc_archive: &lane.rpc, captures: &lane.captures };
    let selected = CollectionPlan { expected_tip: lane.producers[0].momentum, first_request_id: FIRST_ID,
        short: Some(LegBlocks { unlock_receive: Some(missing), ..selected_create(&short) }), long: None };
    assert!(matches!(collection.observe(&mut source, selected, &test.funding, &test.assets),
        Err(CollectionError::MissingBlock(hash)) if hash == missing));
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
    pending.extend([account(22, rpc_header(&other).hash, &other), close(&transcript)]);
    let mut source = Source { source: lane.anchor.source_id, pending, archive: &lane.rpc };
    let mut collection = Collection { journal: &journal, history: &mut lane.history, rpc_archive: &lane.rpc, captures: &lane.captures };
    let selected = CollectionPlan { expected_tip: lane.producers[0].momentum, first_request_id: FIRST_ID,
        short: Some(selected_create(&other)), long: None };
    assert!(matches!(collection.observe(&mut source, selected, &test.funding, &test.assets),
        Err(CollectionError::Evidence(CaptureError::Resolution(resolution::Error { leg: Leg::Short, .. })))));
    assert!(lane.history.latest().unwrap().is_none());
    assert_eq!(fs::read_dir(lane.capture_path).unwrap().count(), 0);
}
