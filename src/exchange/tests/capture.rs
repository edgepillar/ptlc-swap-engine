use std::{
    env, fs,
    io::{BufRead, BufReader, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::Path,
    process::{Command, Stdio},
    thread,
};

use sha2::{Digest, Sha256};

use super::*;
use crate::view_history::tests::{FIRST_ID, pin, transcript, vectors};
use crate::{
    account_rpc,
    archive::ExchangeArchive,
    scan::{self, ObservationSource, Receipt},
};

fn object_name(body: &[u8]) -> String {
    format!("{:x}.nblock", Sha256::digest(body))
}

struct AccountSource<'a> {
    source_id: [u8; 32],
    archive: &'a ExchangeArchive,
    reply: Vec<u8>,
    reads: usize,
}

impl ObservationSource for AccountSource<'_> {
    fn source_id(&self) -> [u8; 32] {
        self.source_id
    }

    fn read(&mut self, exact_request: &[u8], limit: usize) -> std::io::Result<Vec<u8>> {
        scan::validate_read(exact_request)?;
        assert!(self.reply.len() <= limit);
        self.reads += 1;
        Ok(self.reply.clone())
    }

    fn retain_match(
        &mut self,
        receipt: &Receipt,
        request: &[u8],
        reply: &[u8],
    ) -> std::io::Result<()> {
        self.archive.retain(receipt, request, reply)
    }
}

fn read_account(
    archive: &ExchangeArchive,
    source_id: [u8; 32],
    request_id: u64,
    body: &Value,
) -> Receipt {
    let selected = account_rpc::Selection {
        source_id,
        request_id,
        block_hash: fixed_hex(&body["hash"]),
    };
    let mut source = AccountSource {
        source_id,
        archive,
        reads: 0,
        reply: wire(&json!({"jsonrpc":"2.0","id":request_id,"result":body})),
    };
    let retained = account_rpc::fetch(&mut source, selected).unwrap().unwrap();
    assert_eq!(source.reads, 1);
    assert_eq!(retained.body, wire(body));
    retained.receipt
}

#[test]
fn receipt_manifest_reconciles_via_exact_reads_without_copying_account_bodies() {
    let test = scenario();
    let journal = test.journal();
    let data = vectors();
    let pin = pin(&data, "signed_anchor");
    let history_path = directory();
    let mut history = ViewHistory::create(&history_path, pin).unwrap();
    let previous = history
        .append(FIRST_ID, &transcript(&data, "signed_first"))
        .unwrap();
    let rpc_path = directory();
    let rpc_archive = ExchangeArchive::open(&rpc_path).unwrap();
    let create = serde_json::from_slice(&test.short.create).unwrap();
    let send = read_account(&rpc_archive, pin.source_id, 40, &create);
    let withdraw = read_account(&rpc_archive, pin.source_id, 41, &test.short.unlock_receive);
    let capture_path = directory();
    let archive = CaptureArchive::open(&capture_path).unwrap();
    let evidence = RpcEvidence {
        short: Some(RpcLegEvidence {
            create: send.digest(),
            create_receive: None,
            unlock_receive: Some(withdraw.digest()),
            recipient_receive: None,
        }),
        long: None,
    };
    let selected = archive
        .retain_rpc_at(
            &rpc_archive,
            &journal,
            &history,
            &previous.digest,
            &test.funding,
            &test.assets,
            evidence,
        )
        .unwrap();
    assert_eq!(fs::read_dir(&rpc_path).unwrap().count(), 2);
    assert_eq!(fs::read_dir(&capture_path).unwrap().count(), 1);
    let head = history
        .append(FIRST_ID, &transcript(&data, "signed_extension"))
        .unwrap();
    drop(history);
    let history = ViewHistory::open(&history_path, pin, Some(head.digest)).unwrap();
    let reopened_rpc = ExchangeArchive::open(&rpc_path).unwrap();
    let reopened = CaptureArchive::open(&capture_path).unwrap();
    let replay = reopened
        .reconcile_rpc(
            &reopened_rpc,
            &journal,
            &history,
            &selected.digest,
            &test.funding,
            &test.assets,
        )
        .unwrap();
    assert_eq!((replay.previous, replay.head), (previous, head));
    assert_eq!(replay.transition.previous, selected.observation);
    assert_eq!(replay.transition.relation, Relation::Extension);
    assert!(matches!(
        reopened.reconcile(
            &journal,
            &history,
            &selected.digest,
            &test.funding,
            &test.assets
        ),
        Err(CaptureError::Manifest)
    ));

    // Unreferenced bodies cannot stand in for a changed RPC exchange.
    let path = rpc_path.join(format!("{}.nrpc", hex(&withdraw.digest())));
    let mut altered = fs::read(&path).unwrap();
    *altered.last_mut().unwrap() ^= 1;
    fs::write(&path, &altered).unwrap();
    assert!(matches!(
        reopened.reconcile_rpc(
            &reopened_rpc,
            &journal,
            &history,
            &selected.digest,
            &test.funding,
            &test.assets
        ),
        Err(CaptureError::AccountRead(account_rpc::Error::Retention(_)))
    ));
    assert_eq!(fs::read(path).unwrap(), altered);
}

#[test]
fn rejects_a_receipt_from_a_different_view_source_even_for_the_same_hash() {
    let test = scenario();
    let journal = test.journal();
    let data = vectors();
    let mut history = ViewHistory::create(&directory(), pin(&data, "signed_anchor")).unwrap();
    let head = history
        .append(FIRST_ID, &transcript(&data, "signed_first"))
        .unwrap();
    let rpc_archive = ExchangeArchive::open(&directory()).unwrap();
    let foreign = read_account(
        &rpc_archive,
        [9; 32],
        40,
        &serde_json::from_slice(&test.short.create).unwrap(),
    );
    let path = directory();
    let archive = CaptureArchive::open(&path).unwrap();
    let evidence = RpcEvidence {
        short: Some(RpcLegEvidence {
            create: foreign.digest(),
            create_receive: None,
            unlock_receive: None,
            recipient_receive: None,
        }),
        long: None,
    };
    assert!(matches!(
        archive.retain_rpc_at(
            &rpc_archive,
            &journal,
            &history,
            &head.digest,
            &test.funding,
            &test.assets,
            evidence
        ),
        Err(CaptureError::AccountRead(
            account_rpc::Error::SourceMismatch
        ))
    ));
    assert_eq!(fs::read_dir(path).unwrap().count(), 0);
}

#[test]
fn lookup_refuses_a_changed_child_even_when_the_reply_advertises_the_selected_hash() {
    let test = scenario();
    let mut block = test.short.unlock_receive;
    let selected = account_rpc::Selection {
        source_id: [1; 32],
        request_id: 42,
        block_hash: fixed_hex(&block["hash"]),
    };
    block["descendantBlocks"][0]["amount"] = Value::from("201");
    let path = directory();
    let archive = ExchangeArchive::open(&path).unwrap();
    let mut source = AccountSource {
        source_id: [1; 32],
        archive: &archive,
        reads: 0,
        reply: wire(&json!({"jsonrpc":"2.0","id":42,"result":block})),
    };
    assert!(matches!(
        account_rpc::fetch(&mut source, selected),
        Err(account_rpc::Error::BlockHash)
    ));
    assert_eq!(fs::read_dir(path).unwrap().count(), 0);
}

#[test]
fn lookup_distinguishes_missing_reply_data_from_id_and_source_mismatches() {
    let path = directory();
    let archive = ExchangeArchive::open(&path).unwrap();
    let selected = account_rpc::Selection {
        source_id: [1; 32],
        request_id: 42,
        block_hash: [2; 32],
    };
    let mut source = AccountSource {
        source_id: [9; 32],
        archive: &archive,
        reads: 0,
        reply: wire(&json!({"jsonrpc":"2.0","id":999,"result":null})),
    };
    assert!(matches!(
        account_rpc::fetch(&mut source, selected),
        Err(account_rpc::Error::SourceMismatch)
    ));
    assert_eq!(source.reads, 0);
    source.source_id = selected.source_id;
    assert!(matches!(
        account_rpc::fetch(&mut source, selected),
        Err(account_rpc::Error::Envelope(scan::ScanError::ReplyBinding))
    ));
    source.reply = wire(&json!({"jsonrpc":"2.0","id":42,"result":null}));
    assert!(account_rpc::fetch(&mut source, selected).unwrap().is_none());
    assert_eq!(fs::read_dir(path).unwrap().count(), 0);
}

#[test]
fn resolution_manifest_replays_claim_and_reclaim_receipts_after_restart() {
    let test = scenario();
    let journal = test.journal();
    let data = vectors();
    let pin = pin(&data, "signed_anchor");
    let history_path = directory();
    let mut history = ViewHistory::create(&history_path, pin).unwrap();
    let first = history
        .append(FIRST_ID, &transcript(&data, "signed_first"))
        .unwrap();
    let rpc_path = directory();
    let rpc = ExchangeArchive::open(&rpc_path).unwrap();
    let create = read_account(
        &rpc,
        pin.source_id,
        80,
        &serde_json::from_slice(&test.short.create).unwrap(),
    );
    let unlock_receive = read_account(&rpc, pin.source_id, 81, &test.short.unlock_receive);
    let reclaim = read_account(&rpc, pin.source_id, 82, &unsigned_reclaim_for_short(&test));
    let archived_vm = fixture(
        include_bytes!("../../../fixtures/nom_reclaim_v1.json"),
        "09f931fff72cb7fe0c119936fa70f7cc9e9569be78065e899c02a9f66813cadd",
    );
    let refund = read_account(&rpc, pin.source_id, 83, &archived_vm["refund"]);
    let evidence = ResolutionRpcEvidence {
        short: Some(ResolutionRpcLegEvidence {
            unlock: RpcLegEvidence {
                create: create.digest(),
                create_receive: None,
                unlock_receive: Some(unlock_receive.digest()),
                recipient_receive: None,
            },
            reclaim: Some(ReclaimReceipts {
                send: reclaim.digest(),
                contract_receive: Some(refund.digest()),
                funder_receive: None,
            }),
        }),
        long: None,
    };
    let capture_path = directory();
    let capture = CaptureArchive::open(&capture_path).unwrap();
    let retained = capture
        .retain_resolution_at(
            &rpc,
            &journal,
            &history,
            &first.digest,
            &test.funding,
            &test.assets,
            evidence,
        )
        .unwrap();
    assert_eq!(retained.checkpoint, first);
    assert_eq!(fs::read_dir(&capture_path).unwrap().count(), 1);
    assert_eq!(fs::read_dir(&rpc_path).unwrap().count(), 4);
    let head = history
        .append(FIRST_ID, &transcript(&data, "signed_extension"))
        .unwrap();
    drop(history);

    let history = ViewHistory::open(&history_path, pin, Some(head.digest)).unwrap();
    let rpc = ExchangeArchive::open(&rpc_path).unwrap();
    let capture = CaptureArchive::open(&capture_path).unwrap();
    let replay = capture
        .reconcile_resolution(
            &rpc,
            &journal,
            &history,
            &retained.digest,
            &test.funding,
            &test.assets,
        )
        .unwrap();
    assert_eq!(
        (replay.baseline, replay.head, replay.relation),
        (first, head, Relation::Extension)
    );
    assert_eq!(replay.previous, retained.observation);
    let short = replay.current.short.unwrap();
    assert_eq!(short.resolution, resolution::Resolution::Unresolved);
    assert_eq!(
        short.reclaim,
        Some(crate::reclaim::Progress::AwaitingFundingAcceptance)
    );
    assert!(matches!(
        capture.reconcile_rpc(
            &rpc,
            &journal,
            &history,
            &retained.digest,
            &test.funding,
            &test.assets
        ),
        Err(CaptureError::Manifest)
    ));

    let path = rpc_path.join(format!("{}.nrpc", hex(&refund.digest())));
    let mut raw = fs::read(&path).unwrap();
    *raw.last_mut().unwrap() ^= 1;
    fs::write(&path, &raw).unwrap();
    assert!(matches!(
        capture.reconcile_resolution(
            &rpc,
            &journal,
            &history,
            &retained.digest,
            &test.funding,
            &test.assets
        ),
        Err(CaptureError::AccountRead(account_rpc::Error::Retention(_)))
    ));
    assert_eq!(fs::read(path).unwrap(), raw);
}

#[test]
fn resolution_manifest_refuses_candidate_substitution_without_pinning_unselected_legs() {
    let test = scenario();
    let data = vectors();
    let pin = pin(&data, "signed_anchor");
    let mut history = ViewHistory::create(&directory(), pin).unwrap();
    let head = history
        .append(FIRST_ID, &transcript(&data, "signed_first"))
        .unwrap();
    let rpc = ExchangeArchive::open(&directory()).unwrap();
    let create = read_account(
        &rpc,
        pin.source_id,
        90,
        &serde_json::from_slice(&test.short.create).unwrap(),
    );
    let capture = CaptureArchive::open(&directory()).unwrap();
    let archive = |journal: &RecoveryJournal<'_>| {
        capture
            .retain_resolution_at(
                &rpc,
                journal,
                &history,
                &head.digest,
                &test.funding,
                &test.assets,
                ResolutionRpcEvidence {
                    short: Some(ResolutionRpcLegEvidence {
                        unlock: RpcLegEvidence {
                            create: create.digest(),
                            create_receive: None,
                            unlock_receive: None,
                            recipient_receive: None,
                        },
                        reclaim: None,
                    }),
                    long: None,
                },
            )
            .unwrap()
    };

    let mut journal = RecoveryJournal::create(&directory(), &test.terms).unwrap();
    let before = archive(&journal);
    journal
        .recover(ShortObservation {
            selection: test.short.selection(),
            receipt_digest: [8; 32],
        })
        .unwrap();
    assert!(matches!(
        capture.reconcile_resolution(
            &rpc,
            &journal,
            &history,
            &before.digest,
            &test.funding,
            &test.assets
        ),
        Err(CaptureError::CandidateSelection)
    ));
    let after_short = archive(&journal);
    assert_ne!(before.digest, after_short.digest);
    assert_eq!(
        after_short.capture_journal_checkpoint,
        Some(journal.checkpoint().unwrap())
    );
    journal.retain_long(test.long.selection()).unwrap();
    let after_long = archive(&journal);
    assert_ne!(after_long.digest, after_short.digest);
    assert_eq!(
        after_long.capture_journal_checkpoint,
        Some(journal.checkpoint().unwrap())
    );
    assert_eq!(after_short.observation, after_long.observation);
    assert!(
        capture
            .reconcile_resolution(
                &rpc,
                &journal,
                &history,
                &after_short.digest,
                &test.funding,
                &test.assets
            )
            .is_ok()
    );

    let mut other = RecoveryJournal::create(&directory(), &test.terms).unwrap();
    other
        .recover(ShortObservation {
            selection: test.short.selection(),
            receipt_digest: [9; 32],
        })
        .unwrap();
    assert!(matches!(
        capture.reconcile_resolution(
            &rpc,
            &other,
            &history,
            &after_short.digest,
            &test.funding,
            &test.assets
        ),
        Err(CaptureError::JournalSelection)
    ));
}

#[test]
fn resolution_manifest_refuses_a_foreign_reclaim_read_before_retention() {
    let test = scenario();
    let journal = test.journal();
    let data = vectors();
    let pin = pin(&data, "signed_anchor");
    let mut history = ViewHistory::create(&directory(), pin).unwrap();
    let head = history
        .append(FIRST_ID, &transcript(&data, "signed_first"))
        .unwrap();
    let rpc = ExchangeArchive::open(&directory()).unwrap();
    let create = read_account(
        &rpc,
        pin.source_id,
        90,
        &serde_json::from_slice(&test.short.create).unwrap(),
    );
    let reclaim = read_account(&rpc, [9; 32], 91, &unsigned_reclaim_for_short(&test));
    let path = directory();
    let capture = CaptureArchive::open(&path).unwrap();
    let evidence = ResolutionRpcEvidence {
        short: Some(ResolutionRpcLegEvidence {
            unlock: RpcLegEvidence {
                create: create.digest(),
                create_receive: None,
                unlock_receive: None,
                recipient_receive: None,
            },
            reclaim: Some(ReclaimReceipts {
                send: reclaim.digest(),
                contract_receive: None,
                funder_receive: None,
            }),
        }),
        long: None,
    };
    assert!(matches!(
        capture.retain_resolution_at(
            &rpc,
            &journal,
            &history,
            &head.digest,
            &test.funding,
            &test.assets,
            evidence
        ),
        Err(CaptureError::AccountRead(
            account_rpc::Error::SourceMismatch
        ))
    ));
    assert_eq!(fs::read_dir(path).unwrap().count(), 0);
}

fn producer_pins(pin: crate::view_history::AnchorPin) -> view::ProducerPins {
    let selection = view::Selection {
        source_id: pin.source_id,
        chain_id: pin.chain_id,
        anchor: pin.anchor,
        first_request_id: FIRST_ID,
    };
    view::ProducerPins::new(selection, &crate::tests::signed_view_producers()).unwrap()
}

#[test]
fn archived_review_requires_the_selected_head_producers_and_clock_bounds() {
    use resolution::review;

    let test = scenario();
    let journal = test.journal();
    let data = vectors();
    let pin = pin(&data, "signed_anchor");
    let producers = producer_pins(pin);
    let path = directory();
    let mut history = ViewHistory::create_pinned(&path, pin, producers.clone()).unwrap();
    let first = history
        .append(FIRST_ID, &transcript(&data, "signed_first"))
        .unwrap();
    let archive_path = directory();
    let capture = CaptureArchive::open(&archive_path).unwrap();
    let rpc_path = directory();
    let rpc = ExchangeArchive::open(&rpc_path).unwrap();
    let create = read_account(
        &rpc,
        pin.source_id,
        90,
        &serde_json::from_slice(&test.short.create).unwrap(),
    );
    let evidence = ResolutionRpcEvidence {
        short: Some(ResolutionRpcLegEvidence {
            unlock: RpcLegEvidence {
                create: create.digest(),
                create_receive: None,
                unlock_receive: None,
                recipient_receive: None,
            },
            reclaim: None,
        }),
        long: None,
    };
    let retained = capture
        .retain_resolution_at(
            &rpc,
            &journal,
            &history,
            &first.digest,
            &test.funding,
            &test.assets,
            evidence,
        )
        .unwrap();
    let head = history
        .append(FIRST_ID, &transcript(&data, "signed_extension"))
        .unwrap();
    drop(history);
    let history =
        ViewHistory::open_pinned(&path, pin, producers.clone(), Some(head.digest)).unwrap();
    let rpc = ExchangeArchive::open(&rpc_path).unwrap();
    let capture = CaptureArchive::open(&archive_path).unwrap();
    let policy = review::Policy {
        expected_head: head.digest,
        producer_selection: producers.digest(),
        reference_time: 706,
        maximum_age_seconds: 4,
        minimum_successors: 1,
    };
    let evaluate = |policy| {
        capture.review_resolution(
            &rpc,
            &journal,
            &history,
            &retained.digest,
            policy,
            &test.funding,
            &test.assets,
        )
    };
    let reviewed = evaluate(policy).unwrap();
    assert_eq!(
        (
            reviewed.reconciliation.baseline,
            reviewed.reconciliation.head
        ),
        (first, head)
    );
    assert_eq!((reviewed.tip_timestamp, reviewed.age_seconds), (702, 4));
    assert_eq!(
        reviewed.short.unwrap(),
        review::LegDepth {
            payout: review::Depth::Unobserved,
            credit: review::Depth::Unobserved
        }
    );
    assert!(matches!(
        evaluate(review::Policy {
            reference_time: 707,
            ..policy
        }),
        Err(CaptureError::ResolutionReview(review::Error::StaleTip {
            age_seconds: 5
        }))
    ));
    assert!(matches!(
        evaluate(review::Policy {
            reference_time: 701,
            ..policy
        }),
        Err(CaptureError::ResolutionReview(review::Error::FutureTip {
            timestamp: 702
        }))
    ));
    assert!(matches!(
        evaluate(review::Policy {
            producer_selection: [9; 32],
            ..policy
        }),
        Err(CaptureError::ResolutionReview(
            review::Error::ProducerSelection
        ))
    ));
    assert!(
        matches!(evaluate(review::Policy { expected_head: first.digest, ..policy }),
        Err(CaptureError::ResolutionReview(review::Error::HeadMismatch { recorded })) if recorded == head.digest)
    );
}

#[test]
fn exact_head_review_refuses_a_coherent_restored_prefix() {
    use resolution::review;

    let test = scenario();
    let journal = test.journal();
    let data = vectors();
    let pin = pin(&data, "signed_anchor");
    let producers = producer_pins(pin);
    let mut live = ViewHistory::create_pinned(&directory(), pin, producers.clone()).unwrap();
    let before = live
        .append(FIRST_ID, &transcript(&data, "signed_first"))
        .unwrap();
    let head = live
        .append(FIRST_ID, &transcript(&data, "signed_extension"))
        .unwrap();
    let restored_path = directory();
    let mut restored = ViewHistory::create_pinned(&restored_path, pin, producers.clone()).unwrap();
    let old = restored
        .append(FIRST_ID, &transcript(&data, "signed_first"))
        .unwrap();
    assert_eq!(old, before);
    drop(restored);
    let restored =
        ViewHistory::open_pinned(&restored_path, pin, producers.clone(), Some(before.digest))
            .unwrap();
    let policy = review::Policy {
        expected_head: head.digest,
        producer_selection: producers.digest(),
        reference_time: 702,
        maximum_age_seconds: 10,
        minimum_successors: 1,
    };
    assert!(
        matches!(review::evaluate(&journal, &restored, &before.digest, policy, &test.funding, &test.assets, None, None),
        Err(review::Error::HeadMismatch { recorded }) if recorded == before.digest)
    );
}

#[test]
fn exact_head_review_refuses_unpinned_history_even_at_a_matching_head() {
    use resolution::review;

    let test = scenario();
    let journal = test.journal();
    let data = vectors();
    let pin = pin(&data, "signed_anchor");
    let producers = producer_pins(pin);
    let mut history = ViewHistory::create(&directory(), pin).unwrap();
    let first = history
        .append(FIRST_ID, &transcript(&data, "signed_first"))
        .unwrap();
    let policy = review::Policy {
        expected_head: first.digest,
        producer_selection: producers.digest(),
        reference_time: 702,
        maximum_age_seconds: 10,
        minimum_successors: 1,
    };
    assert!(matches!(
        review::evaluate(
            &journal,
            &history,
            &first.digest,
            policy,
            &test.funding,
            &test.assets,
            None,
            None
        ),
        Err(review::Error::ProducerSelection)
    ));
}

#[test]
fn deduplicates_exact_bodies_across_checkpoints_and_replays_after_reopen() {
    let test = scenario();
    let journal = test.journal();
    let data = vectors();
    let pin = pin(&data, "signed_anchor");
    let path = directory();
    let mut history = ViewHistory::create(&path, pin).unwrap();
    let previous = history
        .append(FIRST_ID, &transcript(&data, "signed_first"))
        .unwrap();
    let archive_path = directory();
    let archive = CaptureArchive::open(&archive_path).unwrap();
    // Whitespace is part of the captured body even when parsed fields are identical.
    let mut body = test.short.create.clone();
    body.extend(b" \n");
    let payout = wire(&test.short.unlock_receive);
    let proof = LegEvidence {
        create: &body,
        ..test.short.proof(&payout)
    };
    let first = archive
        .retain_at(
            &journal,
            &history,
            &previous.digest,
            &test.funding,
            &test.assets,
            Some(proof),
            None,
        )
        .unwrap();
    assert_eq!(first.checkpoint, previous);
    assert!(matches!(
        first.observation.short.unwrap().funding,
        funding::Observation::SendOutsideView(_)
    ));
    assert_eq!(
        fs::read(archive_path.join(object_name(&body))).unwrap(),
        body
    );
    let head = history
        .append(FIRST_ID, &transcript(&data, "signed_extension"))
        .unwrap();
    let second = archive
        .retain_at(
            &journal,
            &history,
            &head.digest,
            &test.funding,
            &test.assets,
            Some(proof),
            None,
        )
        .unwrap();
    assert_ne!(first.digest, second.digest);
    assert_eq!(fs::read_dir(&archive_path).unwrap().count(), 5);
    drop(archive);
    drop(history);

    let history = ViewHistory::open(&path, pin, Some(head.digest)).unwrap();
    let archive = CaptureArchive::open(&archive_path).unwrap();
    let replay = archive
        .reconcile(
            &journal,
            &history,
            &first.digest,
            &test.funding,
            &test.assets,
        )
        .unwrap();
    assert_eq!(replay.previous, previous);
    assert_eq!(replay.head, head);
    assert_eq!(replay.transition.relation, Relation::Extension);
    assert_eq!(replay.transition.previous, first.observation);
    assert_eq!(replay.transition.current, second.observation);
    assert_eq!(journal.status().unwrap(), Status::LongOriginalRetained);
}

#[test]
fn rejects_a_torn_object_without_replacing_it() {
    let test = scenario();
    let journal = test.journal();
    let data = vectors();
    let mut history = ViewHistory::create(&directory(), pin(&data, "signed_anchor")).unwrap();
    let checkpoint = history
        .append(FIRST_ID, &transcript(&data, "signed_first"))
        .unwrap();
    let archive_path = directory();
    let archive = CaptureArchive::open(&archive_path).unwrap();
    let payout = wire(&test.short.unlock_receive);
    let proof = test.short.proof(&payout);
    let retain = || {
        archive.retain_at(
            &journal,
            &history,
            &checkpoint.digest,
            &test.funding,
            &test.assets,
            Some(proof),
            None,
        )
    };
    let retained = retain().unwrap();
    let object = archive_path.join(object_name(&payout));
    let prefix = &payout[..payout.len() - 1];
    fs::write(&object, prefix).unwrap();
    assert!(matches!(
        archive.reconcile(
            &journal,
            &history,
            &retained.digest,
            &test.funding,
            &test.assets
        ),
        Err(CaptureError::Digest)
    ));
    assert!(
        matches!(retain(), Err(CaptureError::Storage(error)) if error.kind() == std::io::ErrorKind::InvalidData)
    );
    assert_eq!(fs::read(object).unwrap(), prefix);
}

#[test]
fn rejects_other_terms_or_an_uncommitted_baseline_and_bounds_unreached_bodies() {
    let test = scenario();
    let journal = test.journal();
    let data = vectors();
    let mut history = ViewHistory::create(&directory(), pin(&data, "signed_anchor")).unwrap();
    let checkpoint = history
        .append(FIRST_ID, &transcript(&data, "signed_first"))
        .unwrap();
    let archive_path = directory();
    let archive = CaptureArchive::open(&archive_path).unwrap();
    let payout = wire(&test.short.unlock_receive);
    let proof = test.short.proof(&payout);
    let oversized = vec![0; rpc::MAX_CAPTURE_BYTES + 1];
    let malformed = LegEvidence {
        unlock_receive: Some(&oversized),
        ..proof
    };
    assert!(matches!(
        archive.retain_at(
            &journal,
            &history,
            &checkpoint.digest,
            &test.funding,
            &test.assets,
            Some(malformed),
            None
        ),
        Err(CaptureError::Rpc(_))
    ));
    assert!(matches!(
        archive.retain_at(
            &journal,
            &history,
            &checkpoint.snapshot,
            &test.funding,
            &test.assets,
            Some(proof),
            None
        ),
        Err(CaptureError::History(
            view_history::Error::MissingCheckpoint
        ))
    ));
    assert_eq!(fs::read_dir(&archive_path).unwrap().count(), 0);

    let retained = archive
        .retain_at(
            &journal,
            &history,
            &checkpoint.digest,
            &test.funding,
            &test.assets,
            Some(proof),
            None,
        )
        .unwrap();
    let terms = PreparedTerms::new(&crate::tests::fixtures().terms).unwrap();
    let other = RecoveryJournal::create(&directory(), &terms).unwrap();
    assert!(matches!(
        archive.reconcile(
            &other,
            &history,
            &retained.digest,
            &test.funding,
            &test.assets
        ),
        Err(CaptureError::Agreement)
    ));
    assert_eq!(fs::read_dir(&archive_path).unwrap().count(), 4);
}

#[test]
fn capture_crash_child() {
    let Some(root) = env::var_os("PTLC_CAPTURE_TEST_ROOT") else {
        return;
    };
    let root = Path::new(&root);
    let test = scenario();
    let journal = RecoveryJournal::open(&root.join("recovery"), &test.terms).unwrap();
    let data = vectors();
    let history =
        ViewHistory::open(&root.join("history"), pin(&data, "signed_anchor"), None).unwrap();
    let head = history.latest().unwrap().unwrap().0;
    let archive = CaptureArchive::open(&root.join("captures")).unwrap();
    archive
        .retain_at(
            &journal,
            &history,
            &head.digest,
            &test.funding,
            &test.assets,
            Some(test.short.proof(&wire(&test.short.unlock_receive))),
            None,
        )
        .unwrap();
    println!("account captures synced");
    std::io::stdout().flush().unwrap();
    loop {
        thread::park();
    }
}

#[test]
fn recovers_an_exact_capture_after_kill_before_the_reference_is_delivered() {
    let root = directory();
    for child in ["recovery", "history", "captures"] {
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700).create(root.join(child)).unwrap();
    }
    let test = scenario();
    let data = vectors();
    let pin = pin(&data, "signed_anchor");
    let mut history = ViewHistory::create(&root.join("history"), pin).unwrap();
    let head = history
        .append(FIRST_ID, &transcript(&data, "signed_first"))
        .unwrap();
    drop(history);
    drop(RecoveryJournal::create(&root.join("recovery"), &test.terms).unwrap());

    let mut child = Command::new(env::current_exe().unwrap())
        .args([
            "--exact",
            "exchange::tests::capture::capture_crash_child",
            "--nocapture",
        ])
        .env("PTLC_CAPTURE_TEST_ROOT", &root)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let synced = BufReader::new(stdout)
        .lines()
        .any(|line| line.unwrap() == "account captures synced");
    child.kill().unwrap();
    assert!(!child.wait().unwrap().success());
    assert!(synced);

    let archive_path = root.join("captures");
    let manifest = fs::read_dir(&archive_path)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().and_then(|extension| extension.to_str()) == Some("nswap"))
        .unwrap();
    let inode = fs::metadata(&manifest).unwrap().ino();
    let journal = RecoveryJournal::open(&root.join("recovery"), &test.terms).unwrap();
    let history = ViewHistory::open(&root.join("history"), pin, Some(head.digest)).unwrap();
    let archive = CaptureArchive::open(&archive_path).unwrap();
    let reference = archive
        .retain_at(
            &journal,
            &history,
            &head.digest,
            &test.funding,
            &test.assets,
            Some(test.short.proof(&wire(&test.short.unlock_receive))),
            None,
        )
        .unwrap();
    assert_eq!(
        manifest,
        archive_path.join(format!("{}.nswap", hex(&reference.digest)))
    );
    assert_eq!(fs::metadata(&manifest).unwrap().ino(), inode);
    assert_eq!(
        archive
            .reconcile(
                &journal,
                &history,
                &reference.digest,
                &test.funding,
                &test.assets
            )
            .unwrap()
            .head,
        head
    );
    assert_eq!(journal.status().unwrap(), Status::Empty);
}
