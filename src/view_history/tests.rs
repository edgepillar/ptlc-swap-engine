use std::{
    env, fs,
    io::{BufRead, BufReader},
    process::{Command, Stdio},
    thread,
};

use serde_json::{Value, json};

use super::*;
use crate::tests::{directory, fixed_hex, fixture, signed_view_producers};

pub(crate) const FIRST_ID: u64 = 19;

pub(crate) fn vectors() -> Value {
    fixture(
        include_bytes!("../../fixtures/nom_momentum_view_v1.json"),
        "5402cb361ce54cdfb9d24096386c733cb657f9c33bdddaf15f24e49d84c74717",
    )
}

pub(crate) fn pin(vectors: &Value, anchor: &str) -> AnchorPin {
    let a = &vectors[anchor];
    AnchorPin {
        source_id: [1; 32],
        chain_id: 69,
        anchor: MomentumId {
            height: a["height"].as_str().unwrap().parse().unwrap(),
            hash: fixed_hex(&a["hash_hex"]),
        },
    }
}

pub(crate) fn transcript(data: &Value, view: &str) -> Transcript {
    let blocks: Vec<_> = data["views"][view]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| data["records"][id.as_str().unwrap()].clone())
        .collect();
    let tip = blocks.last().unwrap();
    let reply = |id: u64, result: &Value| {
        serde_json::to_vec(&json!({"jsonrpc":"2.0","id":id,"result":result})).unwrap()
    };
    Transcript {
        frontier_before: reply(FIRST_ID, tip),
        momentums: Some(reply(
            FIRST_ID + 1,
            &json!({"count":tip["height"],"list":blocks}),
        )),
        frontier_after: reply(FIRST_ID + 2, tip),
    }
}

#[test]
fn history_owner_releases_the_log_lock_before_a_duplicate_closes() {
    let data = vectors();
    let pin = pin(&data, "signed_anchor");
    let path = directory();
    let mut history = ViewHistory::create(&path, pin).unwrap();
    let checkpoint = history
        .append(FIRST_ID, &transcript(&data, "signed_first"))
        .unwrap();
    let duplicate = history.log.try_clone().unwrap();
    assert!(matches!(ViewHistory::open(&path, pin, None),
        Err(Error::Storage(error)) if error.kind() == io::ErrorKind::WouldBlock));

    drop(history);
    let history = ViewHistory::open(&path, pin, Some(checkpoint.digest)).unwrap();
    assert_eq!(history.latest().unwrap().unwrap().0, checkpoint);
    drop(duplicate);
    assert!(matches!(ViewHistory::open(&path, pin, None),
        Err(Error::Storage(error)) if error.kind() == io::ErrorKind::WouldBlock));
}

#[test]
fn reopens_complete_views_and_reuses_identical_snapshots() {
    let data = vectors();
    let pin = pin(&data, "signed_anchor");
    let path = directory();
    let first = transcript(&data, "signed_first");
    let next = transcript(&data, "signed_extension");
    let mut history = ViewHistory::create(&path, pin).unwrap();
    assert!(ViewHistory::open(&path, pin, None).is_err());
    let a = history.append(FIRST_ID, &first).unwrap();
    assert_eq!(a.relation_to_previous, None);
    assert_eq!(history.append(FIRST_ID, &first).unwrap(), a);
    let b = history.append(FIRST_ID, &next).unwrap();
    assert_eq!(b.relation_to_previous, Some(Relation::Extension));
    drop(history);

    let mut history = ViewHistory::open(&path, pin, Some(a.digest)).unwrap();
    assert_eq!(history.latest().unwrap().unwrap().0, b);
    let (recorded, verified) = history.checked_view(&a.digest).unwrap();
    assert_eq!(recorded, a);
    assert_eq!(verified.tip(), a.tip);
    thread::scope(|scope| {
        let left = scope.spawn(|| history.checked_view(&a.digest).unwrap().0);
        let right = scope.spawn(|| history.checked_view(&b.digest).unwrap().0);
        assert_eq!(left.join().unwrap(), a);
        assert_eq!(right.join().unwrap(), b);
    });
    assert!(matches!(
        history.checked_view(&a.snapshot),
        Err(Error::MissingCheckpoint)
    ));
    let (id, body) = history.retained_transcript(&a.snapshot).unwrap();
    assert_eq!(id, FIRST_ID);
    assert_eq!(body.frontier_before, first.frontier_before);
    assert_eq!(body.momentums, first.momentums);
    assert_eq!(body.frontier_after, first.frontier_after);
    let c = history.append(FIRST_ID, &first).unwrap();
    assert_eq!(c.snapshot, a.snapshot);
    assert_ne!(c.digest, a.digest);
    assert_eq!(c.relation_to_previous, Some(Relation::ShorterPrefix));
    assert_eq!(fs::read_dir(&path).unwrap().count(), 3);
    drop(history);
    let history = ViewHistory::open(&path, pin, Some(b.digest)).unwrap();
    assert_eq!(history.latest().unwrap().unwrap().0, c);
}

#[test]
fn refuses_an_older_valid_prefix_against_an_independent_checkpoint() {
    let data = vectors();
    let pin = pin(&data, "signed_anchor");
    let path = directory();
    let mut history = ViewHistory::create(&path, pin).unwrap();
    let first = history
        .append(FIRST_ID, &transcript(&data, "signed_first"))
        .unwrap();
    let len = history.log_size as u64;
    let latest = history
        .append(FIRST_ID, &transcript(&data, "signed_extension"))
        .unwrap();
    drop(history);
    let log_path = path.join(LOG_NAME);
    let file = fs::OpenOptions::new().write(true).open(log_path).unwrap();
    file.set_len(len).unwrap();
    file.sync_all().unwrap();
    drop(file);
    assert!(matches!(
        ViewHistory::open(&path, pin, Some(latest.digest)),
        Err(Error::MissingCheckpoint)
    ));
    let recovered = ViewHistory::open(&path, pin, Some(first.digest)).unwrap();
    assert_eq!(recovered.latest().unwrap().unwrap().0, first);
}

#[test]
fn rejects_unverified_views_and_refuses_a_corrupted_snapshot() {
    let data = vectors();
    let other = directory();
    let mut bogus = ViewHistory::create(&other, pin(&data, "anchor")).unwrap();
    assert!(matches!(
        bogus.append(FIRST_ID, &transcript(&data, "baseline")),
        Err(Error::View(crate::view::Error::MomentumSignature))
    ));
    assert!(bogus.latest().unwrap().is_none());
    assert_eq!(fs::read_dir(&other).unwrap().count(), 1);

    let pin = pin(&data, "signed_anchor");
    let path = directory();
    let mut history = ViewHistory::create(&path, pin).unwrap();
    let head = history
        .append(FIRST_ID, &transcript(&data, "signed_first"))
        .unwrap();
    let snapshot = history.directory.digest_path(&head.snapshot, "nview");
    drop(history);
    let mut raw = fs::read(&snapshot).unwrap();
    raw[0] ^= 1;
    fs::write(&snapshot, &raw).unwrap();
    assert!(matches!(
        ViewHistory::open(&path, pin, Some(head.digest)),
        Err(Error::InvalidSnapshot)
    ));
    assert_eq!(fs::read(snapshot).unwrap(), raw);
}

#[test]
fn history_crash_child() {
    let Some(path) = env::var_os("PTLC_VIEW_HISTORY_TEST_DIR") else {
        return;
    };
    let vectors = vectors();
    let mut history =
        ViewHistory::open(Path::new(&path), pin(&vectors, "signed_anchor"), None).unwrap();
    history
        .append_with(FIRST_ID, &transcript(&vectors, "signed_extension"), || {
            println!("view snapshot synced");
            io::stdout().flush().unwrap();
            loop {
                thread::park();
            }
        })
        .unwrap();
}

#[test]
fn kill_after_snapshot_sync_reopens_the_prior_head_and_can_reuse_the_capture() {
    let data = vectors();
    let pin = pin(&data, "signed_anchor");
    let path = directory();
    let mut history = ViewHistory::create(&path, pin).unwrap();
    let first = history
        .append(FIRST_ID, &transcript(&data, "signed_first"))
        .unwrap();
    drop(history);
    let mut child = Command::new(env::current_exe().unwrap())
        .args([
            "--exact",
            "view_history::tests::history_crash_child",
            "--nocapture",
        ])
        .env("PTLC_VIEW_HISTORY_TEST_DIR", &path)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let synced = BufReader::new(stdout)
        .lines()
        .any(|line| line.unwrap() == "view snapshot synced");
    child.kill().unwrap();
    assert!(!child.wait().unwrap().success());
    assert!(synced);

    let mut history = ViewHistory::open(&path, pin, Some(first.digest)).unwrap();
    assert_eq!(history.latest().unwrap().unwrap().0, first);
    assert_eq!(fs::read_dir(&path).unwrap().count(), 3);
    let raw = snapshot_bytes(FIRST_ID, &transcript(&data, "signed_extension"));
    let orphan = Sha256::digest(raw).into();
    let would_be_checkpoint = checkpoint_digest(&first.digest, &orphan);
    assert!(history.retained_transcript(&orphan).is_ok());
    assert!(matches!(
        history.checked_view(&would_be_checkpoint),
        Err(Error::MissingCheckpoint)
    ));
    let next = history
        .append(FIRST_ID, &transcript(&data, "signed_extension"))
        .unwrap();
    assert_eq!(next.relation_to_previous, Some(Relation::Extension));
    assert_eq!(fs::read_dir(&path).unwrap().count(), 3);
}

#[test]
fn checked_view_refuses_a_same_length_change_to_an_open_log() {
    let data = vectors();
    let path = directory();
    let mut history = ViewHistory::create(&path, pin(&data, "signed_anchor")).unwrap();
    let checkpoint = history
        .append(FIRST_ID, &transcript(&data, "signed_first"))
        .unwrap();
    let mut raw = fs::read(&history.path).unwrap();
    *raw.last_mut().unwrap() ^= 1;
    fs::write(&history.path, &raw).unwrap();
    assert!(matches!(
        history.checked_view(&checkpoint.digest),
        Err(Error::InvalidHistory)
    ));
    assert_eq!(fs::read(&history.path).unwrap(), raw);
}

#[test]
fn refuses_a_torn_checkpoint_without_truncating_it() {
    let vectors = vectors();
    let pin = pin(&vectors, "signed_anchor");
    let path = directory();
    let mut owner = ViewHistory::create(&path, pin).unwrap();
    let checkpoint = owner
        .append(FIRST_ID, &transcript(&vectors, "signed_first"))
        .unwrap();
    drop(owner);
    let log = path.join(LOG_NAME);
    let mut file = fs::OpenOptions::new().append(true).open(&log).unwrap();
    file.write_all(&[1, 2, 3]).unwrap();
    file.sync_all().unwrap();
    drop(file);
    let raw = fs::read(&log).unwrap();
    assert!(matches!(
        ViewHistory::open(&path, pin, Some(checkpoint.digest)),
        Err(Error::InvalidHistory)
    ));
    assert_eq!(fs::read(log).unwrap(), raw);

    let source = directory();
    let producer_pins =
        ProducerPins::new(pin.selection(FIRST_ID), &signed_view_producers()).unwrap();
    let mut owner = ViewHistory::create_pinned(&source, pin, producer_pins.clone()).unwrap();
    let first = owner
        .append(FIRST_ID, &transcript(&vectors, "signed_first"))
        .unwrap();
    let log = source.join(LOG_NAME);
    let prefix = fs::read(&log).unwrap();
    let second = owner
        .append(FIRST_ID, &transcript(&vectors, "signed_extension"))
        .unwrap();
    drop(owner);
    let complete = fs::read(&log).unwrap();
    let recovered = directory().join("recovered-view");
    {
        let full = HistoryRecovery::open(&source, pin, producer_pins.clone(), Some(second.digest))
            .unwrap();
        let inspected = full.inspect();
        assert_eq!(inspected.trailing_bytes, 0);
        assert!(matches!(
            full.recover_copy(RecoveryTarget {
                directory: &recovered,
                log_sha256: inspected.log_sha256,
                expected_tail: second.digest
            }),
            Err(Error::NoIncompleteRecord)
        ));
    }
    assert!(!recovered.exists());
    let torn = &complete[..prefix.len() + 19];
    fs::write(&log, torn).unwrap();
    assert!(matches!(
        HistoryRecovery::open(&source, pin, producer_pins.clone(), Some(second.digest)),
        Err(Error::MissingCheckpoint)
    ));
    {
        let checked =
            HistoryRecovery::open(&source, pin, producer_pins.clone(), Some(first.digest)).unwrap();
        let inspected = checked.inspect();
        assert_eq!(inspected.head, Some(first));
        assert_eq!(inspected.records, 1);
        assert_eq!(inspected.trailing_bytes, 19);
        let copied = checked
            .recover_copy(RecoveryTarget {
                directory: &recovered,
                log_sha256: inspected.log_sha256,
                expected_tail: first.digest,
            })
            .unwrap();
        assert!(copied.pending.is_none());
        assert_eq!(fs::read(recovered.join(LOG_NAME)).unwrap(), prefix);
        assert_eq!(fs::read_dir(&recovered).unwrap().count(), 2);
        assert_eq!(
            ViewHistory::open_pinned_for_review(
                &recovered,
                pin,
                producer_pins.clone(),
                Some(first.digest)
            )
            .unwrap()
            .checked_view(&first.digest)
            .unwrap()
            .0,
            first
        );
        assert_eq!(fs::read(&log).unwrap(), torn);
    }
    let mut invalid = torn.to_vec();
    invalid[prefix.len() - 1] ^= 1;
    fs::write(&log, &invalid).unwrap();
    assert!(matches!(
        HistoryRecovery::open(&source, pin, producer_pins, Some(first.digest)),
        Err(Error::InvalidHistory)
    ));
    assert_eq!(fs::read(&log).unwrap(), invalid);
}

#[test]
fn pinned_history_requires_the_original_producer_selection_on_reopen_and_replay() {
    let data = vectors();
    let pin = pin(&data, "signed_anchor");
    let selected = pin.selection(FIRST_ID);
    let pins = signed_view_producers();
    let policy = ProducerPins::new(selected, &pins).unwrap();
    let path = directory();
    let mut history = ViewHistory::create_pinned(&path, pin, policy.clone()).unwrap();
    let first = history
        .append(FIRST_ID, &transcript(&data, "signed_first"))
        .unwrap();
    let head = history
        .append(FIRST_ID, &transcript(&data, "signed_extension"))
        .unwrap();
    drop(history);

    assert!(matches!(
        ViewHistory::open(&path, pin, Some(head.digest)),
        Err(Error::InvalidHistory)
    ));
    let subset = ProducerPins::new(selected, &pins[..1]).unwrap();
    assert!(matches!(
        ViewHistory::open_pinned(&path, pin, subset, Some(first.digest)),
        Err(Error::InvalidHistory)
    ));
    let history = ViewHistory::open_pinned(&path, pin, policy.clone(), Some(head.digest)).unwrap();
    assert_eq!(history.latest().unwrap().unwrap().0, head);
    assert_eq!(
        history
            .checked_view(&first.digest)
            .unwrap()
            .1
            .producer_selection_digest(),
        Some(policy.digest())
    );
    assert_eq!(
        history
            .checked_pair(&first.digest)
            .unwrap()
            .unwrap()
            .after
            .unwrap()
            .producer_selection_digest(),
        Some(policy.digest())
    );
}

#[test]
fn pinned_history_refuses_to_append_a_view_with_a_valid_unpinned_frontier() {
    let data = vectors();
    let pin = pin(&data, "signed_anchor");
    let pins = signed_view_producers();
    let path = directory();
    let policy = ProducerPins::new(pin.selection(FIRST_ID), &pins[..1]).unwrap();
    let mut history = ViewHistory::create_pinned(&path, pin, policy).unwrap();
    let first = history
        .append(FIRST_ID, &transcript(&data, "signed_first"))
        .unwrap();
    assert!(
        matches!(history.append(FIRST_ID, &transcript(&data, "signed_extension")),
        Err(Error::View(crate::view::Error::MissingProducerPin(id))) if id == pins[1].momentum)
    );
    assert_eq!(history.latest().unwrap().unwrap().0, first);
    assert_eq!(fs::read_dir(path).unwrap().count(), 2);
}

#[test]
fn signed_rollback_preserves_archived_contract_header_membership() {
    use crate::view::{AccountMembership, MembershipChange};

    let source = fixture(
        include_bytes!("../../fixtures/nom_signed_rollback_membership_v1.json"),
        "dff6fcad3dc3b8fec79f6da538a4c55749d1b1f108502db69de57df0fbfa6f2e",
    );
    let views = vectors();
    assert_eq!(source["source"]["sha256"], views["signed_source_sha256"]);
    let momentum_id = |row: &Value| MomentumId {
        height: row["height"].as_str().unwrap().parse().unwrap(),
        hash: fixed_hex(&row["hash_hex"]),
    };
    let anchor = pin(&views, "signed_anchor");
    let policy = ProducerPins::new(anchor.selection(FIRST_ID), &signed_view_producers()).unwrap();
    let path = directory();
    let mut writer = ViewHistory::create_pinned(&path, anchor, policy.clone()).unwrap();
    let before = writer
        .append(FIRST_ID, &transcript(&views, "signed_extension"))
        .unwrap();
    let after = writer
        .append(FIRST_ID, &transcript(&views, "signed_first"))
        .unwrap();
    assert_eq!(before.tip, momentum_id(&source["before_rollback"]));
    assert_eq!(after.tip, momentum_id(&source["after_first_pop"]));
    assert_eq!(after.relation_to_previous, Some(Relation::ShorterPrefix));

    let unsigned = &source["unsigned_after_second_pop"];
    assert_eq!(unsigned["height"].as_u64(), Some(anchor.anchor.height));
    assert_eq!(fixed_hex::<32>(&unsigned["hash"]), anchor.anchor.hash);
    let reply =
        |id| serde_json::to_vec(&json!({"jsonrpc":"2.0","id":id,"result":unsigned})).unwrap();
    let second_pop = Transcript {
        frontier_before: reply(FIRST_ID),
        momentums: None,
        frontier_after: reply(FIRST_ID + 1),
    };
    let log = path.join(LOG_NAME);
    let retained_log = fs::read(&log).unwrap();
    let rejected = writer.append(FIRST_ID, &second_pop);
    assert!(
        matches!(rejected, Err(Error::View(crate::view::Error::MomentumHash))),
        "{rejected:?}"
    );
    assert_eq!(writer.latest().unwrap().unwrap().0, after);
    assert_eq!(fs::read_dir(&path).unwrap().count(), 3);
    drop(writer);

    let review =
        ViewHistory::open_pinned_for_review(&path, anchor, policy, Some(after.digest)).unwrap();
    let headers = source["contract_headers"].as_array().unwrap();
    assert_eq!(headers.len(), 2);
    for row in headers {
        let header = &row["header"];
        let header = AccountHeader {
            address: fixed_hex(&header["address_hex"]),
            height: header["height"].as_str().unwrap().parse().unwrap(),
            hash: fixed_hex(&header["hash_hex"]),
        };
        let included = AccountMembership::Included {
            momentum: after.tip,
        };
        assert_eq!(
            review
                .reconcile_header(&before.digest, &after.digest, &header)
                .unwrap(),
            MembershipChange {
                relation: Relation::ShorterPrefix,
                before: included,
                after: included
            }
        );
    }
    assert_eq!(fs::read(log).unwrap(), retained_log);
}

#[test]
fn pinned_history_reviewers_share_access_and_exclude_writers() {
    let data = vectors();
    let pin = pin(&data, "signed_anchor");
    let policy = ProducerPins::new(pin.selection(FIRST_ID), &signed_view_producers()).unwrap();
    let path = directory();
    let mut writer = ViewHistory::create_pinned(&path, pin, policy.clone()).unwrap();
    let head = writer
        .append(FIRST_ID, &transcript(&data, "signed_first"))
        .unwrap();
    assert!(
        matches!(ViewHistory::open_pinned_for_review(&path, pin, policy.clone(), Some(head.digest)),
        Err(Error::Storage(error)) if error.kind() == io::ErrorKind::WouldBlock)
    );
    drop(writer);

    let first =
        ViewHistory::open_pinned_for_review(&path, pin, policy.clone(), Some(head.digest)).unwrap();
    let second =
        ViewHistory::open_pinned_for_review(&path, pin, policy.clone(), Some(head.digest)).unwrap();
    assert_eq!(first.history().checked_view(&head.digest).unwrap().0, head);
    assert_eq!(second.history().latest().unwrap().unwrap().0, head);
    assert!(
        matches!(ViewHistory::open_pinned(&path, pin, policy.clone(), Some(head.digest)),
        Err(Error::Storage(error)) if error.kind() == io::ErrorKind::WouldBlock)
    );
    drop(first);
    drop(second);
    assert!(ViewHistory::open_pinned(&path, pin, policy, Some(head.digest)).is_ok());
}
