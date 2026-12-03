use std::{
    env, fs,
    io::{BufRead, BufReader},
    process::{Command, Stdio},
    thread,
};

use serde_json::{Value, json};

use super::*;
use crate::tests::{directory, fixed_hex, fixture};

const FIRST_ID: u64 = 19;

fn vectors() -> Value {
    fixture(include_bytes!("../../fixtures/nom_momentum_view_v1.json"),
        "5402cb361ce54cdfb9d24096386c733cb657f9c33bdddaf15f24e49d84c74717")
}

fn pin(vectors: &Value, anchor: &str) -> AnchorPin {
    let a = &vectors[anchor];
    AnchorPin { source_id: [1; 32], chain_id: 69,
        anchor: MomentumId { height: a["height"].as_str().unwrap().parse().unwrap(), hash: fixed_hex(&a["hash_hex"]) } }
}

fn transcript(data: &Value, view: &str) -> Transcript {
    let blocks: Vec<_> = data["views"][view].as_array().unwrap().iter()
        .map(|id| data["records"][id.as_str().unwrap()].clone()).collect();
    let tip = blocks.last().unwrap();
    let reply = |id: u64, result: &Value| serde_json::to_vec(&json!({"jsonrpc":"2.0","id":id,"result":result})).unwrap();
    Transcript { frontier_before: reply(FIRST_ID, tip),
        momentums: Some(reply(FIRST_ID+1, &json!({"count":tip["height"],"list":blocks}))),
        frontier_after: reply(FIRST_ID+2, tip) }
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
    let first = history.append(FIRST_ID, &transcript(&data, "signed_first")).unwrap();
    let len = history.log_size as u64;
    let latest = history.append(FIRST_ID, &transcript(&data, "signed_extension")).unwrap();
    drop(history);
    let log_path = path.join(LOG_NAME);
    let file = fs::OpenOptions::new().write(true).open(log_path).unwrap();
    file.set_len(len).unwrap();
    file.sync_all().unwrap();
    drop(file);
    assert!(matches!(ViewHistory::open(&path, pin, Some(latest.digest)), Err(Error::MissingCheckpoint)));
    let recovered = ViewHistory::open(&path, pin, Some(first.digest)).unwrap();
    assert_eq!(recovered.latest().unwrap().unwrap().0, first);
}

#[test]
fn rejects_unverified_views_and_refuses_a_corrupted_snapshot() {
    let data = vectors();
    let other = directory();
    let mut bogus = ViewHistory::create(&other, pin(&data, "anchor")).unwrap();
    assert!(matches!(bogus.append(FIRST_ID, &transcript(&data, "baseline")),
        Err(Error::View(crate::view::Error::MomentumSignature))));
    assert!(bogus.latest().unwrap().is_none());
    assert_eq!(fs::read_dir(&other).unwrap().count(), 1);

    let pin = pin(&data, "signed_anchor");
    let path = directory();
    let mut history = ViewHistory::create(&path, pin).unwrap();
    let head = history.append(FIRST_ID, &transcript(&data, "signed_first")).unwrap();
    let snapshot = history.directory.digest_path(&head.snapshot, "nview");
    drop(history);
    let mut raw = fs::read(&snapshot).unwrap();
    raw[0] ^= 1;
    fs::write(&snapshot, &raw).unwrap();
    assert!(matches!(ViewHistory::open(&path, pin, Some(head.digest)), Err(Error::InvalidSnapshot)));
    assert_eq!(fs::read(snapshot).unwrap(), raw);
}

#[test]
fn history_crash_child() {
    let Some(path) = env::var_os("PTLC_VIEW_HISTORY_TEST_DIR") else { return; };
    let vectors = vectors();
    let mut history = ViewHistory::open(Path::new(&path), pin(&vectors, "signed_anchor"), None).unwrap();
    history.append_with(FIRST_ID, &transcript(&vectors, "signed_extension"), || {
        println!("view snapshot synced");
        io::stdout().flush().unwrap();
        loop { thread::park(); }
    }).unwrap();
}

#[test]
fn kill_after_snapshot_sync_reopens_the_prior_head_and_can_reuse_the_capture() {
    let data = vectors();
    let pin = pin(&data, "signed_anchor");
    let path = directory();
    let mut history = ViewHistory::create(&path, pin).unwrap();
    let first = history.append(FIRST_ID, &transcript(&data, "signed_first")).unwrap();
    drop(history);
    let mut child = Command::new(env::current_exe().unwrap())
        .args(["--exact", "view_history::tests::history_crash_child", "--nocapture"])
        .env("PTLC_VIEW_HISTORY_TEST_DIR", &path)
        .stdout(Stdio::piped())
        .spawn().unwrap();
    let stdout = child.stdout.take().unwrap();
    let synced = BufReader::new(stdout).lines().any(|line| line.unwrap() == "view snapshot synced");
    child.kill().unwrap();
    assert!(!child.wait().unwrap().success());
    assert!(synced);

    let mut history = ViewHistory::open(&path, pin, Some(first.digest)).unwrap();
    assert_eq!(history.latest().unwrap().unwrap().0, first);
    assert_eq!(fs::read_dir(&path).unwrap().count(), 3);
    let next = history.append(FIRST_ID, &transcript(&data, "signed_extension")).unwrap();
    assert_eq!(next.relation_to_previous, Some(Relation::Extension));
    assert_eq!(fs::read_dir(&path).unwrap().count(), 3);
}

#[test]
fn refuses_a_torn_checkpoint_without_truncating_it() {
    let vectors = vectors();
    let pin = pin(&vectors, "signed_anchor");
    let path = directory();
    let mut owner = ViewHistory::create(&path, pin).unwrap();
    let checkpoint = owner.append(FIRST_ID, &transcript(&vectors, "signed_first")).unwrap();
    drop(owner);
    let log = path.join(LOG_NAME);
    let mut file = fs::OpenOptions::new().append(true).open(&log).unwrap();
    file.write_all(&[1, 2, 3]).unwrap();
    file.sync_all().unwrap();
    drop(file);
    let raw = fs::read(&log).unwrap();
    assert!(matches!(ViewHistory::open(&path, pin, Some(checkpoint.digest)), Err(Error::InvalidHistory)));
    assert_eq!(fs::read(log).unwrap(), raw);
}
