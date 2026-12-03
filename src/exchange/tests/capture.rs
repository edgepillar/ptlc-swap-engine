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

fn object_name(body: &[u8]) -> String {
    format!("{:x}.nblock", Sha256::digest(body))
}

#[test]
fn deduplicates_exact_bodies_across_checkpoints_and_replays_after_reopen() {
    let test = scenario();
    let journal = test.journal();
    let data = vectors();
    let pin = pin(&data, "signed_anchor");
    let path = directory();
    let mut history = ViewHistory::create(&path, pin).unwrap();
    let previous = history.append(FIRST_ID, &transcript(&data, "signed_first")).unwrap();
    let archive_path = directory();
    let archive = CaptureArchive::open(&archive_path).unwrap();
    // Whitespace is part of the captured body even when parsed fields are identical.
    let mut body = test.short.create.clone();
    body.extend(b" \n");
    let payout = wire(&test.short.unlock_receive);
    let proof = LegEvidence { create: &body, ..test.short.proof(&payout) };
    let first = archive.retain_at(&journal, &history, &previous.digest, &test.funding, &test.assets, Some(proof), None).unwrap();
    assert_eq!(first.checkpoint, previous);
    assert!(matches!(first.observation.short.unwrap().funding, funding::Observation::SendOutsideView(_)));
    assert_eq!(fs::read(archive_path.join(object_name(&body))).unwrap(), body);
    let head = history.append(FIRST_ID, &transcript(&data, "signed_extension")).unwrap();
    let second = archive.retain_at(&journal, &history, &head.digest, &test.funding, &test.assets, Some(proof), None).unwrap();
    assert_ne!(first.digest, second.digest);
    assert_eq!(fs::read_dir(&archive_path).unwrap().count(), 5);
    drop(archive);
    drop(history);

    let history = ViewHistory::open(&path, pin, Some(head.digest)).unwrap();
    let archive = CaptureArchive::open(&archive_path).unwrap();
    let replay = archive.reconcile(&journal, &history, &first.digest, &test.funding, &test.assets).unwrap();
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
    let checkpoint = history.append(FIRST_ID, &transcript(&data, "signed_first")).unwrap();
    let archive_path = directory();
    let archive = CaptureArchive::open(&archive_path).unwrap();
    let payout = wire(&test.short.unlock_receive);
    let proof = test.short.proof(&payout);
    let retain = || archive.retain_at(&journal, &history, &checkpoint.digest, &test.funding, &test.assets, Some(proof), None);
    let retained = retain().unwrap();
    let object = archive_path.join(object_name(&payout));
    let prefix = &payout[..payout.len() - 1];
    fs::write(&object, prefix).unwrap();
    assert!(matches!(archive.reconcile(&journal, &history, &retained.digest, &test.funding, &test.assets), Err(CaptureError::Digest)));
    assert!(matches!(retain(), Err(CaptureError::Storage(error)) if error.kind() == std::io::ErrorKind::InvalidData));
    assert_eq!(fs::read(object).unwrap(), prefix);
}

#[test]
fn rejects_other_terms_or_an_uncommitted_baseline_and_bounds_unreached_bodies() {
    let test = scenario();
    let journal = test.journal();
    let data = vectors();
    let mut history = ViewHistory::create(&directory(), pin(&data, "signed_anchor")).unwrap();
    let checkpoint = history.append(FIRST_ID, &transcript(&data, "signed_first")).unwrap();
    let archive_path = directory();
    let archive = CaptureArchive::open(&archive_path).unwrap();
    let payout = wire(&test.short.unlock_receive);
    let proof = test.short.proof(&payout);
    let oversized = vec![0; rpc::MAX_CAPTURE_BYTES + 1];
    let malformed = LegEvidence { unlock_receive: Some(&oversized), ..proof };
    assert!(matches!(archive.retain_at(&journal, &history, &checkpoint.digest, &test.funding, &test.assets,
        Some(malformed), None), Err(CaptureError::Rpc(_))));
    assert!(matches!(archive.retain_at(&journal, &history, &checkpoint.snapshot, &test.funding, &test.assets,
        Some(proof), None), Err(CaptureError::History(view_history::Error::MissingCheckpoint))));
    assert_eq!(fs::read_dir(&archive_path).unwrap().count(), 0);

    let retained = archive.retain_at(&journal, &history, &checkpoint.digest, &test.funding, &test.assets,
        Some(proof), None).unwrap();
    let terms = PreparedTerms::new(&crate::tests::fixtures().terms).unwrap();
    let other = RecoveryJournal::create(&directory(), &terms).unwrap();
    assert!(matches!(archive.reconcile(&other, &history, &retained.digest, &test.funding, &test.assets), Err(CaptureError::Agreement)));
    assert_eq!(fs::read_dir(&archive_path).unwrap().count(), 4);
}

#[test]
fn capture_crash_child() {
    let Some(root) = env::var_os("PTLC_CAPTURE_TEST_ROOT") else { return; };
    let root = Path::new(&root);
    let test = scenario();
    let journal = RecoveryJournal::open(&root.join("recovery"), &test.terms).unwrap();
    let data = vectors();
    let history = ViewHistory::open(&root.join("history"), pin(&data, "signed_anchor"), None).unwrap();
    let head = history.latest().unwrap().unwrap().0;
    let archive = CaptureArchive::open(&root.join("captures")).unwrap();
    archive.retain_at(&journal, &history, &head.digest, &test.funding, &test.assets,
        Some(test.short.proof(&wire(&test.short.unlock_receive))), None).unwrap();
    println!("account captures synced");
    std::io::stdout().flush().unwrap();
    loop { thread::park(); }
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
    let head = history.append(FIRST_ID, &transcript(&data, "signed_first")).unwrap();
    drop(history);
    drop(RecoveryJournal::create(&root.join("recovery"), &test.terms).unwrap());

    let mut child = Command::new(env::current_exe().unwrap())
        .args(["--exact", "exchange::tests::capture::capture_crash_child", "--nocapture"])
        .env("PTLC_CAPTURE_TEST_ROOT", &root).stdout(Stdio::piped()).spawn().unwrap();
    let stdout = child.stdout.take().unwrap();
    let synced = BufReader::new(stdout).lines().any(|line| line.unwrap() == "account captures synced");
    child.kill().unwrap();
    assert!(!child.wait().unwrap().success());
    assert!(synced);

    let archive_path = root.join("captures");
    let manifest = fs::read_dir(&archive_path).unwrap().map(|entry| entry.unwrap().path())
        .find(|path| path.extension().and_then(|extension| extension.to_str()) == Some("nswap")).unwrap();
    let inode = fs::metadata(&manifest).unwrap().ino();
    let journal = RecoveryJournal::open(&root.join("recovery"), &test.terms).unwrap();
    let history = ViewHistory::open(&root.join("history"), pin, Some(head.digest)).unwrap();
    let archive = CaptureArchive::open(&archive_path).unwrap();
    let reference = archive.retain_at(&journal, &history, &head.digest, &test.funding, &test.assets,
        Some(test.short.proof(&wire(&test.short.unlock_receive))), None).unwrap();
    assert_eq!(manifest, archive_path.join(format!("{}.nswap", hex(&reference.digest))));
    assert_eq!(fs::metadata(&manifest).unwrap().ino(), inode);
    assert_eq!(archive.reconcile(&journal, &history, &reference.digest, &test.funding, &test.assets).unwrap().head, head);
    assert_eq!(journal.status().unwrap(), Status::Empty);
}
