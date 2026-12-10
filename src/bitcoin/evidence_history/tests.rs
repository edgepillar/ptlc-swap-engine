use std::{
    env, fs,
    io::{BufRead, BufReader, Read},
    os::unix::process::ExitStatusExt,
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

use super::*;
use crate::tests::directory;

const INITIAL: &[u8] = b"synthetic initial Bitcoin proof receipt\n";
const NEXT: &[u8] = b"synthetic next Bitcoin proof receipt\n";
const COMPARISON_BYTES: &[u8] = b"synthetic Bitcoin comparison receipt\n";
const PREFIX_BYTES: usize = 17;
const TEST_DIRECTORY: &str = "PTLC_BITCOIN_HISTORY_TEST_DIRECTORY";
const TEST_BOUNDARY: &str = "PTLC_BITCOIN_HISTORY_TEST_BOUNDARY";
const RECEIPT_FIXTURE: &str = "PTLC_BITCOIN_HISTORY_RECEIPT_FIXTURE";
const APPEND_TEST: &str = "bitcoin::evidence_history::tests::bitcoin_evidence_history_recovers_after_actual_process_death";
const COPY_TEST: &str = "bitcoin::evidence_history::tests::bitcoin_recovery_copy_publication_is_safe_after_actual_process_death";

fn transition() -> Transition<'static> {
    Transition {
        previous_proof: INITIAL,
        next_proof: NEXT,
        comparison: COMPARISON_BYTES,
    }
}

// A qualification run can supply receipts already checked by the CLI.
fn append_receipts(fixture: Option<&Path>) -> [Vec<u8>; 3] {
    let Some(directory) = fixture else {
        return [INITIAL.to_vec(), NEXT.to_vec(), COMPARISON_BYTES.to_vec()];
    };
    ["previous.bproof", "next.bproof", "comparison.bcmp"].map(|name| {
        let file = fs::File::open(directory.join(name)).unwrap();
        assert!(file.metadata().unwrap().is_file());
        let mut bytes = Vec::new();
        file.take((MAX_RECEIPT_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .unwrap();
        assert!(
            receipt_digest(&bytes).is_ok(),
            "invalid receipt length for {name}"
        );
        bytes
    })
}

fn fixture_transition([previous, next, comparison]: &[Vec<u8>; 3]) -> Transition<'_> {
    Transition {
        previous_proof: previous,
        next_proof: next,
        comparison,
    }
}

fn pause_before_acknowledgement() -> ! {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "\nbitcoin history boundary reached").unwrap();
    stdout.flush().unwrap();
    drop(stdout);
    let _ = io::stdin().read(&mut [0]).unwrap();
    panic!("child resumed before process termination");
}

fn run_child(root: &Path, receipts: &[Vec<u8>; 3]) -> ! {
    let mut history = History::open(root).unwrap();
    let pin = history.summary().unwrap().head.digest;
    match env::var(TEST_BOUNDARY).unwrap().as_str() {
        "receipts-retained" => {
            history
                .append_with(pin, fixture_transition(receipts), |_, _| {
                    pause_before_acknowledgement()
                })
                .unwrap();
        }
        "partial-record" => {
            history
                .append_with(pin, fixture_transition(receipts), |log, record| {
                    log.write_all(&record[..PREFIX_BYTES])?;
                    pause_before_acknowledgement()
                })
                .unwrap();
        }
        "record-synced" => {
            assert!(
                !history
                    .append(pin, fixture_transition(receipts))
                    .unwrap()
                    .already_recorded
            );
            pause_before_acknowledgement();
        }
        _ => panic!("unknown Bitcoin history test boundary"),
    }
    panic!("child returned before process termination");
}

fn kill_at_boundary(root: &Path, test: &str, boundary: &str) {
    let mut child = Command::new(env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .env(TEST_DIRECTORY, root)
        .env(TEST_BOUNDARY, boundary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (send_ready, receive_ready) = mpsc::channel();
    let reader = thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            if line.unwrap() == "bitcoin history boundary reached" {
                let _ = send_ready.send(());
                break;
            }
        }
    });

    let reached = receive_ready.recv_timeout(Duration::from_secs(15));
    let killed = child.kill();
    let status = child.wait().unwrap();
    reader.join().unwrap();
    assert!(
        reached.is_ok(),
        "child did not reach the {boundary} boundary"
    );
    killed.unwrap();
    assert_eq!(status.signal(), Some(libc::SIGKILL));
}

#[test]
fn bitcoin_evidence_history_recovers_after_actual_process_death() {
    let fixture = env::var_os(RECEIPT_FIXTURE).map(PathBuf::from);
    let receipts = append_receipts(fixture.as_deref());
    if let Some(root) = env::var_os(TEST_DIRECTORY) {
        run_child(Path::new(&root), &receipts);
    }

    for boundary in ["receipts-retained", "partial-record", "record-synced"] {
        let root = if let Some(fixture) = &fixture {
            let path = fixture.join(boundary);
            DirBuilder::new().mode(0o700).create(&path).unwrap();
            path
        } else {
            directory()
        };
        let inputs = fixture_transition(&receipts);
        let history = History::create(&root, inputs.previous_proof).unwrap();
        let initial = history.summary().unwrap().head;
        let log_path = history.path.clone();
        let initial_bytes = history.log_bytes.clone();
        let next_sha = receipt_digest(inputs.next_proof).unwrap();
        let comparison_sha = receipt_digest(inputs.comparison).unwrap();
        let next_path = history.directory.digest_path(&next_sha, PROOF);
        let comparison_path = history.directory.digest_path(&comparison_sha, COMPARISON);
        let new_head = advance(initial, next_sha, comparison_sha);
        let record = [next_sha, comparison_sha, new_head.digest].concat();
        drop(history);

        kill_at_boundary(&root, APPEND_TEST, boundary);
        assert_eq!(fs::read(&next_path).unwrap(), inputs.next_proof);
        assert_eq!(fs::read(&comparison_path).unwrap(), inputs.comparison);

        let mut expected_bytes = initial_bytes;
        match boundary {
            "receipts-retained" => {
                let (review, selected) = History::inspect(&root, initial.digest).unwrap();
                assert_eq!(selected, initial);
                assert_eq!(review.head, initial);
                assert_eq!(review.transitions, 0);
                assert_eq!(fs::read(&log_path).unwrap(), expected_bytes);
                let mut reopened = History::open(&root).unwrap();
                let result = reopened
                    .append(initial.digest, fixture_transition(&receipts))
                    .unwrap();
                assert_eq!(
                    result,
                    Append {
                        checkpoint: new_head,
                        already_recorded: false
                    }
                );
                expected_bytes.extend(&record);
            }
            "partial-record" => {
                assert!(matches!(
                    History::inspect(&root, initial.digest),
                    Err(Error::InvalidHistory)
                ));
                assert!(matches!(History::open(&root), Err(Error::InvalidHistory)));
                let inspection = History::inspect_tail(&root, initial.digest).unwrap();
                assert_eq!(inspection.required, initial);
                assert_eq!(inspection.verified_head, initial);
                assert_eq!(inspection.verified_transitions, 0);
                assert_eq!(inspection.verified_bytes, expected_bytes.len());
                assert_eq!(inspection.trailing_bytes, PREFIX_BYTES);
                expected_bytes.extend(&record[..PREFIX_BYTES]);
                assert_eq!(
                    inspection.log_sha256,
                    <Hash>::from(Sha256::digest(&expected_bytes))
                );
                let recovered_path = root.with_extension("recovered");
                let recovered = History::recover_copy(
                    &root,
                    &recovered_path,
                    initial.digest,
                    inspection.log_sha256,
                )
                .unwrap();
                assert_eq!(recovered.head, initial);
                assert_eq!(recovered.copied_bytes, inspection.verified_bytes);
                let mut reopened = History::open(&recovered_path).unwrap();
                let result = reopened
                    .append(initial.digest, fixture_transition(&receipts))
                    .unwrap();
                assert_eq!(
                    result,
                    Append {
                        checkpoint: new_head,
                        already_recorded: false
                    }
                );
            }
            "record-synced" => {
                let (review, selected) = History::inspect(&root, initial.digest).unwrap();
                assert_eq!(selected, initial);
                assert_eq!(review.head, new_head);
                assert_eq!(review.transitions, 1);
                expected_bytes.extend(&record);
                assert_eq!(fs::read(&log_path).unwrap(), expected_bytes);
                let mut reopened = History::open(&root).unwrap();
                let result = reopened
                    .append(initial.digest, fixture_transition(&receipts))
                    .unwrap();
                assert_eq!(
                    result,
                    Append {
                        checkpoint: new_head,
                        already_recorded: true
                    }
                );
            }
            _ => unreachable!(),
        }
        assert_eq!(fs::read(log_path).unwrap(), expected_bytes);
        assert_eq!(fs::read(next_path).unwrap(), inputs.next_proof);
        assert_eq!(fs::read(comparison_path).unwrap(), inputs.comparison);
    }
}

fn run_copy_child(root: &Path) -> ! {
    let source = root.join("source");
    let directory = PrivateDirectory::open(&source).unwrap();
    let raw = fs::read(source.join(LOG_NAME)).unwrap();
    let (verified, _) = read_checkpoints(&directory, &raw, true).unwrap();
    let head = verified.last().unwrap().digest;
    let digest = Sha256::digest(&raw).into();
    let boundary = env::var(TEST_BOUNDARY).unwrap();
    History::recover_copy_with(
        &source,
        &root.join("copy"),
        head,
        digest,
        |step| match step {
            RecoveryCopyStep::WriteLog(log, prefix) if boundary == "shorter-complete-log" => {
                log.write_all(&prefix[..prefix.len() - RECORD_BYTES])?;
                pause_before_acknowledgement()
            }
            RecoveryCopyStep::WriteLog(log, prefix) => log.write_all(prefix),
            RecoveryCopyStep::Checked if boundary == "checked-before-commit" => {
                pause_before_acknowledgement()
            }
            RecoveryCopyStep::Published if boundary == "committed-before-acknowledgement" => {
                pause_before_acknowledgement()
            }
            RecoveryCopyStep::Checked | RecoveryCopyStep::Published => Ok(()),
        },
    )
    .unwrap();
    panic!("child returned before process termination");
}

#[test]
fn bitcoin_recovery_copy_publication_is_safe_after_actual_process_death() {
    if let Some(root) = env::var_os(TEST_DIRECTORY) {
        run_copy_child(Path::new(&root));
    }

    for boundary in [
        "shorter-complete-log",
        "checked-before-commit",
        "committed-before-acknowledgement",
    ] {
        let root = directory();
        let source = root.join("source");
        DirBuilder::new().mode(0o700).create(&source).unwrap();
        let mut journal = History::create(&source, INITIAL).unwrap();
        let initial = journal.summary().unwrap().head;
        let first = journal
            .append(initial.digest, transition())
            .unwrap()
            .checkpoint;
        let shorter = fs::read(source.join(LOG_NAME)).unwrap();
        let latest = journal
            .append(
                first.digest,
                Transition {
                    previous_proof: NEXT,
                    next_proof: b"synthetic later proof receipt\n",
                    comparison: b"synthetic later comparison receipt\n",
                },
            )
            .unwrap()
            .checkpoint;
        let complete = fs::read(source.join(LOG_NAME)).unwrap();
        drop(journal);

        let mut torn = complete.clone();
        torn.extend([0x5a; PREFIX_BYTES]);
        fs::write(source.join(LOG_NAME), &torn).unwrap();
        let digest = Sha256::digest(&torn).into();
        kill_at_boundary(&root, COPY_TEST, boundary);
        let copy = root.join("copy");
        let target_log = fs::read(copy.join(LOG_NAME)).unwrap();
        let target = PrivateDirectory::open(&copy).unwrap();
        let published = boundary == "committed-before-acknowledgement";
        let retained = if published {
            assert!(!copy.join(COPY_PENDING).exists());
            target_log.clone()
        } else {
            assert!(target_log.is_empty());
            assert!(matches!(
                read_checkpoints(&target, &target_log, false),
                Err(Error::InvalidHistory)
            ));
            fs::read(copy.join(COPY_PENDING)).unwrap()
        };
        let (records, remainder) = read_checkpoints(&target, &retained, false).unwrap();
        assert_eq!(remainder, 0);
        if boundary == "shorter-complete-log" {
            assert_eq!(retained, shorter);
            assert_eq!(records.last(), Some(&first));
        } else {
            assert_eq!(retained, complete);
            assert_eq!(records.last(), Some(&latest));
        }

        if published {
            let (review, selected) = History::inspect(&copy, latest.digest).unwrap();
            assert_eq!(selected, latest);
            assert_eq!(review.head, latest);
            assert_eq!(review.transitions, 2);
            assert_eq!(
                History::open(&copy).unwrap().summary().unwrap().head,
                latest
            );
        } else {
            assert!(matches!(
                History::open(&copy),
                Err(Error::RecoveryCopyIncomplete)
            ));
            assert!(matches!(
                History::inspect(&copy, initial.digest),
                Err(Error::RecoveryCopyIncomplete)
            ));
            assert!(matches!(
                History::inspect_tail(&copy, initial.digest),
                Err(Error::RecoveryCopyIncomplete)
            ));
            assert!(matches!(
                History::compare(&copy, &copy, initial.digest),
                Err(Error::RecoveryCopyIncomplete)
            ));
            let retry = root.join("retry");
            assert!(matches!(
                History::recover_copy(&copy, &retry, latest.digest, digest),
                Err(Error::RecoveryCopyIncomplete)
            ));
            assert!(!retry.exists());
            assert!(matches!(
                History::recover_copy(&source, &copy, latest.digest, digest),
                Err(Error::RecoveryDestinationExists)
            ));
            let finished = History::recover_copy(&source, &retry, latest.digest, digest).unwrap();
            assert_eq!(finished.head, latest);
            assert_eq!(fs::read(retry.join(LOG_NAME)).unwrap(), complete);
            assert_eq!(fs::read(copy.join(COPY_PENDING)).unwrap(), retained);
        }
        assert_eq!(fs::read(copy.join(LOG_NAME)).unwrap(), target_log);
        assert_eq!(fs::read(source.join(LOG_NAME)).unwrap(), torn);
    }
}
