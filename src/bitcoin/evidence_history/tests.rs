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

fn transition() -> Transition<'static> {
    Transition { previous_proof: INITIAL, next_proof: NEXT, comparison: COMPARISON_BYTES }
}

fn pause_before_acknowledgement() -> ! {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "\nbitcoin history boundary reached").unwrap();
    stdout.flush().unwrap();
    drop(stdout);
    let _ = io::stdin().read(&mut [0]).unwrap();
    panic!("child resumed before process termination");
}

fn run_child(root: &Path) -> ! {
    let mut history = History::open(root).unwrap();
    let pin = history.summary().unwrap().head.digest;
    match env::var(TEST_BOUNDARY).unwrap().as_str() {
        "receipts-retained" => {
            history.append_with(pin, transition(), |_, _| pause_before_acknowledgement()).unwrap();
        }
        "partial-record" => {
            history.append_with(pin, transition(), |log, record| {
                log.write_all(&record[..PREFIX_BYTES])?;
                pause_before_acknowledgement()
            }).unwrap();
        }
        "record-synced" => {
            assert!(!history.append(pin, transition()).unwrap().already_recorded);
            pause_before_acknowledgement();
        }
        _ => panic!("unknown Bitcoin history test boundary"),
    }
    panic!("child returned before process termination");
}

fn kill_at_boundary(root: &Path, boundary: &str) {
    let mut child = Command::new(env::current_exe().unwrap())
        .args(["--exact", "bitcoin::evidence_history::tests::bitcoin_evidence_history_recovers_after_actual_process_death", "--nocapture"])
        .env(TEST_DIRECTORY, root)
        .env(TEST_BOUNDARY, boundary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn().unwrap();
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
    assert!(reached.is_ok(), "child did not reach the {boundary} boundary");
    killed.unwrap();
    assert_eq!(status.signal(), Some(libc::SIGKILL));
}

#[test]
fn bitcoin_evidence_history_recovers_after_actual_process_death() {
    if let Some(root) = env::var_os(TEST_DIRECTORY) {
        run_child(Path::new(&root));
    }

    for boundary in ["receipts-retained", "partial-record", "record-synced"] {
        let root = directory();
        let history = History::create(&root, INITIAL).unwrap();
        let initial = history.summary().unwrap().head;
        let log_path = history.path.clone();
        let initial_bytes = history.log_bytes.clone();
        let next_sha = receipt_digest(NEXT).unwrap();
        let comparison_sha = receipt_digest(COMPARISON_BYTES).unwrap();
        let next_path = history.directory.digest_path(&next_sha, PROOF);
        let comparison_path = history.directory.digest_path(&comparison_sha, COMPARISON);
        let new_head = advance(initial, next_sha, comparison_sha);
        let record = [next_sha, comparison_sha, new_head.digest].concat();
        drop(history);

        kill_at_boundary(&root, boundary);
        assert_eq!(fs::read(&next_path).unwrap(), NEXT);
        assert_eq!(fs::read(&comparison_path).unwrap(), COMPARISON_BYTES);

        let mut expected_bytes = initial_bytes;
        match boundary {
            "receipts-retained" => {
                let (review, selected) = History::inspect(&root, initial.digest).unwrap();
                assert_eq!(selected, initial);
                assert_eq!(review.head, initial);
                assert_eq!(review.transitions, 0);
                assert_eq!(fs::read(&log_path).unwrap(), expected_bytes);
                let mut reopened = History::open(&root).unwrap();
                let result = reopened.append(initial.digest, transition()).unwrap();
                assert_eq!(result, Append { checkpoint: new_head, already_recorded: false });
                expected_bytes.extend(&record);
            }
            "partial-record" => {
                assert!(matches!(History::inspect(&root, initial.digest), Err(Error::InvalidHistory)));
                assert!(matches!(History::open(&root), Err(Error::InvalidHistory)));
                let inspection = History::inspect_tail(&root, initial.digest).unwrap();
                assert_eq!(inspection.required, initial);
                assert_eq!(inspection.verified_head, initial);
                assert_eq!(inspection.verified_transitions, 0);
                assert_eq!(inspection.verified_bytes, expected_bytes.len());
                assert_eq!(inspection.trailing_bytes, PREFIX_BYTES);
                expected_bytes.extend(&record[..PREFIX_BYTES]);
                assert_eq!(inspection.log_sha256, <Hash>::from(Sha256::digest(&expected_bytes)));
                let recovered_path = root.with_extension("recovered");
                let recovered = History::recover_copy(&root, &recovered_path, initial.digest, inspection.log_sha256).unwrap();
                assert_eq!(recovered.head, initial);
                assert_eq!(recovered.copied_bytes, inspection.verified_bytes);
                let mut reopened = History::open(&recovered_path).unwrap();
                let result = reopened.append(initial.digest, transition()).unwrap();
                assert_eq!(result, Append { checkpoint: new_head, already_recorded: false });
            }
            "record-synced" => {
                let (review, selected) = History::inspect(&root, initial.digest).unwrap();
                assert_eq!(selected, initial);
                assert_eq!(review.head, new_head);
                assert_eq!(review.transitions, 1);
                expected_bytes.extend(&record);
                assert_eq!(fs::read(&log_path).unwrap(), expected_bytes);
                let mut reopened = History::open(&root).unwrap();
                let result = reopened.append(initial.digest, transition()).unwrap();
                assert_eq!(result, Append { checkpoint: new_head, already_recorded: true });
            }
            _ => unreachable!(),
        }
        assert_eq!(fs::read(log_path).unwrap(), expected_bytes);
        assert_eq!(fs::read(next_path).unwrap(), NEXT);
        assert_eq!(fs::read(comparison_path).unwrap(), COMPARISON_BYTES);
    }
}
