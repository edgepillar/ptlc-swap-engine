use std::{
    env,
    fs::{self, DirBuilder, OpenOptions},
    io::{BufRead, BufReader, Write},
    os::unix::{
        fs::{DirBuilderExt, OpenOptionsExt},
        process::ExitStatusExt,
    },
    path::PathBuf,
    process::{self, Command, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
    thread,
};

use ptlc_crypto_core::musig2_compat::import_legacy;
use serde_json::Value;

use super::*;

pub(super) mod momentum;
mod scan_tests;
pub(crate) mod transport_tests;
mod view_tests;

pub(super) fn fixed_hex<const N: usize>(value: &Value) -> [u8; N] {
    hex(value).try_into().unwrap()
}

fn hex(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    assert!(text.is_ascii() && text.len().is_multiple_of(2));
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

pub(super) fn fixture(bytes: &[u8], digest: &str) -> Value {
    assert_eq!(format!("{:x}", Sha256::digest(bytes)), digest);
    serde_json::from_slice(bytes).unwrap()
}

pub(super) fn signed_view_producers() -> [view::ProducerPin; 2] {
    let public_key = fixed_hex(&Value::from(
        "2bc2800b3316e009209ffd757dab19ccf0ae84bc7ae90654e1e81712d270f653",
    ));
    let selected = |height, hash| view::ProducerPin {
        momentum: view::MomentumId {
            height,
            hash: fixed_hex(&Value::from(hash)),
        },
        public_key,
    };
    [
        selected(
            10109302,
            "462e8bdf5489b42f6f26df92eadbd7e3e818c03f0997481890e084eadf68a396",
        ),
        selected(
            10109303,
            "78913d6c28018b0515f2b982c9dae3beac4e2651ccacc396a98404bdd54b1090",
        ),
    ]
}

pub(super) struct Fixtures {
    pub(super) terms: Terms,
    pub(super) short: StoredOriginal,
    short_alias: StoredOriginal,
    long: StoredOriginal,
    long_alias: StoredOriginal,
    pub(super) completion: Signature,
}

fn wire(rows: &[Value], leg: &str, alias: bool) -> StoredOriginal {
    let row = rows
        .iter()
        .find(|row| {
            row["leg"] == leg && row["expected"] == "valid" && (row["kind"] != "original") == alias
        })
        .unwrap();
    StoredOriginal {
        original: hex(&row["wire_hex"]),
        original_digest: fixed_hex(&row["wire_sha256"]),
        block_hash: fixed_hex(&row["block_hash"]),
    }
}

pub(super) fn fixtures() -> Fixtures {
    let blocks = fixture(
        include_bytes!("../fixtures/nom_original_v1.json"),
        "edcc3975e31a9bf51950de5ba969e41e5c1bb8dab34e2b7a6e4079640024c813",
    );
    let signed = fixture(
        include_bytes!("../fixtures/nom_send_v1.json"),
        "0474c6b5d2e98da3c6ce574d45315b2c87c8527c8a5a46be324d0cc566401496",
    );
    let rows = blocks["cases"].as_array().unwrap();
    let legs = signed["vectors"].as_array().unwrap();
    let short = legs.iter().find(|row| row["leg"] == "short").unwrap();
    let long = legs.iter().find(|row| row["leg"] == "long").unwrap();
    assert_eq!(short["adaptor_point"], long["adaptor_point"]);
    assert_eq!(short["block"]["chain_id"], long["block"]["chain_id"]);
    let chain_id = short["block"]["chain_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let adaptor = fixed_hex(&short["adaptor_point"]);
    let leg = |row: &Value| {
        let entry_id = fixed_hex(&row["entry_id"]);
        let recipient = fixed_hex(&row["block"]["address_hex"]);
        let entry_key = fixed_hex(&row["entry_key"]);
        let unlock = FixedUnlock::new(chain_id, entry_id, recipient).unwrap();
        let pre_signature = import_legacy(
            &hex(&row["legacy_pre_signature"]),
            &VerificationKey::from_bytes(entry_key).unwrap(),
            &AdaptorPoint::from_bytes(adaptor).unwrap(),
            unlock.message(),
        )
        .unwrap()
        .to_bytes();
        LegTerms {
            entry_id,
            recipient,
            entry_key,
            pre_signature,
        }
    };
    Fixtures {
        terms: Terms {
            agreement_digest: [1; 32],
            chain_id,
            adaptor,
            short: leg(short),
            long: leg(long),
        },
        short: wire(rows, "short", false),
        short_alias: wire(rows, "short", true),
        long: wire(rows, "long", false),
        long_alias: wire(rows, "long", true),
        completion: fixed_hex(&long["completed_signature"]),
    }
}

pub(super) fn directory() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let index = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = env::temp_dir().join(format!("nom-recovery-{}-{index}", process::id()));
    DirBuilder::new().mode(0o700).create(&path).unwrap();
    path
}

fn selection(original: &StoredOriginal) -> Selection<'_> {
    Selection {
        original: &original.original,
        original_digest: original.original_digest,
        block_hash: original.block_hash,
    }
}

fn observation(original: &StoredOriginal) -> ShortObservation<'_> {
    ShortObservation {
        selection: selection(original),
        receipt_digest: [2; 32],
    }
}

fn handoff_selection(
    reviewed_checkpoint: Hash,
    original: &StoredOriginal,
    review_receipt_digest: Hash,
) -> HandoffSelection {
    HandoffSelection {
        reviewed_checkpoint,
        original_digest: original.original_digest,
        block_hash: original.block_hash,
        review_receipt_digest,
    }
}

pub(super) const SHORT_RPC: &[u8] = include_bytes!("../fixtures/nom_short_rpc_v1.json");
const LONG_RPC: &[u8] = include_bytes!("../fixtures/nom_long_rpc_v1.json");

pub(super) fn rpc_observation(block_json: &[u8], block_hash: Hash) -> RpcObservation<'_> {
    RpcObservation {
        block_json,
        capture_digest: Sha256::digest(block_json).into(),
        block_hash,
        receipt_digest: [2; 32],
    }
}

#[test]
fn retains_completion_and_handoff_in_separate_durable_steps() {
    let fixtures = fixtures();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let path = directory();
    let mut journal = RecoveryJournal::create(&path, &terms).unwrap();
    assert!(matches!(
        RecoveryJournal::open(&path, &terms),
        Err(Error::Busy)
    ));
    assert!(matches!(
        journal.retain_long(selection(&fixtures.long)),
        Err(Error::OutOfOrder)
    ));
    let mut no_receipt = observation(&fixtures.short);
    no_receipt.receipt_digest = [0; 32];
    assert!(matches!(
        journal.recover(no_receipt),
        Err(Error::Observation)
    ));
    assert!(matches!(
        journal.recover(observation(&fixtures.long)),
        Err(Error::Recovery(_))
    ));
    assert_eq!(journal.status().unwrap(), Status::Empty);
    assert_eq!(
        journal.recover(observation(&fixtures.short)).unwrap(),
        fixtures.completion
    );
    assert!(matches!(journal.prepare_handoff(), Err(Error::OutOfOrder)));
    drop(journal);

    let mut journal = RecoveryJournal::open(&path, &terms).unwrap();
    assert_eq!(journal.status().unwrap(), Status::LongCompletionRetained);
    assert_eq!(fixtures.short.block_hash, fixtures.short_alias.block_hash);
    assert!(matches!(
        journal.recover(observation(&fixtures.short_alias)),
        Err(Error::DifferentOriginal)
    ));
    let mut changed_receipt = observation(&fixtures.short);
    changed_receipt.receipt_digest = [3; 32];
    assert!(matches!(
        journal.recover(changed_receipt),
        Err(Error::DifferentOriginal)
    ));
    assert_eq!(
        journal.recover(observation(&fixtures.short)).unwrap(),
        fixtures.completion
    );
    assert!(matches!(
        journal.retain_long(selection(&fixtures.short)),
        Err(Error::Recovery(_))
    ));
    journal.retain_long(selection(&fixtures.long)).unwrap();
    assert_eq!(fixtures.long.block_hash, fixtures.long_alias.block_hash);
    assert!(matches!(
        journal.retain_long(selection(&fixtures.long_alias)),
        Err(Error::DifferentOriginal)
    ));
    assert_eq!(journal.status().unwrap(), Status::LongOriginalRetained);
    assert_eq!(journal.prepare_handoff().unwrap(), fixtures.long);
    drop(journal);

    let mut journal = RecoveryJournal::open(&path, &terms).unwrap();
    assert_eq!(journal.status().unwrap(), Status::HandoffOutcomeUnknown);
    let selection = handoff_selection(journal.checkpoint().unwrap(), &fixtures.long, [3; 32]);
    assert!(matches!(
        journal.prepare_selected_handoff(selection),
        Err(Error::OutOfOrder)
    ));
    assert_eq!(journal.prepare_handoff().unwrap(), fixtures.long);
}

#[test]
fn failed_persistence_does_not_advance_the_recovery_state() {
    let fixtures = fixtures();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let path = directory();
    let mut journal = RecoveryJournal::create(&path, &terms).unwrap();
    journal.recover(observation(&fixtures.short)).unwrap();
    let checkpoint = journal.checkpoint().unwrap();
    let log_path = path.join("nom-recovery-v1.log");
    let retained = fs::read(&log_path).unwrap();
    let failure = journal.state.apply(
        Event::LongOriginal(fixtures.long.clone()),
        &journal.recovery,
        |_| {
            Err(Error::Storage(std::io::Error::other(
                "synthetic persistence failure",
            )))
        },
    );
    assert!(matches!(failure, Err(Error::Storage(_))));
    assert_eq!(journal.status().unwrap(), Status::LongCompletionRetained);
    assert_eq!(journal.checkpoint().unwrap(), checkpoint);
    assert!(matches!(journal.prepare_handoff(), Err(Error::OutOfOrder)));
    assert_eq!(fs::read(log_path).unwrap(), retained);
    journal.retain_long(selection(&fixtures.long)).unwrap();
    assert_eq!(journal.status().unwrap(), Status::LongOriginalRetained);
}

#[test]
fn read_only_journal_reviewers_share_access_and_exclude_writers() {
    let fixtures = fixtures();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let path = directory();
    let mut writer = RecoveryJournal::create(&path, &terms).unwrap();
    writer.recover(observation(&fixtures.short)).unwrap();
    assert!(matches!(
        RecoveryJournal::open_for_review(&path, &terms),
        Err(Error::Busy)
    ));
    drop(writer);

    let first = RecoveryJournal::open_for_review(&path, &terms).unwrap();
    let second = RecoveryJournal::open_for_review(&path, &terms).unwrap();
    assert_eq!(
        first.journal().status().unwrap(),
        Status::LongCompletionRetained
    );
    assert_eq!(
        second.journal().short_receipt_digest().unwrap(),
        Some([2; 32])
    );
    assert!(matches!(
        RecoveryJournal::open(&path, &terms),
        Err(Error::Busy)
    ));
    drop(first);
    assert!(matches!(
        RecoveryJournal::open(&path, &terms),
        Err(Error::Busy)
    ));
    drop(second);
    assert_eq!(
        RecoveryJournal::open(&path, &terms)
            .unwrap()
            .retained_completion()
            .unwrap(),
        Some(fixtures.completion)
    );
}

#[test]
fn open_journal_rejects_a_same_length_content_change() {
    let fixtures = fixtures();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let path = directory();
    let log_path = path.join("nom-recovery-v1.log");
    let mut writer = RecoveryJournal::create(&path, &terms).unwrap();
    assert_eq!(
        writer.recover(observation(&fixtures.short)).unwrap(),
        fixtures.completion
    );
    writer.retain_long(selection(&fixtures.long)).unwrap();
    let intact = fs::read(&log_path).unwrap();
    let mut changed = intact.clone();
    *changed.last_mut().unwrap() ^= 1;

    fs::write(&log_path, &changed).unwrap();
    assert!(matches!(writer.checkpoint(), Err(Error::InvalidJournal)));
    assert!(matches!(
        writer.retained_completion(),
        Err(Error::InvalidJournal)
    ));
    assert!(matches!(
        writer.prepare_handoff(),
        Err(Error::InvalidJournal)
    ));
    assert_eq!(fs::read(&log_path).unwrap(), changed);
    drop(writer);

    fs::write(&log_path, &intact).unwrap();
    let review = RecoveryJournal::open_for_review(&path, &terms).unwrap();
    assert_eq!(review.status().unwrap(), Status::LongOriginalRetained);
    fs::write(&log_path, &changed).unwrap();
    assert!(matches!(review.status(), Err(Error::InvalidJournal)));
    assert!(matches!(
        review.journal().checkpoint(),
        Err(Error::InvalidJournal)
    ));
    assert_eq!(fs::read(&log_path).unwrap(), changed);
}

#[test]
fn storage_opens_normalize_directory_suffixes_and_keep_private_regular_files() {
    let fixtures = fixtures();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let journal_path = directory();
    let suffixed = journal_path.join("./");
    let writer = RecoveryJournal::create(&suffixed, &terms).unwrap();
    assert!(matches!(
        RecoveryJournal::open_for_review(&journal_path, &terms),
        Err(Error::Busy)
    ));
    drop(writer);
    let review = RecoveryJournal::open_for_review(&suffixed, &terms).unwrap();
    assert_eq!(review.status().unwrap(), Status::Empty);
    let log_path = journal_path.join("nom-recovery-v1.log");
    assert!(log::private_regular(&fs::metadata(log_path).unwrap()));

    let archive_path = directory();
    let archive = archive::PrivateDirectory::open(&archive_path.join("./")).unwrap();
    let capture = archive.path("capture");
    assert_eq!(
        capture.as_os_str(),
        archive_path.join("capture").as_os_str()
    );
    archive.retain(&capture, b"retained evidence", 64).unwrap();
    let file = archive.open_read(&capture).unwrap();
    assert!(log::private_regular(&file.metadata().unwrap()));
    assert_eq!(
        archive.read_file(&capture, &file, 64).unwrap(),
        b"retained evidence"
    );
    assert_eq!(
        log::open_directory(&capture).unwrap_err().raw_os_error(),
        Some(libc::ENOTDIR)
    );
}

#[test]
fn independent_journal_checkpoint_accepts_a_valid_extension_and_refuses_an_older_restore() {
    let fixtures = fixtures();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let path = directory();
    let log_name = "nom-recovery-v1.log";
    let mut writer = RecoveryJournal::create(&path, &terms).unwrap();
    let initial = writer.checkpoint().unwrap();
    writer
        .append(Event::Charge(
            [2; 32],
            ShortEvidence::Original(fixtures.short.clone()),
        ))
        .unwrap();
    let charged = writer.checkpoint().unwrap();
    let prefix = fs::read(path.join(log_name)).unwrap();
    writer
        .append(Event::Completion(fixtures.completion))
        .unwrap();
    let completed = writer.checkpoint().unwrap();
    drop(writer);

    assert_ne!(initial, charged);
    assert_ne!(charged, completed);
    for required in [initial, charged, completed] {
        let reviewed =
            RecoveryJournal::open_for_review_with_checkpoint(&path, &terms, Some(required))
                .unwrap();
        assert_eq!(reviewed.checkpoint().unwrap(), completed);
        assert_eq!(reviewed.status().unwrap(), Status::LongCompletionRetained);
    }
    let reopened = RecoveryJournal::open_with_checkpoint(&path, &terms, Some(charged)).unwrap();
    assert_eq!(reopened.checkpoint().unwrap(), completed);
    drop(reopened);

    let older = directory();
    let restored = older.join(log_name);
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&restored)
        .unwrap()
        .write_all(&prefix)
        .unwrap();
    let reviewed =
        RecoveryJournal::open_for_review_with_checkpoint(&older, &terms, Some(charged)).unwrap();
    assert_eq!(reviewed.checkpoint().unwrap(), charged);
    assert_eq!(reviewed.status().unwrap(), Status::RecoveryOutcomeUnknown);
    drop(reviewed);
    assert!(matches!(
        RecoveryJournal::open_for_review_with_checkpoint(&older, &terms, Some(completed)),
        Err(Error::JournalCheckpointMissing)
    ));
    assert!(matches!(
        RecoveryJournal::open_with_checkpoint(&older, &terms, Some(completed)),
        Err(Error::JournalCheckpointMissing)
    ));
    assert_eq!(fs::read(restored).unwrap(), prefix);
}

#[test]
fn refuses_changed_terms_and_a_torn_tail_without_repair() {
    let mut fixtures = fixtures();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let path = directory();
    let mut journal = RecoveryJournal::create(&path, &terms).unwrap();
    journal.recover(observation(&fixtures.short)).unwrap();
    drop(journal);
    fixtures.terms.agreement_digest[0] ^= 1;
    let changed = PreparedTerms::new(&fixtures.terms).unwrap();
    assert!(matches!(
        RecoveryJournal::open(&path, &changed),
        Err(Error::AgreementMismatch)
    ));

    let log = path.join("nom-recovery-v1.log");
    let mut file = OpenOptions::new().append(true).open(&log).unwrap();
    file.write_all(&[0, 0]).unwrap();
    file.sync_all().unwrap();
    drop(file);
    let original = fs::read(&log).unwrap();
    assert!(matches!(
        RecoveryJournal::open(&path, &terms),
        Err(Error::InvalidJournal)
    ));
    assert_eq!(fs::read(log).unwrap(), original);
}

#[test]
fn rejects_a_framed_but_invalid_replayed_completion() {
    let fixtures = fixtures();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let path = directory();
    let mut journal = RecoveryJournal::create(&path, &terms).unwrap();
    journal
        .append(Event::Charge(
            [2; 32],
            ShortEvidence::Original(fixtures.short),
        ))
        .unwrap();
    let mut altered = fixtures.completion;
    altered[63] ^= 1;
    journal
        .log
        .append(&Event::Completion(altered).encode())
        .unwrap();
    drop(journal);
    assert!(matches!(
        RecoveryJournal::open(&path, &terms),
        Err(Error::Recovery(_))
    ));
}

#[test]
fn crash_child() {
    let Ok(cut) = env::var("PTLC_RECOVERY_TEST_CUT") else {
        return;
    };
    let path = PathBuf::from(env::var_os("PTLC_RECOVERY_TEST_DIR").unwrap());
    let fixtures = fixtures();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let mut journal = RecoveryJournal::open(&path, &terms).unwrap();
    let pause = || {
        println!("journal frame synced");
        std::io::stdout().flush().unwrap();
        loop {
            thread::park();
        }
    };
    match cut.as_str() {
        "charge" => {
            journal
                .recover_with(observation(&fixtures.short), pause)
                .unwrap();
        }
        "rpc-charge" => {
            journal
                .recover_from_rpc_with(rpc_observation(SHORT_RPC, fixtures.short.block_hash), pause)
                .unwrap();
        }
        "limited-rpc-write" => {
            let observed = || rpc_observation(SHORT_RPC, fixtures.short.block_hash);
            assert!(
                matches!(journal.recover_from_rpc(observed()), Err(Error::Storage(error))
                if error.raw_os_error() == Some(libc::EFBIG))
            );
            assert_eq!(journal.state.status(), Status::Empty);
            assert!(matches!(journal.status(), Err(Error::WriteOutcomeUnknown)));
            assert!(matches!(
                journal.retained_completion(),
                Err(Error::WriteOutcomeUnknown)
            ));
            assert!(matches!(
                journal.recover_from_rpc(observed()),
                Err(Error::WriteOutcomeUnknown)
            ));
        }
        "rpc-receipt" => {
            let capture = scan_tests::short_json().as_bytes();
            let receipt = Value::String(env::var("PTLC_RECOVERY_TEST_RECEIPT").unwrap());
            let observation = RpcObservation {
                receipt_digest: fixed_hex(&receipt),
                ..rpc_observation(capture, fixtures.short.block_hash)
            };
            journal.recover_from_rpc_with(observation, pause).unwrap();
        }
        "completion" => {
            journal.recover(observation(&fixtures.short)).unwrap();
            pause();
        }
        "long-original" => {
            journal.retain_long(selection(&fixtures.long)).unwrap();
            pause();
        }
        "handoff" => {
            journal.prepare_handoff_with(pause).unwrap();
        }
        "selected-handoff" => {
            let receipt = Value::String(env::var("PTLC_RECOVERY_TEST_RECEIPT").unwrap());
            let selection = handoff_selection(
                journal.checkpoint().unwrap(),
                &fixtures.long,
                fixed_hex(&receipt),
            );
            journal
                .prepare_selected_handoff_with(selection, pause)
                .unwrap();
        }
        _ => panic!("unknown crash cut"),
    }
}

fn kill_after_sync(path: &Path, cut: &str, terms: &PreparedTerms, receipt: Option<Hash>) {
    let mut command = Command::new(env::current_exe().unwrap());
    command
        .args(["--exact", "tests::crash_child", "--nocapture"])
        .env("PTLC_RECOVERY_TEST_CUT", cut)
        .env("PTLC_RECOVERY_TEST_DIR", path)
        .stdout(Stdio::piped());
    if let Some(receipt) = receipt {
        let hex: String = receipt.iter().map(|byte| format!("{byte:02x}")).collect();
        command.env("PTLC_RECOVERY_TEST_RECEIPT", hex);
    }
    let mut child = command.spawn().unwrap();
    let stdout = child.stdout.take().unwrap();
    let synced = BufReader::new(stdout)
        .lines()
        .any(|line| line.unwrap() == "journal frame synced");
    let competing = RecoveryJournal::open(path, terms);
    child.kill().unwrap();
    assert_eq!(child.wait().unwrap().signal(), Some(9));
    assert!(synced);
    assert!(matches!(competing, Err(Error::Busy)));
}

#[test]
fn kill_after_charge_preserves_unknown_without_retry() {
    let fixtures = fixtures();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let path = directory();
    drop(RecoveryJournal::create(&path, &terms).unwrap());
    kill_after_sync(&path, "charge", &terms, None);
    let mut journal = RecoveryJournal::open(&path, &terms).unwrap();
    assert_eq!(journal.status().unwrap(), Status::RecoveryOutcomeUnknown);
    assert!(matches!(
        journal.recover(observation(&fixtures.short)),
        Err(Error::RecoveryOutcomeUnknown)
    ));
    assert!(matches!(
        journal.retain_long(selection(&fixtures.long)),
        Err(Error::OutOfOrder)
    ));
}

#[test]
fn partial_rpc_charge_write_preserves_the_torn_journal_and_refuses_reopen() {
    let fixtures = fixtures();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let path = directory();
    let journal = RecoveryJournal::create(&path, &terms).unwrap();
    let opening = journal.checkpoint().unwrap();
    drop(journal);
    let log = path.join("nom-recovery-v1.log");
    let initial = fs::read(&log).unwrap();

    let output = Command::new("/bin/sh")
        .args([
            "-c",
            "trap '' XFSZ || exit 2\nulimit -f 1 || exit 2\nexec \"$@\"",
            "ptlc-journal-limit",
        ])
        .arg(env::current_exe().unwrap())
        .args(["--exact", "tests::crash_child", "--nocapture"])
        .env("PTLC_RECOVERY_TEST_CUT", "limited-rpc-write")
        .env("PTLC_RECOVERY_TEST_DIR", &path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let torn = fs::read(&log).unwrap();
    assert!(torn.starts_with(&initial));
    assert!(torn.len() > initial.len() && torn.len() < SHORT_RPC.len());
    let diagnostic = RecoveryJournal::inspect(&path, &terms, Some(opening)).unwrap();
    assert_eq!(diagnostic.verified_checkpoint, opening);
    assert_eq!(diagnostic.verified_phase, Status::Empty);
    assert_eq!(diagnostic.verified_bytes, initial.len());
    assert_eq!(diagnostic.trailing_bytes, torn.len() - initial.len());
    assert!(matches!(
        RecoveryJournal::open_with_checkpoint(&path, &terms, Some(opening)),
        Err(Error::InvalidJournal)
    ));
    assert!(matches!(
        RecoveryJournal::open_for_review_with_checkpoint(&path, &terms, Some(opening)),
        Err(Error::InvalidJournal)
    ));
    assert_eq!(fs::read(log).unwrap(), torn);
}

#[test]
fn kill_after_completion_preserves_the_durable_result() {
    let fixtures = fixtures();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let path = directory();
    let journal = RecoveryJournal::create(&path, &terms).unwrap();
    let opening = journal.checkpoint().unwrap();
    drop(journal);

    kill_after_sync(&path, "completion", &terms, None);
    let log = path.join("nom-recovery-v1.log");
    let retained = fs::read(&log).unwrap();
    let mut journal = RecoveryJournal::open_with_checkpoint(&path, &terms, Some(opening)).unwrap();
    assert_ne!(journal.checkpoint().unwrap(), opening);
    assert_eq!(journal.status().unwrap(), Status::LongCompletionRetained);
    assert_eq!(
        journal.retained_completion().unwrap(),
        Some(fixtures.completion)
    );
    assert_eq!(
        journal.recover(observation(&fixtures.short)).unwrap(),
        fixtures.completion
    );
    assert!(matches!(journal.prepare_handoff(), Err(Error::OutOfOrder)));
    assert_eq!(fs::read(&log).unwrap(), retained);
    journal.retain_long(selection(&fixtures.long)).unwrap();
    assert_eq!(journal.status().unwrap(), Status::LongOriginalRetained);
}

#[test]
fn kill_after_long_original_requires_an_explicit_handoff() {
    let fixtures = fixtures();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let path = directory();
    let mut journal = RecoveryJournal::create(&path, &terms).unwrap();
    journal.recover(observation(&fixtures.short)).unwrap();
    let completed = journal.checkpoint().unwrap();
    drop(journal);

    kill_after_sync(&path, "long-original", &terms, None);
    let log = path.join("nom-recovery-v1.log");
    let retained = fs::read(&log).unwrap();
    let mut journal =
        RecoveryJournal::open_with_checkpoint(&path, &terms, Some(completed)).unwrap();
    let pending = journal.checkpoint().unwrap();
    assert_ne!(pending, completed);
    assert_eq!(journal.status().unwrap(), Status::LongOriginalRetained);
    journal.retain_long(selection(&fixtures.long)).unwrap();
    assert!(matches!(
        journal.retain_long(selection(&fixtures.long_alias)),
        Err(Error::DifferentOriginal)
    ));
    assert_eq!(fs::read(&log).unwrap(), retained);
    assert_eq!(journal.prepare_handoff().unwrap(), fixtures.long);
    assert_eq!(journal.status().unwrap(), Status::HandoffOutcomeUnknown);
    assert_ne!(journal.checkpoint().unwrap(), pending);
}

#[test]
fn kill_after_handoff_preserves_unknown_and_the_exact_bytes() {
    let fixtures = fixtures();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let path = directory();
    let mut journal = RecoveryJournal::create(&path, &terms).unwrap();
    journal.recover(observation(&fixtures.short)).unwrap();
    journal.retain_long(selection(&fixtures.long)).unwrap();
    drop(journal);
    kill_after_sync(&path, "handoff", &terms, None);
    let mut journal = RecoveryJournal::open(&path, &terms).unwrap();
    assert_eq!(journal.status().unwrap(), Status::HandoffOutcomeUnknown);
    assert_eq!(journal.prepare_handoff().unwrap(), fixtures.long);
}

#[test]
fn selected_handoff_requires_the_exact_checkpoint_and_long_original() {
    let fixtures = fixtures();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let path = directory();
    let mut journal = RecoveryJournal::create(&path, &terms).unwrap();
    journal.recover(observation(&fixtures.short)).unwrap();
    let earlier = journal.checkpoint().unwrap();
    journal.retain_long(selection(&fixtures.long)).unwrap();
    let reviewed = journal.checkpoint().unwrap();
    let original = handoff_selection(reviewed, &fixtures.long, [3; 32]);

    let stale = HandoffSelection {
        reviewed_checkpoint: earlier,
        ..original
    };
    assert!(matches!(
        journal.prepare_selected_handoff(stale),
        Err(Error::Observation)
    ));
    let empty_receipt = HandoffSelection {
        review_receipt_digest: [0; 32],
        ..original
    };
    assert!(matches!(
        journal.prepare_selected_handoff(empty_receipt),
        Err(Error::Observation)
    ));
    assert_eq!(fixtures.long.block_hash, fixtures.long_alias.block_hash);
    let alias = handoff_selection(
        reviewed,
        &fixtures.long_alias,
        original.review_receipt_digest,
    );
    assert!(matches!(
        journal.prepare_selected_handoff(alias),
        Err(Error::DifferentOriginal)
    ));
    assert_eq!(journal.status().unwrap(), Status::LongOriginalRetained);
    assert_eq!(journal.checkpoint().unwrap(), reviewed);

    assert_eq!(
        journal.prepare_selected_handoff(original).unwrap(),
        fixtures.long
    );
    assert_ne!(journal.checkpoint().unwrap(), reviewed);
    assert_eq!(journal.selected_handoff().unwrap(), Some(original));
}

#[test]
fn killed_selected_handoff_reopens_with_only_the_recorded_selection() {
    let fixtures = fixtures();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let path = directory();
    let mut journal = RecoveryJournal::create(&path, &terms).unwrap();
    journal.recover(observation(&fixtures.short)).unwrap();
    journal.retain_long(selection(&fixtures.long)).unwrap();
    let original = handoff_selection(journal.checkpoint().unwrap(), &fixtures.long, [3; 32]);
    drop(journal);
    kill_after_sync(
        &path,
        "selected-handoff",
        &terms,
        Some(original.review_receipt_digest),
    );

    let review = RecoveryJournal::open_for_review(&path, &terms).unwrap();
    assert_eq!(review.status().unwrap(), Status::HandoffOutcomeUnknown);
    assert_eq!(review.selected_handoff().unwrap(), Some(original));
    let after = review.checkpoint().unwrap();
    drop(review);
    let mut journal = RecoveryJournal::open_with_checkpoint(&path, &terms, Some(after)).unwrap();
    let other_receipt = HandoffSelection {
        review_receipt_digest: [4; 32],
        ..original
    };
    let current_tail = HandoffSelection {
        reviewed_checkpoint: after,
        ..original
    };
    assert!(matches!(
        journal.prepare_selected_handoff(other_receipt),
        Err(Error::Observation)
    ));
    assert!(matches!(
        journal.prepare_selected_handoff(current_tail),
        Err(Error::Observation)
    ));
    assert!(matches!(journal.prepare_handoff(), Err(Error::OutOfOrder)));
    assert_eq!(
        journal.prepare_selected_handoff(original).unwrap(),
        fixtures.long
    );
    assert_eq!(journal.status().unwrap(), Status::HandoffOutcomeUnknown);
    assert_eq!(journal.checkpoint().unwrap(), after);
}

#[test]
fn recovers_from_the_exact_rpc_capture_before_receive() {
    let fixtures = fixtures();
    let block = fixture(
        SHORT_RPC,
        "18f692dc5f3119e322f90f70c1fc0cc5da2d5187ce1161938b8e32183dd33e33",
    );
    assert_eq!(block["confirmationDetail"], Value::Null);
    assert_eq!(block["pairedAccountBlock"], Value::Null);
    assert_eq!(fixed_hex::<32>(&block["hash"]), fixtures.short.block_hash);
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let path = directory();
    let mut journal = RecoveryJournal::create(&path, &terms).unwrap();
    let select = || rpc_observation(SHORT_RPC, fixtures.short.block_hash);
    assert_eq!(
        journal.recover_from_rpc(select()).unwrap(),
        fixtures.completion
    );
    assert!(matches!(journal.prepare_handoff(), Err(Error::OutOfOrder)));
    drop(journal);

    let mut journal = RecoveryJournal::open(&path, &terms).unwrap();
    assert_eq!(
        journal.recover_from_rpc(select()).unwrap(),
        fixtures.completion
    );
    let ack = &block["momentumAcknowledged"];
    let anchor = view::MomentumId {
        height: ack["height"].as_u64().unwrap(),
        hash: fixed_hex(&ack["hash"]),
    };
    let view = view::fixture_model_window(terms.chain_id, anchor, &[]);
    let evidence = journal.evidence();
    let admission =
        exchange::resolution::review::compare_short_admission(evidence, evidence, &view, &view)
            .unwrap()
            .unwrap();
    assert_eq!(
        admission.kind,
        exchange::resolution::review::ShortAdmissionKind::RpcBody
    );
    assert_eq!(admission.block_hash, fixtures.short.block_hash);
    assert_eq!(admission.recorded_receipt, select().receipt_digest);
    assert!(admission.previously_admitted && admission.acknowledgment_in_current);
    assert_eq!(
        admission.current_placement,
        view::AccountMembership::Unobserved
    );
    let mut reformatted = SHORT_RPC.to_vec();
    reformatted.push(b' ');
    assert!(matches!(
        journal.recover_from_rpc(rpc_observation(&reformatted, fixtures.short.block_hash)),
        Err(Error::DifferentOriginal)
    ));
    assert!(matches!(
        journal.recover(observation(&fixtures.short)),
        Err(Error::DifferentOriginal)
    ));
    journal.retain_long(selection(&fixtures.long)).unwrap();
    assert_eq!(journal.prepare_handoff().unwrap(), fixtures.long);
}

#[test]
fn rejects_a_verified_funding_send_before_recovery_charge() {
    use ptlc_crypto_core::nom_unlock::UnlockError;

    let deposit = fixture(
        include_bytes!("../fixtures/nom_exchange_v1.json"),
        "c251564d2959bd207cf600e66e235a4a6e4554b4f23049d49c7954519432b750",
    );
    let create = &deposit["short"]["create"];
    let capture = serde_json::to_vec(create).unwrap();
    let observed = rpc_observation(&capture, fixed_hex(&create["hash"]));
    let fixture = fixtures();
    let terms = PreparedTerms::new(&fixture.terms).unwrap();
    let path = directory();
    let mut journal = RecoveryJournal::create(&path, &terms).unwrap();
    let checkpoint = journal.checkpoint().unwrap();

    rpc::with_verified(
        observed.block_json,
        &observed.capture_digest,
        &observed.block_hash,
        |send| {
            assert_ne!(send.amount(), &[0; 32]);
            let short = &terms.short;
            assert_eq!(
                short
                    .unlock
                    .extract_from_send(&short.entry_key, &terms.adaptor, &short.pre_signature, send)
                    .err(),
                Some(UnlockError::Amount)
            );
            let expected = RecoveryError::Short(UnlockError::Amount);
            assert_eq!(journal.recovery.check_short_send(send), Err(expected));
            assert_eq!(
                journal.recovery.recover_from_short_send(send),
                Err(expected)
            );
            Ok(())
        },
    )
    .unwrap();
    assert!(matches!(
        journal.recover_from_rpc(observed),
        Err(Error::Recovery(RecoveryError::Short(UnlockError::Amount)))
    ));
    assert_eq!(journal.status().unwrap(), Status::Empty);
    assert_eq!(journal.checkpoint().unwrap(), checkpoint);
    drop(journal);

    let mut journal = RecoveryJournal::open(&path, &terms).unwrap();
    assert_eq!(journal.checkpoint().unwrap(), checkpoint);
    assert_eq!(
        journal
            .recover_from_rpc(rpc_observation(SHORT_RPC, fixture.short.block_hash))
            .unwrap(),
        fixture.completion
    );
}

#[test]
fn refuses_invalid_rpc_captures_before_charging() {
    let fixtures = fixtures();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let path = directory();
    let mut journal = RecoveryJournal::create(&path, &terms).unwrap();
    let hash = fixtures.short.block_hash;
    let mut wrong_digest = rpc_observation(SHORT_RPC, hash);
    wrong_digest.capture_digest[0] ^= 1;
    assert!(matches!(
        journal.recover_from_rpc(wrong_digest),
        Err(Error::Rpc(RpcError::CaptureDigest))
    ));
    assert!(matches!(
        journal.recover_from_rpc(rpc_observation(SHORT_RPC, fixtures.long.block_hash)),
        Err(Error::Rpc(RpcError::Send(
            ptlc_crypto_core::nom_send::SendError::Hash
        )))
    ));
    assert!(matches!(
        journal.recover_from_rpc(rpc_observation(LONG_RPC, fixtures.long.block_hash)),
        Err(Error::Recovery(RecoveryError::Short(UnlockError::Entry)))
    ));

    let parsed = fixture(
        SHORT_RPC,
        "18f692dc5f3119e322f90f70c1fc0cc5da2d5187ce1161938b8e32183dd33e33",
    );
    for (field, invalid) in [
        ("amount", Value::from("00")),
        ("amount", Value::from("9".repeat(77))),
        ("address", Value::from("z1invalid")),
        (
            "momentumAcknowledged",
            Value::Array(vec![Value::from("00"), Value::from(1)]),
        ),
        ("publicKey", Value::Null),
    ] {
        let mut value = parsed.clone();
        value[field] = invalid;
        let capture = serde_json::to_vec(&value).unwrap();
        assert!(
            matches!(
                journal.recover_from_rpc(rpc_observation(&capture, hash)),
                Err(Error::Rpc(RpcError::Encoding))
            ),
            "{field}"
        );
    }
    let mut snapshot = parsed.clone();
    snapshot["signature"] = Value::from("A".repeat(86) + "==");
    let snapshot = serde_json::to_vec(&snapshot).unwrap();
    assert!(matches!(
        journal.recover_from_rpc(rpc_observation(&snapshot, hash)),
        Err(Error::Rpc(RpcError::Send(
            ptlc_crypto_core::nom_send::SendError::Signature
        )))
    ));
    let duplicate = std::str::from_utf8(SHORT_RPC)
        .unwrap()
        .replace("\"version\": 1,", "\"version\": 1, \"version\": 1,");
    assert!(matches!(
        journal.recover_from_rpc(rpc_observation(duplicate.as_bytes(), hash)),
        Err(Error::Rpc(RpcError::Encoding))
    ));
    assert!(matches!(
        journal.recover_from_rpc(rpc_observation(&[0; rpc::MAX_CAPTURE_BYTES + 1], hash)),
        Err(Error::Rpc(RpcError::Size))
    ));
    assert_eq!(journal.status().unwrap(), Status::Empty);
}

#[test]
fn kill_after_rpc_charge_preserves_capture_and_refuses_retry() {
    let fixtures = fixtures();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let path = directory();
    drop(RecoveryJournal::create(&path, &terms).unwrap());
    kill_after_sync(&path, "rpc-charge", &terms, None);
    let mut journal = RecoveryJournal::open(&path, &terms).unwrap();
    assert_eq!(journal.status().unwrap(), Status::RecoveryOutcomeUnknown);
    assert!(matches!(
        journal.recover_from_rpc(rpc_observation(SHORT_RPC, fixtures.short.block_hash)),
        Err(Error::RecoveryOutcomeUnknown)
    ));
    assert!(matches!(
        journal.recover(observation(&fixtures.short)),
        Err(Error::DifferentOriginal)
    ));
}
