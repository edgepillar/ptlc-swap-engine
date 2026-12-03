use std::{env, fs, os::unix::fs::{DirBuilderExt, PermissionsExt}, path::{Path, PathBuf}, process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering}};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ptlc_crypto_core::{AdaptorPoint, VerificationKey, musig2_compat::import_legacy, nom_unlock::FixedUnlock};
use ptlc_swap_engine::{LegTerms, PreparedTerms, RecoveryJournal, Terms, archive::ExchangeArchive,
    exchange::{CaptureArchive, ResolutionRpcEvidence, ResolutionRpcLegEvidence, RpcLegEvidence}, funding, payout,
    scan::Receipt, view::{MomentumId, ProducerPin, ProducerPins, Selection, Transcript}, view_history::{AnchorPin, ViewHistory}};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn private_directory(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

fn directory() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let index = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = env::temp_dir().join(format!("nom-review-cli-{}-{index}", std::process::id()));
    private_directory(&path);
    path
}

fn bytes<const N: usize>(value: &Value) -> [u8; N] {
    let raw = value.as_str().unwrap();
    assert_eq!(raw.len(), 2 * N);
    std::array::from_fn(|index| u8::from_str_radix(&raw[2 * index..2 * index + 2], 16).unwrap())
}

fn hex(value: &[u8]) -> String {
    value.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn review(config: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ptlc-review")).arg(config).output().unwrap()
}

fn make_receipt(config: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ptlc-review")).arg("--receipt").arg(config).output().unwrap()
}

fn verify_receipt(config: &Path, receipt: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ptlc-review")).arg("--verify-receipt").arg(config).arg(receipt).output().unwrap()
}

fn receipt_digest(payload: &Value) -> String {
    let mut digest = Sha256::new();
    digest.update(b"Zenon/PTLC/NoM/review-receipt/v1\0");
    digest.update(serde_json::to_vec(payload).unwrap());
    hex(&digest.finalize())
}

fn assert_error(output: Output, code: &str) {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error, json!({"schema":"ptlc-nom-resolution-error-v1", "code":code}));
}

fn configure(root: &Path) -> Value {
    let vector: Value = serde_json::from_slice(include_bytes!("../fixtures/nom_exchange_v1.json")).unwrap();
    let signed: Value = serde_json::from_slice(include_bytes!("../fixtures/nom_momentum_view_v1.json")).unwrap();
    let mut entries = Vec::new();
    for key in signed["views"]["signed_extension"].as_array().unwrap() {
        entries.push(signed["records"][key.as_str().unwrap()].clone());
    }
    let chain_id = vector["chain_id"].as_u64().unwrap();
    let anchor = &signed["signed_anchor"];
    let anchor = AnchorPin { chain_id, source_id: [1; 32], anchor: MomentumId {
        height: anchor["height"].as_str().unwrap().parse().unwrap(), hash: bytes(&anchor["hash_hex"]),
    } };
    let pins: Vec<_> = entries.iter().map(|row| ProducerPin {
        momentum: MomentumId { height: row["height"].as_u64().unwrap(), hash: bytes(&row["hash"]) },
        public_key: STANDARD.decode(row["publicKey"].as_str().unwrap()).unwrap().try_into().unwrap(),
    }).collect();
    let producers = ProducerPins::new(Selection { source_id: anchor.source_id, chain_id, anchor: anchor.anchor,
        first_request_id: 1 }, &pins).unwrap();
    let producer_selection = producers.digest();

    let short = &vector["short"];
    let long = &vector["long"];
    let deposit = |row: &Value| funding::Deposit { funder: bytes(&row["funder"]), expires_at: row["expires_at"].as_u64().unwrap() };
    let asset = |row: &Value| {
        let mut amount = [0; 32];
        amount[16..].copy_from_slice(&row["amount"].as_str().unwrap().parse::<u128>().unwrap().to_be_bytes());
        payout::Asset { token: bytes(&row["token"]), amount }
    };
    let funding = funding::Opening { context_root: [3; 32], minimum_gap_seconds: 900, short: deposit(short), long: deposit(long) };
    let assets = payout::Opening { context_digest: funding.context_digest(), short: asset(short), long: asset(long) };
    let adaptor = bytes(&vector["adaptor"]);
    let leg = |row: &Value| {
        let entry_id = bytes(&row["entry_id"]);
        let recipient = bytes(&row["recipient"]);
        let entry_key = bytes(&row["entry_key"]);
        let legacy: [u8; 65] = bytes(&row["presignature"]);
        let unlock = FixedUnlock::new(chain_id, entry_id, recipient).unwrap();
        let pre_signature = import_legacy(&legacy, &VerificationKey::from_bytes(entry_key).unwrap(),
            &AdaptorPoint::from_bytes(adaptor).unwrap(), unlock.message()).unwrap().to_bytes();
        LegTerms { entry_id, recipient, entry_key, pre_signature }
    };
    let terms = Terms { agreement_digest: assets.agreement_digest(), chain_id, adaptor, short: leg(short), long: leg(long) };

    let journal_path = root.join("journal");
    let history_path = root.join("views");
    let rpc_path = root.join("rpc");
    let capture_path = root.join("captures");
    for path in [&journal_path, &history_path, &rpc_path, &capture_path] {
        private_directory(path);
    }
    let prepared = PreparedTerms::new(&terms).unwrap();
    let journal = RecoveryJournal::create(&journal_path, &prepared).unwrap();
    let mut history = ViewHistory::create_pinned(&history_path, anchor, producers).unwrap();
    let reply = |id, result| serde_json::to_vec(&json!({"jsonrpc":"2.0","id":id,"result":result})).unwrap();
    let transcript = |rows: &[Value]| {
        let tip = rows.last().unwrap();
        Transcript { frontier_before: reply(91, tip.clone()),
            momentums: Some(reply(92, json!({"count":tip["height"],"list":rows}))), frontier_after: reply(93, tip.clone()) }
    };
    let baseline = history.append(91, &transcript(&entries[..1])).unwrap();
    let rpc = ExchangeArchive::open(&rpc_path).unwrap();
    let body = &short["create"];
    let request = serde_json::to_vec(&json!({"jsonrpc":"2.0","id":12,"method":"ledger.getAccountBlockByHash","params":[body["hash"]]})).unwrap();
    let result = reply(12, body.clone());
    let receipt = Receipt { source_id: anchor.source_id, block_hash: bytes(&body["hash"]), request_digest: Sha256::digest(&request).into(),
        reply_digest: Sha256::digest(&result).into(), capture_digest: Sha256::digest(serde_json::to_vec(body).unwrap()).into() };
    rpc.retain(&receipt, &request, &result).unwrap();
    let captures = CaptureArchive::open(&capture_path).unwrap();
    let retained = captures.retain_resolution_at(&rpc, &journal, &history, &baseline.digest, &funding, &assets,
        ResolutionRpcEvidence { short: Some(ResolutionRpcLegEvidence { unlock: RpcLegEvidence { create: receipt.digest(),
            create_receive: None, unlock_receive: None, recipient_receive: None }, reclaim: None }), long: None }).unwrap();
    let head = history.append(91, &transcript(&entries)).unwrap();

    let leg_to_json = |leg: &LegTerms, deposit: funding::Deposit, asset: payout::Asset| {
        json!({"entry_id":hex(&leg.entry_id), "recipient":hex(&leg.recipient), "entry_key":hex(&leg.entry_key),
            "pre_signature":hex(&leg.pre_signature), "funder":hex(&deposit.funder), "expires_at":deposit.expires_at,
            "token":hex(&asset.token), "amount":hex(&asset.amount)})
    };
    let pins: Vec<_> = pins.iter().map(|pin| json!({"momentum":{"height":pin.momentum.height, "hash":hex(&pin.momentum.hash)},
        "public_key":hex(&pin.public_key)})).collect();
    json!({"schema":"ptlc-nom-resolution-review-v1",
        "directories":{"journal":journal_path,"view_history":history_path,"captures":capture_path,"rpc":rpc_path},
        "capture_manifest":hex(&retained.digest),
        "history":{"source_id":hex(&anchor.source_id),"anchor":{"height":anchor.anchor.height,"hash":hex(&anchor.anchor.hash)},"producers":pins},
        "agreement":{"chain_id":chain_id,"adaptor":hex(&terms.adaptor),"context_root":hex(&funding.context_root),
            "minimum_gap_seconds":funding.minimum_gap_seconds,"short":leg_to_json(&terms.short,funding.short,assets.short),
            "long":leg_to_json(&terms.long,funding.long,assets.long)},
        "policy":{"expected_head":hex(&head.digest),"producer_selection":hex(&producer_selection),"reference_time":706,
            "maximum_age_seconds":4,"minimum_successors":2}})
}

fn retained_files(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut files = Vec::new();
    for name in ["journal", "views", "captures", "rpc"] {
        for entry in fs::read_dir(root.join(name)).unwrap() {
            let path = entry.unwrap().path();
            files.push((path.clone(), fs::read(path).unwrap()));
        }
    }
    files.sort_unstable();
    files
}

struct ReadOnlyStores(Vec<(PathBuf, fs::Permissions)>);

impl ReadOnlyStores {
    fn protect(root: &Path) -> Self {
        let mut restore = Self(Vec::new());
        for name in ["journal", "views", "captures", "rpc"] {
            let directory = root.join(name);
            for entry in fs::read_dir(&directory).unwrap() {
                let path = entry.unwrap().path();
                restore.protect_path(path, 0o400);
            }
            restore.protect_path(directory, 0o500);
        }
        restore
    }

    fn protect_path(&mut self, path: PathBuf, mode: u32) {
        let permissions = fs::metadata(&path).unwrap().permissions();
        self.0.push((path.clone(), permissions));
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    }
}

impl Drop for ReadOnlyStores {
    fn drop(&mut self) {
        for (path, permissions) in self.0.drain(..).rev() {
            fs::set_permissions(path, permissions).unwrap();
        }
    }
}

#[test]
fn local_review_uses_real_archives_without_changing_retained_files() {
    let root = directory();
    let input = root.join("review input.json");
    let config = configure(&root);
    let before = retained_files(&root);
    let _read_only = ReadOnlyStores::protect(&root);
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let output = review(&input);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(output.stderr.is_empty());
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema"], "ptlc-nom-resolution-report-v1");
    assert_eq!(report["head"]["digest"], config["policy"]["expected_head"]);
    assert_eq!(report["relation"], "extension");
    assert_eq!(report["age_seconds"], 4);
    assert_eq!(report["short"]["funding"], "send_outside_view");
    assert_eq!(report["short"]["resolution"], "unresolved");
    assert_eq!(report["short"]["payout_depth"]["status"], "unobserved");
    assert_eq!(report["short"]["credit_depth"]["status"], "unobserved");
    assert!(report["long"].is_null());
    assert!(!String::from_utf8_lossy(&output.stdout).contains(root.to_str().unwrap()));
    assert_eq!(retained_files(&root), before);
}

#[test]
fn local_review_returns_only_bounded_error_codes_on_policy_failure() {
    let root = directory();
    let input = root.join("review input.json");
    let config = configure(&root);
    for (field, value, code) in [("expected_head", Value::from("06".repeat(32)), "head_mismatch"),
        ("reference_time", Value::from(707), "stale_tip"), ("producer_selection", Value::from("09".repeat(32)), "producer_selection")] {
        let mut attempted = config.clone();
        attempted["policy"][field] = value;
        fs::write(&input, serde_json::to_vec(&attempted).unwrap()).unwrap();
        let output = review(&input);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let error: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(error, json!({"schema":"ptlc-nom-resolution-error-v1","code":code}));
    }
}

#[test]
fn local_review_rejects_oversized_and_ambiguous_config_without_opening_stores() {
    let root = directory();
    let input = root.join("review input.json");
    for (bytes, code) in [(vec![b' ';32 * 1024 + 1], "config_size"),
        (br#"{"schema":"ptlc-nom-resolution-review-v1","schema":"duplicate"}"#.to_vec(), "config_format")] {
        fs::write(&input, bytes).unwrap();
        let output = review(&input);
        assert!(output.stdout.is_empty());
        assert_eq!(output.status.code(), Some(1));
        let error: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(error["code"], code);
    }
    assert_eq!(fs::read_dir(root).unwrap().count(), 1);
}

#[test]
fn review_receipts_reproduce_independently_of_config_path_spelling() {
    let root = directory();
    let input = root.join("review.json");
    let alternative = root.join("review alternate.json");
    let receipt_path = root.join("review receipt.json");
    let mut config = configure(&root);
    let original_archives = retained_files(&root);
    let _read_only = ReadOnlyStores::protect(&root);
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let output = make_receipt(&input);
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let original: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(original["schema"], "ptlc-nom-resolution-receipt-v1");
    assert_eq!(original["payload"]["capture_manifest"], config["capture_manifest"]);
    assert_eq!(original["payload"]["chain_id"], config["agreement"]["chain_id"]);
    assert_eq!(original["digest"], receipt_digest(&original["payload"]));
    let standalone: Value = serde_json::from_slice(&review(&input).stdout).unwrap();
    assert_eq!(original["payload"]["report"], standalone);
    assert!(!String::from_utf8_lossy(&output.stdout).contains(root.to_str().unwrap()));

    config["directories"]["view_history"] = json!(root.join("views/./"));
    fs::write(&alternative, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    let replay = make_receipt(&alternative);
    assert!(replay.status.success());
    assert_eq!(replay.stdout, output.stdout);
    fs::write(&receipt_path, &output.stdout).unwrap();
    let checked = verify_receipt(&alternative, &receipt_path);
    assert!(checked.status.success());
    let verification: Value = serde_json::from_slice(&checked.stdout).unwrap();
    assert_eq!(verification, json!({"schema":"ptlc-nom-resolution-receipt-check-v1", "receipt_digest":original["digest"], "verified":true}));
    assert_eq!(retained_files(&root), original_archives);
}

#[test]
fn review_receipts_reject_self_consistent_changes_and_a_different_policy() {
    let root = directory();
    let input = root.join("review.json");
    let receipt_path = root.join("review receipt.json");
    let mut config = configure(&root);
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let output = make_receipt(&input);
    assert!(output.status.success());
    let mut changed: Value = serde_json::from_slice(&output.stdout).unwrap();
    changed["payload"]["report"]["age_seconds"] = json!(0);
    changed["digest"] = json!(receipt_digest(&changed["payload"]));
    fs::write(&receipt_path, format!("{changed}\n")).unwrap();
    assert_error(verify_receipt(&input, &receipt_path), "receipt_mismatch");

    fs::write(&receipt_path, &output.stdout).unwrap();
    config["policy"]["minimum_successors"] = json!(3);
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    assert!(review(&input).status.success());
    assert_error(verify_receipt(&input, &receipt_path), "receipt_mismatch");
}

#[test]
fn review_receipt_verification_bounds_input_and_rechecks_the_archived_rpc_exchange() {
    let root = directory();
    let input = root.join("review.json");
    let receipt_path = root.join("review receipt.json");
    let config = configure(&root);
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let output = make_receipt(&input);
    assert!(output.status.success());
    fs::write(&receipt_path, vec![b' '; 16 * 1024 + 1]).unwrap();
    assert_error(verify_receipt(&input, &receipt_path), "receipt_size");

    fs::write(&receipt_path, &output.stdout).unwrap();
    let object = fs::read_dir(root.join("rpc")).unwrap().next().unwrap().unwrap().path();
    let mut changed = fs::read(&object).unwrap();
    *changed.last_mut().unwrap() ^= 1;
    fs::write(&object, &changed).unwrap();
    assert_error(verify_receipt(&input, &receipt_path), "rpc_archive");
    assert_eq!(fs::read(object).unwrap(), changed);
}
