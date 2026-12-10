use std::{
    collections::VecDeque,
    env, fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
    thread,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ptlc_crypto_core::{
    AdaptorPoint, VerificationKey, musig2_compat::import_legacy, nom_unlock::FixedUnlock,
};
use ptlc_swap_engine::{
    LegTerms, PreparedTerms, RecoveryJournal, RpcObservation, ShortObservation, Terms,
    archive::ExchangeArchive,
    exchange::{
        CaptureArchive, Collection, CollectionPlan, LegBlocks, ResolutionRpcEvidence,
        ResolutionRpcLegEvidence, RpcLegEvidence,
    },
    funding,
    local_http::LoopbackHttpSource,
    payout,
    scan::{ObservationSource, Receipt},
    view::{MomentumId, ProducerPin, ProducerPins, Selection, Transcript},
    view_history::{AnchorPin, ViewHistory},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[allow(dead_code)]
#[path = "../src/bin/common/config.rs"]
mod cli_config;

#[path = "support/signed_handoff.rs"]
mod signed_handoff;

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
    Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
        .arg(config)
        .output()
        .unwrap()
}

fn compare(left: &Path, right: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
        .arg("--compare")
        .arg(left)
        .arg(right)
        .output()
        .unwrap()
}

fn observe(action: &str, config: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ptlc-observe"))
        .arg(action)
        .arg(config)
        .output()
        .unwrap()
}

fn verify_short(config: &Path, digest: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ptlc-observe"))
        .arg("--verify-short")
        .arg(config)
        .arg(digest)
        .output()
        .unwrap()
}

fn recover(config: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ptlc-recover"))
        .arg("--finish")
        .arg(config)
        .output()
        .unwrap()
}

fn check_recovery(config: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ptlc-recover"))
        .arg("--check")
        .arg(config)
        .output()
        .unwrap()
}

fn make_receipt(config: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
        .arg("--receipt")
        .arg(config)
        .output()
        .unwrap()
}

fn verify_receipt(config: &Path, receipt: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
        .arg("--verify-receipt")
        .arg(config)
        .arg(receipt)
        .output()
        .unwrap()
}

fn check_handoff_receipt(config: &Path, receipt: &Path, tail: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
        .arg("--check-handoff-receipt")
        .arg(config)
        .arg(receipt)
        .arg(tail)
        .output()
        .unwrap()
}

fn assert_handoff_link_error(output: Output, code: &str) {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stderr).unwrap(),
        json!({"schema":"ptlc-nom-handoff-receipt-link-error-v1", "code":code})
    );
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
    assert_eq!(
        error,
        json!({"schema":"ptlc-nom-resolution-error-v1", "code":code})
    );
}

fn assert_proof_error(output: Output, code: &str) {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(
        error,
        json!({"schema":"ptlc-bitcoin-funding-proof-error-v1", "code":code})
    );
}

fn configure(root: &Path) -> Value {
    configure_archives(root, ArchiveSetup::Review).0
}

#[derive(Clone, Copy)]
enum ArchiveSetup {
    Review,
    RetainedLongOriginal,
    Interrupted,
    Observe([u8; 32]),
    Uninitialized([u8; 32]),
    Compare {
        source: [u8; 32],
        prefix: bool,
        context: u8,
    },
    CompareRetainedOriginal {
        source: [u8; 32],
        prefix: bool,
    },
}

fn unlock_selection<'a>(leg: &Value, original: &'a [u8]) -> ptlc_swap_engine::Selection<'a> {
    ptlc_swap_engine::Selection {
        original,
        original_digest: bytes(&leg["unlock_digest"]),
        block_hash: bytes(&leg["unlock_hash"]),
    }
}

fn signed_entries(data: &Value) -> Vec<Value> {
    data["views"]["signed_extension"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| data["records"][key.as_str().unwrap()].clone())
        .collect()
}

fn reply(id: u64, result: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"jsonrpc":"2.0","id":id,"result":result})).unwrap()
}

#[test]
fn genesis_prefix_review_checks_the_signed_page_without_account_headers() {
    use ed25519_dalek::{Signer, SigningKey};
    use sha3::Sha3_256;

    let root = directory();
    let config_path = root.join("archive.json");
    let request_path = root.join("request.json");
    let reply_path = root.join("reply.json");
    let genesis_path = root.join("genesis.json");
    let anchor = MomentumId {
        height: 1,
        hash: [6; 32],
    };
    let selection = Selection {
        source_id: [7; 32],
        chain_id: 619,
        anchor,
        first_request_id: 9,
    };
    let key = SigningKey::from_bytes(&[8; 32]);
    let public_key = key.verifying_key().to_bytes();
    let timestamp = 1_000_u64;
    let changes = [0; 32];
    let mut digest = Sha3_256::new();
    digest.update(1_u64.to_be_bytes());
    digest.update(selection.chain_id.to_be_bytes());
    digest.update(anchor.hash);
    digest.update(2_u64.to_be_bytes());
    digest.update(timestamp.to_be_bytes());
    digest.update(Sha3_256::digest([]));
    digest.update(Sha3_256::digest([]));
    digest.update(changes);
    let end = MomentumId {
        height: 2,
        hash: digest.finalize().into(),
    };
    let row = json!({"version":1, "chainIdentifier":selection.chain_id, "height":end.height,
        "hash":hex(&end.hash), "previousHash":hex(&anchor.hash), "timestamp":timestamp,
        "changesHash":hex(&changes), "data":"", "content":[],
        "publicKey":STANDARD.encode(public_key), "signature":STANDARD.encode(key.sign(&end.hash).to_bytes())});
    let request = serde_json::to_vec(&json!({"jsonrpc":"2.0", "id":9,
        "method":"ledger.getMomentumsByHeight", "params":[2, 1]}))
    .unwrap();
    let original = reply(9, json!({"count":4, "list":[row]}));
    let mut address = [0; 20];
    address[1..].copy_from_slice(&Sha3_256::digest(public_key)[..19]);
    let encoded_address =
        bech32::encode::<bech32::Bech32>(bech32::Hrp::parse("z").unwrap(), &address).unwrap();
    let genesis = serde_json::to_vec(
        &json!({"ChainIdentifier":selection.chain_id, "PillarConfig":{
            "Pillars":[{"BlockProducingAddress":encoded_address}]
        }}),
    )
    .unwrap();
    fs::write(&request_path, &request).unwrap();
    fs::write(&reply_path, &original).unwrap();
    fs::write(&genesis_path, &genesis).unwrap();

    let pin = ProducerPin {
        momentum: end,
        public_key,
    };
    let id = |point: MomentumId| json!({"height":point.height, "hash":hex(&point.hash)});
    let config = json!({
        "schema":"ptlc-nom-momentum-archive-v1", "chain_id":selection.chain_id,
        "history":{"source_id":hex(&selection.source_id), "anchor":id(anchor),
            "producers":[{"momentum":id(end), "public_key":hex(&public_key)}]},
        "producer_selection":hex(&ProducerPins::new(selection, &[pin]).unwrap().digest()),
        "request_id":9, "request":request_path, "reply":reply_path, "earlier":id(anchor), "end":id(end),
        "headers":[], "genesis_producers":{"path":genesis_path, "sha256":hex(&Sha256::digest(&genesis))},
        "exchange_sha256":{"request":hex(&Sha256::digest(&request)), "reply":hex(&Sha256::digest(&original))}
    });
    let run = |config: &Value| {
        fs::write(&config_path, serde_json::to_vec(config).unwrap()).unwrap();
        Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
            .arg("--nom-momentum-archive")
            .arg(&config_path)
            .output()
            .unwrap()
    };
    let result = run(&config);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["scope"], "signed_genesis_prefix");
    assert_eq!(report["membership"], json!([]));
    assert_eq!(report["end"], id(end));
    assert_eq!(report["genesis_producers"]["selected_producers"], 1);
    assert_eq!(report["action_permission"], "none");

    let refused = |input: &Value, code| {
        let result = run(input);
        assert_eq!(result.status.code(), Some(1));
        assert!(result.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&result.stderr).unwrap(),
            json!({"schema":"ptlc-nom-momentum-archive-error-v1", "code":code})
        );
    };
    let mut bound = config.clone();
    bound["producer_genesis_sha256"] = bound["genesis_producers"]["sha256"].clone();
    assert!(run(&bound).status.success());
    let mut wrong_genesis = bound.clone();
    wrong_genesis["producer_genesis_sha256"] = json!(hex(&[0x41; 32]));
    refused(&wrong_genesis, "archive_producer_genesis_binding");
    bound.as_object_mut().unwrap().remove("genesis_producers");
    refused(&bound, "archive_producer_genesis_binding");

    let observation_path = root.join("candidate-observation.json");
    let image_id = format!("sha256:{}", hex(&[0x31; 32]));
    let compose_digest = hex(&[0x32; 32]);
    let role_names = ["pillar", "rpc", "pillar2", "pillar3", "observer"];
    let roles = role_names
        .iter()
        .map(|name| (name.to_string(), json!("running")))
        .collect::<serde_json::Map<_, _>>();
    let reported_ptlc_spork = role_names.iter().map(|name| (name.to_string(), json!({
        "frontier":id(end), "status":"REPORTED_ACTIVE", "activated":true, "enforcement_height":2,
    }))).collect::<serde_json::Map<_,_>>();
    let mut observation = json!({"schema":"ptlc-rc3-candidate-observation-v1","runtime":"READ_ONLY_OBSERVED",
        "action_permission":"none","image_id":image_id,"compose_plan_sha256":compose_digest,
        "chain_id":selection.chain_id,"genesis_momentum":hex(&anchor.hash),"roles":roles,
        "reported_ptlc_spork":reported_ptlc_spork});
    let pin_observation = |value: &Value| {
        let bytes = serde_json::to_vec(value).unwrap();
        fs::write(&observation_path, &bytes).unwrap();
        json!({"path":observation_path,"sha256":hex(&Sha256::digest(bytes)),
            "image_id":image_id,"compose_plan_sha256":compose_digest})
    };
    let mut candidate = config.clone();
    candidate["candidate_observation"] = pin_observation(&observation);
    let verified = run(&candidate);
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );
    let verified: Value = serde_json::from_slice(&verified.stdout).unwrap();
    let state = &verified["candidate_observation"];
    assert_eq!(state["roles"]["rpc"]["frontier"], id(end));
    assert_eq!(state["all_roles_reported_active"], true);
    assert_eq!(state["shared_enforcement_height"], 2);
    assert_eq!(verified["finality"], "not_established");

    candidate["candidate_observation"]["sha256"] = json!(hex(&[0x55; 32]));
    refused(&candidate, "candidate_observation_digest");
    observation["reported_ptlc_spork"]["rpc"]["frontier"]["hash"] = json!(hex(&[0x56; 32]));
    candidate["candidate_observation"] = pin_observation(&observation);
    refused(&candidate, "candidate_observation_frontier");
    observation["reported_ptlc_spork"]["rpc"]["frontier"] = id(anchor);
    candidate["candidate_observation"] = pin_observation(&observation);
    refused(&candidate, "candidate_observation_status");
    observation["reported_ptlc_spork"]["rpc"]["status"] = json!("SCHEDULED");
    candidate["candidate_observation"] = pin_observation(&observation);
    let earlier = run(&candidate);
    assert!(
        earlier.status.success(),
        "{}",
        String::from_utf8_lossy(&earlier.stderr)
    );
    let earlier: Value = serde_json::from_slice(&earlier.stdout).unwrap();
    assert_eq!(
        earlier["candidate_observation"]["roles"]["rpc"]["frontier"],
        id(anchor)
    );
    assert_eq!(
        earlier["candidate_observation"]["all_roles_reported_active"],
        false
    );
    observation["runtime"] = json!("NOT_STARTED");
    observation
        .as_object_mut()
        .unwrap()
        .remove("reported_ptlc_spork");
    candidate["candidate_observation"] = pin_observation(&observation);
    refused(&candidate, "candidate_observation_scope");

    let peer_request_path = root.join("peer-request.json");
    let peer_reply_path = root.join("peer-reply.json");
    let peer_request = serde_json::to_vec(&json!({"jsonrpc":"2.0", "id":10,
        "method":"ledger.getMomentumsByHeight", "params":[2, 1]}))
    .unwrap();
    let primary_result: Value = serde_json::from_slice(&original).unwrap();
    let peer_reply = reply(
        10,
        json!({"count":6, "list":primary_result["result"]["list"]}),
    );
    fs::write(&peer_request_path, &peer_request).unwrap();
    fs::write(&peer_reply_path, &peer_reply).unwrap();
    let mut two_sources = config.clone();
    two_sources["corroborating_exchange"] = json!({
        "source_id":hex(&[9; 32]), "request_id":10, "request":peer_request_path, "reply":peer_reply_path,
        "exchange_sha256":{"request":hex(&Sha256::digest(&peer_request)), "reply":hex(&Sha256::digest(&peer_reply))},
    });
    let result = run(&two_sources);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(
        report["corroborating_exchange"]["status"],
        "matching_signed_prefix"
    );
    assert_eq!(report["corroborating_exchange"]["request_id"], 10);
    assert_eq!(
        report["corroborating_exchange"]["reply_sha256"],
        hex(&Sha256::digest(&peer_reply))
    );
    assert_eq!(report["corroborating_exchange"]["common_tip"], id(end));
    assert_eq!(report["finality"], "not_established");
    for (name, value) in [
        ("source_id", json!(hex(&selection.source_id))),
        ("request_id", json!(9)),
    ] {
        let mut repeated = two_sources.clone();
        repeated["corroborating_exchange"][name] = value;
        refused(&repeated, "corroborating_exchange_selection");
    }
    let mut wrong_digest = two_sources.clone();
    wrong_digest["corroborating_exchange"]["exchange_sha256"]["reply"] = json!(hex(&[5; 32]));
    refused(&wrong_digest, "corroborating_exchange_read_or_digest");
    let wrong_id = reply(
        11,
        json!({"count":6, "list":primary_result["result"]["list"]}),
    );
    fs::write(peer_reply_path, &wrong_id).unwrap();
    two_sources["corroborating_exchange"]["exchange_sha256"]["reply"] =
        json!(hex(&Sha256::digest(&wrong_id)));
    refused(&two_sources, "corroborating_archive");

    for field in ["genesis_producers", "exchange_sha256"] {
        let mut incomplete = config.clone();
        incomplete.as_object_mut().unwrap().remove(field);
        refused(&incomplete, "archive_selection");
    }
    let mut later = config.clone();
    later["earlier"]["hash"] = json!(hex(&[4; 32]));
    refused(&later, "archive_selection");
    let mut padded = original;
    padded.push(b'\n');
    fs::write(reply_path, padded).unwrap();
    refused(&config, "archive_exchange_digest");
}

#[test]
fn momentum_archive_review_binds_exchange_and_exact_prefix_membership() {
    let root = directory();
    let path = root.join("archive.json");
    let request_path = root.join("request.json");
    let reply_path = root.join("reply.json");
    let data: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_momentum_view_v1.json")).unwrap();
    let rows = signed_entries(&data);
    let chain_id = rows[0]["chainIdentifier"].as_u64().unwrap();
    let anchor = MomentumId {
        height: data["signed_anchor"]["height"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap(),
        hash: bytes(&data["signed_anchor"]["hash_hex"]),
    };
    let pins: Vec<_> = rows
        .iter()
        .map(|row| ProducerPin {
            momentum: MomentumId {
                height: row["height"].as_u64().unwrap(),
                hash: bytes(&row["hash"]),
            },
            public_key: STANDARD
                .decode(row["publicKey"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        })
        .collect();
    let selection = Selection {
        source_id: [7; 32],
        chain_id,
        anchor,
        first_request_id: 9,
    };
    let end = pins.last().unwrap().momentum;
    let id = |point: MomentumId| json!({"height":point.height,"hash":hex(&point.hash)});
    let entry = &rows[0]["content"][0];
    let (_, address) = bech32::decode(entry["address"].as_str().unwrap()).unwrap();
    let config = json!({
        "schema":"ptlc-nom-momentum-archive-v1", "chain_id":chain_id,
        "history":{"source_id":hex(&selection.source_id), "anchor":id(anchor),
            "producers":pins.iter().map(|pin| json!({"momentum":id(pin.momentum),
                "public_key":hex(&pin.public_key)})).collect::<Vec<_>>()},
        "producer_selection":hex(&ProducerPins::new(selection, &pins).unwrap().digest()),
        "request_id":9, "request":request_path, "reply":reply_path, "earlier":id(anchor), "end":id(end),
        "headers":[{"address":hex(&address), "height":entry["height"], "hash":entry["hash"]}]
    });
    let request = json!({"jsonrpc":"2.0","id":9,"method":"ledger.getMomentumsByHeight",
        "params":[anchor.height + 1, end.height - anchor.height]});
    let wire = reply(9, json!({"count":end.height + 8,"list":rows}));
    fs::write(&reply_path, &wire).unwrap();
    let run = |config: &Value, request: &Value| {
        fs::write(&path, serde_json::to_vec(config).unwrap()).unwrap();
        fs::write(&request_path, serde_json::to_vec(request).unwrap()).unwrap();
        Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
            .arg("--nom-momentum-archive")
            .arg(&path)
            .output()
            .unwrap()
    };
    let result = run(&config, &request);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["reply_sha256"], hex(&Sha256::digest(&wire)));
    assert_eq!(
        report["request_sha256"],
        hex(&Sha256::digest(serde_json::to_vec(&request).unwrap()))
    );
    assert_eq!(
        report["membership"][0]["through_earlier"]["status"],
        "outside_selected_view"
    );
    assert_eq!(
        report["membership"][0]["through_end"]["momentum"],
        id(pins[0].momentum)
    );
    assert_eq!(report["action_permission"], "none");
    assert!(report.get("genesis_producers").is_none());

    let refused = |config: &Value, request: &Value, code| {
        let result = run(config, request);
        assert_eq!(result.status.code(), Some(1));
        assert!(result.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&result.stderr).unwrap(),
            json!({"schema":"ptlc-nom-momentum-archive-error-v1","code":code})
        );
    };
    let hrp = bech32::Hrp::parse("z").unwrap();
    let addresses: std::collections::BTreeSet<_> = pins
        .iter()
        .map(|pin| {
            let hash = sha3::Sha3_256::digest(pin.public_key);
            let mut address = [0; 20];
            address[1..].copy_from_slice(&hash[..19]);
            bech32::encode::<bech32::Bech32>(hrp, &address).unwrap()
        })
        .collect();
    let genesis_path = root.join("genesis-producers.json");
    let mut genesis = json!({"ChainIdentifier":chain_id, "PillarConfig":{"Pillars":
        addresses.iter().map(|address| json!({"BlockProducingAddress":address})).collect::<Vec<_>>() }});
    let mut with_genesis = config.clone();
    let save_genesis = |input: &Value, review: &mut Value| {
        let bytes = serde_json::to_vec(input).unwrap();
        fs::write(&genesis_path, &bytes).unwrap();
        review["genesis_producers"] =
            json!({"path":genesis_path, "sha256":hex(&Sha256::digest(&bytes))});
    };
    save_genesis(&genesis, &mut with_genesis);
    let review = run(&with_genesis, &request);
    assert!(review.status.success());
    let output: Value = serde_json::from_slice(&review.stdout).unwrap();
    assert_eq!(
        output["genesis_producers"]["declared_producers"],
        addresses.len()
    );
    assert_eq!(output["genesis_producers"]["momentum_pins"], pins.len());
    with_genesis["genesis_producers"]["sha256"] = json!(hex(&[0x55; 32]));
    refused(&with_genesis, &request, "genesis_producer_digest");
    genesis["ChainIdentifier"] = json!(chain_id + 1);
    save_genesis(&genesis, &mut with_genesis);
    refused(&with_genesis, &request, "genesis_producer_profile");
    genesis["ChainIdentifier"] = json!(chain_id);
    let mut other = [0xee; 20];
    other[0] = 0;
    genesis["PillarConfig"]["Pillars"] = json!([
        {"BlockProducingAddress":bech32::encode::<bech32::Bech32>(hrp, &other).unwrap()},
    ]);
    save_genesis(&genesis, &mut with_genesis);
    refused(&with_genesis, &request, "genesis_producer_identity");

    for (field, replacement) in [
        ("id", json!(8)),
        ("method", json!("ledger.getFrontierMomentum")),
        ("params", json!([anchor.height, end.height - anchor.height])),
        (
            "params",
            json!([anchor.height + 1, end.height - anchor.height + 1]),
        ),
    ] {
        let mut wrong = request.clone();
        wrong[field] = replacement;
        refused(&config, &wrong, "archive_exchange_binding");
    }
    let mut wrong = config.clone();
    wrong["earlier"]["hash"] = json!(hex(&[0x55; 32]));
    refused(&wrong, &request, "archive_membership");
    wrong = config.clone();
    wrong["producer_selection"] = json!(hex(&[0x66; 32]));
    refused(&wrong, &request, "producer_selection");
    fs::write(
        &reply_path,
        reply(8, json!({"count":end.height,"list":rows})),
    )
    .unwrap();
    refused(&config, &request, "archive_exchange_binding");

    let first_row = &rows[0];
    let first_end = pins[0].momentum;
    let first_request = json!({"jsonrpc":"2.0","id":9,"method":"ledger.getMomentumsByHeight","params":[anchor.height + 1,1]});
    let first_reply = reply(9, json!({"count":end.height,"list":[first_row]}));
    fs::write(&reply_path, &first_reply).unwrap();
    let continuation_request_path = root.join("continuation-request.json");
    let continuation_reply_path = root.join("continuation-reply.json");
    let continuation = Selection {
        anchor: first_end,
        first_request_id: 11,
        ..selection
    };
    let continuation_request = serde_json::to_vec(&json!({"jsonrpc":"2.0","id":11,
        "method":"ledger.getMomentumsByHeight","params":[first_end.height + 1, end.height - first_end.height]})).unwrap();
    let continuation_reply = reply(11, json!({"count":end.height,"list":&rows[1..]}));
    fs::write(&continuation_request_path, &continuation_request).unwrap();
    fs::write(&continuation_reply_path, &continuation_reply).unwrap();
    let mut page = json!({"schema":"ptlc-nom-momentum-page-v1","chain_id":chain_id,"end":id(end),
        "history":{"source_id":hex(&selection.source_id),"anchor":id(first_end),
            "producers":&config["history"]["producers"].as_array().unwrap()[1..]},
        "request_id":11,"request":continuation_request_path,"reply":continuation_reply_path,
        "exchange_sha256":{"request":hex(&Sha256::digest(continuation_request)),
            "reply":hex(&Sha256::digest(continuation_reply))},
        "producer_selection":hex(&ProducerPins::new(continuation, &pins[1..]).unwrap().digest())});
    let manifest_path = root.join("continuation.json");
    let pin_manifest = |page: &Value| {
        let bytes = serde_json::to_vec(page).unwrap();
        fs::write(&manifest_path, &bytes).unwrap();
        json!({"path":manifest_path,"sha256":hex(&Sha256::digest(&bytes))})
    };
    let mut paged = config.clone();
    paged["first_page_end"] = id(first_end);
    paged["history"]["producers"] = json!([config["history"]["producers"][0]]);
    paged["producer_selection"] = json!(hex(&ProducerPins::new(selection, &pins[..1])
        .unwrap()
        .digest()));
    paged["exchange_sha256"] = json!({"request":hex(&Sha256::digest(serde_json::to_vec(&first_request).unwrap())),
        "reply":hex(&Sha256::digest(first_reply))});
    paged["continuation_pages"] = json!([pin_manifest(&page)]);
    let joined = run(&paged, &first_request);
    assert!(
        joined.status.success(),
        "{}",
        String::from_utf8_lossy(&joined.stderr)
    );
    let joined: Value = serde_json::from_slice(&joined.stdout).unwrap();
    assert_eq!(joined["membership"], report["membership"]);
    assert_eq!(joined["pages"][0]["end"], id(first_end));
    assert_eq!(joined["pages"][1]["anchor"], id(first_end));
    assert_eq!(joined["pages"][1]["end"], id(end));
    assert!(joined.get("request_sha256").is_none());
    let mut changed_manifest = paged.clone();
    changed_manifest["continuation_pages"][0]["sha256"] = json!(hex(&[7; 32]));
    refused(
        &changed_manifest,
        &first_request,
        "archive_page_manifest_digest",
    );

    let mut bound_pages = paged.clone();
    let mut bound_page = page.clone();
    genesis["PillarConfig"]["Pillars"] = json!(
        addresses
            .iter()
            .map(|address| json!({"BlockProducingAddress":address}))
            .collect::<Vec<_>>()
    );
    save_genesis(&genesis, &mut bound_pages);
    bound_page["producer_genesis_sha256"] = bound_pages["genesis_producers"]["sha256"].clone();
    bound_pages["continuation_pages"] = json!([pin_manifest(&bound_page)]);
    assert!(run(&bound_pages, &first_request).status.success());
    bound_page["producer_genesis_sha256"] = json!(hex(&[0x42; 32]));
    bound_pages["continuation_pages"] = json!([pin_manifest(&bound_page)]);
    refused(
        &bound_pages,
        &first_request,
        "archive_producer_genesis_binding",
    );
    pin_manifest(&page);

    let peer_source = hex(&[0x7a; 32]);
    let peer_exchange = |request_id, before: MomentumId, after: MomentumId, entries: &[Value]| {
        let request_path = root.join(format!("peer-{request_id}-request.json"));
        let reply_path = root.join(format!("peer-{request_id}-reply.json"));
        let request = serde_json::to_vec(&json!({"jsonrpc":"2.0","id":request_id,
            "method":"ledger.getMomentumsByHeight","params":[before.height + 1, after.height - before.height]})).unwrap();
        let original = reply(request_id, json!({"count":end.height + 7,"list":entries}));
        fs::write(&request_path, &request).unwrap();
        fs::write(&reply_path, &original).unwrap();
        json!({"source_id":peer_source,"request_id":request_id,"request":request_path,"reply":reply_path,
            "exchange_sha256":{"request":hex(&Sha256::digest(request)),"reply":hex(&Sha256::digest(original))}})
    };
    let mut complete = paged.clone();
    complete["required_corroborating_source"] = json!(peer_source);
    refused(&complete, &first_request, "corroborating_exchange_coverage");
    complete["corroborating_exchange"] = peer_exchange(12, anchor, first_end, &rows[..1]);
    refused(&complete, &first_request, "corroborating_exchange_coverage");
    page["corroborating_exchange"] = peer_exchange(13, first_end, end, &rows[1..]);
    page["corroborating_exchange"]["source_id"] = json!(hex(&[0x7b; 32]));
    complete["continuation_pages"] = json!([pin_manifest(&page)]);
    refused(&complete, &first_request, "corroborating_exchange_coverage");
    page["corroborating_exchange"]["source_id"] = json!(peer_source);
    complete["continuation_pages"] = json!([pin_manifest(&page)]);
    let accepted = run(&complete, &first_request);
    assert!(
        accepted.status.success(),
        "{}",
        String::from_utf8_lossy(&accepted.stderr)
    );
    let verified: Value = serde_json::from_slice(&accepted.stdout).unwrap();
    assert_eq!(
        verified["corroboration_coverage"],
        json!({"source_id":peer_source,
        "verified_pages":2,"verified_successors":end.height - anchor.height})
    );
    assert_eq!(verified["finality"], "not_established");
    page.as_object_mut()
        .unwrap()
        .remove("corroborating_exchange");

    page["history"]["anchor"]["hash"] = json!(hex(&[8; 32]));
    paged["continuation_pages"] = json!([pin_manifest(&page)]);
    refused(&paged, &first_request, "archive_page_link");

    fs::write(&reply_path, &wire).unwrap();
    let (resolution, _) = configure_archives(&root, ArchiveSetup::RetainedLongOriginal);
    let inputs = cli_config::parse::<Value, Value>(
        &serde_json::to_vec(&resolution).unwrap(),
        "ptlc-nom-resolution-review-v1",
    )
    .unwrap();
    let terms = PreparedTerms::new(&inputs.terms).unwrap();
    let journal = RecoveryJournal::open_for_review(&inputs.directories.journal, &terms).unwrap();
    let checkpoint = journal.checkpoint().unwrap();
    let selected_short_hash = journal.review_short_block_hash().unwrap().unwrap();
    drop(journal);
    let vector: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_exchange_v1.json")).unwrap();
    let capture = |name: &str, value: &Value| {
        let path = root.join(name);
        let bytes = serde_json::to_vec(value).unwrap();
        fs::write(&path, &bytes).unwrap();
        json!({"path":path, "sha256":hex(&Sha256::digest(bytes))})
    };
    let mut handoff = config.clone();
    handoff["headers"] = json!([]);
    handoff["short_handoff"] = json!({
        "agreement":resolution["agreement"], "journal":inputs.directories.journal,
        "journal_checkpoint":hex(&checkpoint),
        "timing_policy":{"reference_time":rows.last().unwrap()["timestamp"],"maximum_age_seconds":0,
            "long_confirmation_seconds":3},
        "create":capture("short-create.json", &vector["short"]["create"]),
        "create_receive":capture("short-create-receive.json", &vector["short"]["create_receive"]),
    });
    let retained = retained_files(&root);
    let checked = run(&handoff, &request);
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stderr)
    );
    let body: Value = serde_json::from_slice(&checked.stdout).unwrap();
    let historical = &body["short_handoff"];
    assert_eq!(historical["journal_checkpoint"], hex(&checkpoint));
    assert_eq!(historical["funding"], "send_outside_view");
    assert!(historical["short_confirmation"].is_null());
    assert!(historical["capture_sha256"]["unlock_receive"].is_null());
    assert_eq!(
        historical["long_confirmation_after_verified_send"]["timing_check"]["reason"],
        "verified_short_send_unobserved"
    );
    assert_eq!(historical["action_permission"], "none");

    let rpc_capture = |name: &str, id: u64, block: &Value, selected: &Value| {
        let request = root.join(format!("short-{name}-request.json"));
        let response = root.join(format!("short-{name}-reply.json"));
        let query = serde_json::to_vec(&json!({"jsonrpc":"2.0", "id":id,
            "method":"ledger.getAccountBlockByHash", "params":[selected]}))
        .unwrap();
        let account = serde_json::to_string_pretty(block).unwrap();
        let original = format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{account}}}"#);
        fs::write(&request, &query).unwrap();
        fs::write(&response, original.as_bytes()).unwrap();
        (
            json!({"block_hash":selected, "request":{"path":request,"sha256":hex(&Sha256::digest(&query))},
            "reply":{"path":response,"sha256":hex(&Sha256::digest(original.as_bytes()))}}),
            hex(&Sha256::digest(account.as_bytes())),
        )
    };
    let mut original_handoff = handoff.clone();
    original_handoff["earlier"] = id(pins[0].momentum);
    original_handoff["short_handoff"]["earlier_reference_time"] = rows[0]["timestamp"].clone();
    original_handoff["short_handoff"]["expected_short_block_hash"] =
        json!(hex(&selected_short_hash));
    let mut object_digests = serde_json::Map::new();
    for (id, name) in [
        (68, "create"),
        (69, "create_receive"),
        (70, "unlock_receive"),
    ] {
        let block = &vector["short"][name];
        let (exchange, object_digest) = rpc_capture(name, id, block, &block["hash"]);
        original_handoff["short_handoff"][name] = exchange;
        object_digests.insert(name.to_owned(), json!(object_digest));
    }
    let checked = run(&original_handoff, &request);
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stderr)
    );
    let body: Value = serde_json::from_slice(&checked.stdout).unwrap();
    let from_rpc = &body["short_handoff"];
    assert_eq!(
        from_rpc["selected_short_block_hash"],
        hex(&selected_short_hash)
    );
    assert_eq!(from_rpc["capture_sha256"], Value::Object(object_digests));
    assert_eq!(
        from_rpc["long_confirmation_after_verified_send"],
        historical["long_confirmation_after_verified_send"]
    );
    assert_eq!(
        from_rpc["journal_checkpoint"],
        historical["journal_checkpoint"]
    );
    assert_eq!(from_rpc["tip"], id(end));
    assert_eq!(from_rpc["earlier_prefix"]["tip"], id(pins[0].momentum));
    assert_eq!(
        from_rpc["earlier_prefix"]["timing_policy"]["reference_time"],
        rows[0]["timestamp"]
    );
    assert!(from_rpc["earlier_prefix"]["short_receive"].is_null());
    assert_eq!(from_rpc["earlier_prefix"]["action_permission"], "none");

    {
        let _read_only = ReadOnlyStores::protect(&root);
        let receipt_path = root.join("archive-receipt.json");
        let executable = env!("CARGO_BIN_EXE_ptlc-review");
        let issued = Command::new(executable)
            .arg("--nom-momentum-archive-receipt")
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            issued.status.success(),
            "{}",
            String::from_utf8_lossy(&issued.stderr)
        );
        assert!(
            !std::str::from_utf8(&issued.stdout)
                .unwrap()
                .contains(root.to_str().unwrap())
        );
        let receipt: Value = serde_json::from_slice(&issued.stdout).unwrap();
        assert_eq!(receipt["schema"], "ptlc-nom-momentum-archive-receipt-v1");
        assert_eq!(receipt["payload"]["report"], body);
        let mut digest = Sha256::new();
        digest.update(b"Zenon/PTLC/NoM/momentum-archive-receipt/v1\0");
        digest.update(receipt["payload"].to_string());
        assert_eq!(receipt["digest"], hex(&digest.finalize()));
        fs::write(&receipt_path, &issued.stdout).unwrap();

        let verify = || {
            Command::new(executable)
                .arg("--verify-nom-momentum-archive-receipt")
                .arg(&path)
                .arg(&receipt_path)
                .output()
                .unwrap()
        };
        let checked = verify();
        assert!(
            checked.status.success(),
            "{}",
            String::from_utf8_lossy(&checked.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&checked.stdout).unwrap(),
            json!({
                "schema":"ptlc-nom-momentum-archive-receipt-check-v1", "receipt_digest":receipt["digest"],
                "verified":true, "action_permission":"none",
            })
        );
        let expect_refusal = |code| {
            let output = verify();
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stdout.is_empty());
            assert_eq!(
                serde_json::from_slice::<Value>(&output.stderr).unwrap(),
                json!({"schema":"ptlc-nom-momentum-archive-receipt-error-v1", "code":code})
            );
        };
        let mut changed_policy = original_handoff.clone();
        changed_policy["short_handoff"]["timing_policy"]["long_confirmation_seconds"] = json!(4);
        assert!(run(&changed_policy, &request).status.success());
        expect_refusal("receipt_mismatch");
        assert!(run(&original_handoff, &request).status.success());

        let mut noncanonical = issued.stdout;
        noncanonical.push(b'\n');
        fs::write(&receipt_path, noncanonical).unwrap();
        expect_refusal("receipt_mismatch");
        fs::write(&receipt_path, vec![0u8; 128 * 1024 + 1]).unwrap();
        expect_refusal("receipt_size");
        assert_eq!(retained_files(&root), retained);
    }

    let mut wrong_short_hash = selected_short_hash;
    wrong_short_hash[0] ^= 1;
    let mut wrong_short = original_handoff.clone();
    wrong_short["short_handoff"]["expected_short_block_hash"] = json!(hex(&wrong_short_hash));
    refused(&wrong_short, &request, "short_handoff_selected_send");
    let mut reversed = original_handoff.clone();
    reversed["short_handoff"]["earlier_reference_time"] =
        json!(rows.last().unwrap()["timestamp"].as_u64().unwrap() + 1);
    refused(&reversed, &request, "short_handoff_reference_order");
    for name in ["create", "create_receive", "unlock_receive"] {
        let input = &original_handoff["short_handoff"][name];
        let selected = &from_rpc["account_rpc_exchanges"][name];
        assert_eq!(selected["block_hash"], input["block_hash"]);
        assert_eq!(selected["request_sha256"], input["request"]["sha256"]);
        assert_eq!(selected["reply_sha256"], input["reply"]["sha256"]);
    }
    for message in ["request", "reply"] {
        let mut tampered = original_handoff.clone();
        tampered["short_handoff"]["create"][message]["sha256"] = json!(hex(&[0; 32]));
        refused(&tampered, &request, "short_handoff_capture_digest");
    }
    let wrong_result = rpc_capture(
        "mismatched",
        71,
        &vector["short"]["create_receive"],
        &vector["short"]["create"]["hash"],
    )
    .0;
    original_handoff["short_handoff"]["create"] = wrong_result;
    refused(
        &original_handoff,
        &request,
        "short_handoff_account_exchange",
    );

    handoff["short_handoff"]["create"]["sha256"] = json!(hex(&[0; 32]));
    refused(&handoff, &request, "short_handoff_capture_digest");
    assert_eq!(retained_files(&root), retained);

    let account_request_path = root.join("account-request.json");
    let account_reply_path = root.join("account-reply.json");
    let account = &vector["short"]["create"];
    let selected = &account["hash"];
    let account_reply = reply(67, account.clone());
    let body = json!({"jsonrpc":"2.0","id":67,"method":"ledger.getAccountBlockByHash","params":[selected]});
    fs::write(&account_request_path, serde_json::to_vec(&body).unwrap()).unwrap();
    fs::write(&account_reply_path, &account_reply).unwrap();
    let mut account_review = config.clone();
    account_review["headers"] = json!([]);
    account_review["signed_account_send"] = json!({
        "block_hash":selected, "reply_sha256":hex(&Sha256::digest(&account_reply)),
        "request":account_request_path, "reply":account_reply_path,
    });
    let checked = run(&account_review, &request);
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stderr)
    );
    let body: Value = serde_json::from_slice(&checked.stdout).unwrap();
    let account = &body["signed_account_send"];
    assert_eq!(&account["account"]["hash"], selected);
    assert_eq!(
        account["through_earlier"]["status"],
        "outside_selected_view"
    );
    assert_eq!(account["through_end"]["status"], "outside_selected_view");
    assert!(account.get("contract_receive").is_none());

    let plan = json!({"schema":"ptlc-rc3-archive-capture-plan-v1", "scope":"local_candidate_boundary_samples",
        "action_permission":"none", "source_id":hex(&selection.source_id), "chain_id":chain_id,
        "anchor":id(anchor), "end":id(end)});
    let plan_pin = capture("account-capture-plan.json", &plan);
    let receipt = json!({"schema":"ptlc-rc3-account-capture-receipt-v1", "action_permission":"none",
        "archive_plan_sha256":plan_pin["sha256"], "source_id":hex(&selection.source_id), "archive_end":id(end),
        "exchange_sha256":{"request":account["request_sha256"], "reply":account["reply_sha256"]}});
    let receipt_pin = capture("account-capture-receipt.json", &receipt);
    let mut bound = account_review.clone();
    bound["account_capture_binding"] = json!({"plan":plan_pin, "send":receipt_pin});
    let checked = run(&bound, &request);
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stderr)
    );
    let body: Value = serde_json::from_slice(&checked.stdout).unwrap();
    assert_eq!(
        body["account_capture_binding"],
        json!({"archive_plan_sha256":plan_pin["sha256"],
        "source_id":hex(&selection.source_id), "archive_end":id(end),
        "send_receipt_sha256":receipt_pin["sha256"], "action_permission":"none"})
    );
    assert!(
        !std::str::from_utf8(&checked.stdout)
            .unwrap()
            .contains(root.to_str().unwrap())
    );
    let mut substituted = bound.clone();
    let mut wrong = receipt.clone();
    wrong["exchange_sha256"]["request"] = json!(hex(&[0x31; 32]));
    substituted["account_capture_binding"]["send"] =
        capture("different-account-receipt.json", &wrong);
    refused(&substituted, &request, "account_capture_binding_exchange");
    substituted["account_capture_binding"]["send"]["sha256"] = receipt_pin["sha256"].clone();
    refused(&substituted, &request, "account_capture_binding_digest");
    let mut wrong = plan;
    wrong["end"] = id(first_end);
    substituted["account_capture_binding"]["plan"] = capture("different-account-plan.json", &wrong);
    refused(&substituted, &request, "account_capture_binding_plan");
    bound["account_capture_binding"]["contract_receive"] = receipt_pin;
    refused(&bound, &request, "account_capture_binding_selection");

    account_review["signed_account_send"]["block_hash"] = json!(hex(&[0x11; 32]));
    refused(&account_review, &request, "account_exchange_binding");
    account_review["signed_account_send"]["block_hash"] = selected.clone();
    account_review["signed_account_send"]["reply_sha256"] = json!(hex(&[0x22; 32]));
    refused(&account_review, &request, "account_reply_digest");
    account_review["signed_account_send"]["reply_sha256"] =
        json!(hex(&Sha256::digest(&account_reply)));
    account_review["signed_account_send"]["contract_receive"] = json!({
        "block_hash":selected, "reply_sha256":hex(&Sha256::digest(&account_reply)),
        "request":account_request_path, "reply":account_reply_path,
    });
    refused(&account_review, &request, "contract_receive_membership");
    fs::remove_dir_all(root).unwrap();
}

fn transcript(rows: &[Value]) -> Transcript {
    let tip = rows.last().unwrap();
    Transcript {
        frontier_before: reply(91, tip.clone()),
        momentums: Some(reply(92, json!({"count":tip["height"],"list":rows}))),
        frontier_after: reply(93, tip.clone()),
    }
}

fn observation_replies(
    entries: &[Value],
    anchor_height: u64,
    body: &Value,
) -> [(Value, Vec<u8>); 4] {
    let window = transcript(entries);
    let query =
        |id, method, params| json!({"jsonrpc":"2.0","id":id,"method":method,"params":params});
    [
        (
            query(91, "ledger.getFrontierMomentum", json!([])),
            window.frontier_before,
        ),
        (
            query(
                92,
                "ledger.getMomentumsByHeight",
                json!([anchor_height + 1, entries.len()]),
            ),
            window.momentums.unwrap(),
        ),
        (
            query(94, "ledger.getAccountBlockByHash", json!([body["hash"]])),
            reply(94, body.clone()),
        ),
        (
            query(93, "ledger.getFrontierMomentum", json!([])),
            window.frontier_after,
        ),
    ]
}

struct CollectionReplies<'a> {
    replies: VecDeque<(Value, Vec<u8>)>,
    rpc: &'a ExchangeArchive,
    source_id: [u8; 32],
}

impl ObservationSource for CollectionReplies<'_> {
    fn source_id(&self) -> [u8; 32] {
        self.source_id
    }

    fn read(&mut self, request: &[u8], limit: usize) -> io::Result<Vec<u8>> {
        let (expected, reply) = self.replies.pop_front().expect("unexpected read");
        assert_eq!(serde_json::from_slice::<Value>(request).unwrap(), expected);
        assert!(reply.len() <= limit);
        Ok(reply)
    }

    fn retain_match(&mut self, receipt: &Receipt, request: &[u8], reply: &[u8]) -> io::Result<()> {
        self.rpc.retain(receipt, request, reply)
    }
}

fn configure_archives(root: &Path, setup: ArchiveSetup) -> (Value, [u8; 32]) {
    let vector: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_exchange_v1.json")).unwrap();
    let signed: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_momentum_view_v1.json")).unwrap();
    let entries = signed_entries(&signed);
    let chain_id = vector["chain_id"].as_u64().unwrap();
    let anchor = &signed["signed_anchor"];
    let source_id = match setup {
        ArchiveSetup::Observe(source_id) | ArchiveSetup::Uninitialized(source_id) => source_id,
        ArchiveSetup::Compare { source, .. }
        | ArchiveSetup::CompareRetainedOriginal { source, .. } => source,
        _ => [1; 32],
    };
    let anchor = AnchorPin {
        chain_id,
        source_id,
        anchor: MomentumId {
            height: anchor["height"].as_str().unwrap().parse().unwrap(),
            hash: bytes(&anchor["hash_hex"]),
        },
    };
    let pins: Vec<_> = entries
        .iter()
        .map(|row| ProducerPin {
            momentum: MomentumId {
                height: row["height"].as_u64().unwrap(),
                hash: bytes(&row["hash"]),
            },
            public_key: STANDARD
                .decode(row["publicKey"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        })
        .collect();
    let producers = ProducerPins::new(
        Selection {
            source_id: anchor.source_id,
            chain_id,
            anchor: anchor.anchor,
            first_request_id: 1,
        },
        &pins,
    )
    .unwrap();
    let producer_selection = producers.digest();

    let short = &vector["short"];
    let long = &vector["long"];
    let deposit = |row: &Value| funding::Deposit {
        funder: bytes(&row["funder"]),
        expires_at: row["expires_at"].as_u64().unwrap(),
    };
    let asset = |row: &Value| {
        let mut amount = [0; 32];
        amount[16..].copy_from_slice(
            &row["amount"]
                .as_str()
                .unwrap()
                .parse::<u128>()
                .unwrap()
                .to_be_bytes(),
        );
        payout::Asset {
            token: bytes(&row["token"]),
            amount,
        }
    };
    let context = match setup {
        ArchiveSetup::Compare { context, .. } => context,
        _ => 3,
    };
    let funding = funding::Opening {
        context_root: [context; 32],
        minimum_gap_seconds: 900,
        short: deposit(short),
        long: deposit(long),
    };
    let assets = payout::Opening {
        context_digest: funding.context_digest(),
        short: asset(short),
        long: asset(long),
    };
    let adaptor = bytes(&vector["adaptor"]);
    let leg = |row: &Value| {
        let entry_id = bytes(&row["entry_id"]);
        let recipient = bytes(&row["recipient"]);
        let entry_key = bytes(&row["entry_key"]);
        let legacy: [u8; 65] = bytes(&row["presignature"]);
        let unlock = FixedUnlock::new(chain_id, entry_id, recipient).unwrap();
        let pre_signature = import_legacy(
            &legacy,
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
    let terms = Terms {
        agreement_digest: assets.agreement_digest(),
        chain_id,
        adaptor,
        short: leg(short),
        long: leg(long),
    };

    let journal_path = root.join("journal");
    let history_path = root.join("views");
    let rpc_path = root.join("rpc");
    let capture_path = root.join("captures");
    for path in [&journal_path, &history_path, &rpc_path, &capture_path] {
        private_directory(path);
    }
    let leg_to_json = |leg: &LegTerms, deposit: funding::Deposit, asset: payout::Asset| {
        json!({"entry_id":hex(&leg.entry_id), "recipient":hex(&leg.recipient), "entry_key":hex(&leg.entry_key),
            "pre_signature":hex(&leg.pre_signature), "funder":hex(&deposit.funder), "expires_at":deposit.expires_at,
            "token":hex(&asset.token), "amount":hex(&asset.amount)})
    };
    let config_pins: Vec<_> = pins
        .iter()
        .map(|pin| {
            json!({"momentum":{"height":pin.momentum.height, "hash":hex(&pin.momentum.hash)},
        "public_key":hex(&pin.public_key)})
        })
        .collect();
    let mut config = json!({"schema":"ptlc-nom-resolution-review-v1",
        "directories":{"journal":journal_path,"view_history":history_path,"captures":capture_path,"rpc":rpc_path},
        "capture_manifest":hex(&[0; 32]),
        "history":{"source_id":hex(&anchor.source_id),"anchor":{"height":anchor.anchor.height,"hash":hex(&anchor.anchor.hash)},"producers":config_pins},
        "agreement":{"chain_id":chain_id,"adaptor":hex(&terms.adaptor),"context_root":hex(&funding.context_root),
            "minimum_gap_seconds":funding.minimum_gap_seconds,"short":leg_to_json(&terms.short,funding.short,assets.short),
            "long":leg_to_json(&terms.long,funding.long,assets.long)},
        "policy":{"expected_head":hex(&[0; 32]),"producer_selection":hex(&producer_selection),"reference_time":706,
            "maximum_age_seconds":4,"minimum_successors":2}});
    if matches!(setup, ArchiveSetup::Uninitialized(_)) {
        return (config, [0; 32]);
    }
    let prepared = PreparedTerms::new(&terms).unwrap();
    let mut journal = RecoveryJournal::create(&journal_path, &prepared).unwrap();
    if matches!(
        setup,
        ArchiveSetup::RetainedLongOriginal | ArchiveSetup::CompareRetainedOriginal { .. }
    ) {
        let short_wire = STANDARD
            .decode(short["unlock_original"].as_str().unwrap())
            .unwrap();
        let completion = journal
            .recover(ShortObservation {
                selection: unlock_selection(short, &short_wire),
                receipt_digest: [8; 32],
            })
            .unwrap();
        assert_eq!(completion, bytes(&vector["expected_long_completion"]));
        let long_wire = STANDARD
            .decode(long["unlock_original"].as_str().unwrap())
            .unwrap();
        journal
            .retain_long(unlock_selection(long, &long_wire))
            .unwrap();
    }
    let mut history = ViewHistory::create_pinned(&history_path, anchor, producers).unwrap();
    let baseline = history.append(91, &transcript(&entries[..1])).unwrap();
    let rpc = ExchangeArchive::open(&rpc_path).unwrap();
    let body = &short["create"];
    let captures = CaptureArchive::open(&capture_path).unwrap();
    let (manifest, head) = if matches!(setup, ArchiveSetup::Observe(_)) {
        ([0; 32], baseline)
    } else if matches!(setup, ArchiveSetup::Interrupted) {
        let log_path = history_path.join("views-v1.log");
        let before = fs::read(&log_path).unwrap();
        let replies = observation_replies(&entries, anchor.anchor.height, body);
        let mut source = CollectionReplies {
            source_id: anchor.source_id,
            rpc: &rpc,
            replies: replies.into(),
        };
        let mut collection = Collection {
            journal: &journal,
            history: &mut history,
            rpc_archive: &rpc,
            captures: &captures,
        };
        let retained = collection
            .observe(
                &mut source,
                CollectionPlan {
                    expected_tip: pins[1].momentum,
                    first_request_id: 91,
                    short: Some(LegBlocks {
                        create: bytes(&body["hash"]),
                        create_receive: None,
                        unlock_receive: None,
                        recipient_receive: None,
                        reclaim: None,
                    }),
                    long: None,
                },
                &funding,
                &assets,
            )
            .unwrap();
        assert!(source.replies.is_empty());
        drop(history);
        // Restore only the synthetic history prefix to model a stop after manifest sync.
        fs::write(&log_path, before).unwrap();
        (retained.digest, retained.checkpoint)
    } else {
        let request = serde_json::to_vec(&json!({"jsonrpc":"2.0","id":12,"method":"ledger.getAccountBlockByHash","params":[body["hash"]]})).unwrap();
        let result = reply(12, body.clone());
        let receipt = Receipt {
            source_id: anchor.source_id,
            block_hash: bytes(&body["hash"]),
            request_digest: Sha256::digest(&request).into(),
            reply_digest: Sha256::digest(&result).into(),
            capture_digest: Sha256::digest(serde_json::to_vec(body).unwrap()).into(),
        };
        rpc.retain(&receipt, &request, &result).unwrap();
        let retained = captures
            .retain_resolution_at(
                &rpc,
                &journal,
                &history,
                &baseline.digest,
                &funding,
                &assets,
                ResolutionRpcEvidence {
                    short: Some(ResolutionRpcLegEvidence {
                        unlock: RpcLegEvidence {
                            create: receipt.digest(),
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
        let head = if matches!(
            setup,
            ArchiveSetup::Compare { prefix: true, .. }
                | ArchiveSetup::CompareRetainedOriginal { prefix: true, .. }
        ) {
            config["policy"]["maximum_age_seconds"] = json!(8);
            baseline
        } else {
            history.append(91, &transcript(&entries)).unwrap()
        };
        (retained.digest, head)
    };

    config["capture_manifest"] = json!(hex(&manifest));
    config["policy"]["expected_head"] = json!(hex(&head.digest));
    (config, baseline.digest)
}

fn recovery_config(review_config: &Value, prior_checkpoint: [u8; 32]) -> Value {
    let mut config = review_config.clone();
    config["schema"] = json!("ptlc-nom-collection-recovery-v1");
    config["policy"] = json!({"producer_selection":review_config["policy"]["producer_selection"],
        "required_checkpoint":hex(&prior_checkpoint)});
    config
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
        Self::protect_selected(root, &["journal", "views", "captures", "rpc"])
    }

    fn protect_selected(root: &Path, names: &[&str]) -> Self {
        let mut restore = Self(Vec::new());
        for name in names {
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

fn test_curl() -> PathBuf {
    env::var_os("PTLC_TEST_CURL")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            env::split_paths(&env::var_os("PATH").unwrap_or_default())
                .map(|directory| directory.join("curl"))
                .find(|path| path.is_absolute() && path.is_file())
                .expect("select a trusted absolute curl path")
        })
}

fn observation_config(
    review_config: &Value,
    prior: [u8; 32],
    endpoint: SocketAddr,
    tip: &Value,
) -> Value {
    let mut config = review_config.clone();
    config.as_object_mut().unwrap().remove("capture_manifest");
    config["schema"] = json!("ptlc-nom-collection-observation-v1");
    config["policy"] = json!({
        "producer_selection":review_config["policy"]["producer_selection"],
        "required_checkpoint":(prior != [0; 32]).then(|| hex(&prior)),
        "expected_tip":{"height":tip["height"],"hash":tip["hash"]},
        "first_request_id":91,
        "short":{"create":review_config["agreement"]["short"]["entry_id"]},
        "transport":{"curl":test_curl(),"endpoint":endpoint.to_string(),"operator_source":hex(&[12; 32])},
    });
    config
}

fn serve_observation(listener: TcpListener, exchanges: impl IntoIterator<Item = (Value, Vec<u8>)>) {
    serve_observation_with_auth(&listener, exchanges, None, "200 OK");
}

fn serve_observation_with_auth(
    listener: &TcpListener,
    exchanges: impl IntoIterator<Item = (Value, Vec<u8>)>,
    expected_auth: Option<&str>,
    status: &str,
) {
    let responses = exchanges.into_iter().map(|(request, reply)| {
        let length = reply.len();
        (request, reply, length)
    });
    serve_observation_responses(listener, responses, expected_auth, status);
}

fn serve_observation_responses(
    listener: &TcpListener,
    exchanges: impl IntoIterator<Item = (Value, Vec<u8>, usize)>,
    expected_auth: Option<&str>,
    status: &str,
) {
    for (expected, reply, advertised_length) in exchanges {
        let deadline = Instant::now() + Duration::from_secs(6);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, peer)) => {
                    assert!(peer.ip().is_loopback());
                    break stream;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "expected a local ledger read");
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("local observation listener failed: {error}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut input = BufReader::new(&mut stream);
        let mut line = String::new();
        input.read_line(&mut line).unwrap();
        assert_eq!(line, "POST / HTTP/1.1\r\n");
        let mut length = None;
        let mut authorization = None;
        loop {
            line.clear();
            assert!(input.read_line(&mut line).unwrap() > 0);
            if line == "\r\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    length = Some(value.trim().parse::<usize>().unwrap());
                }
                if name.eq_ignore_ascii_case("authorization") {
                    assert!(authorization.replace(value.trim().to_owned()).is_none());
                }
            }
        }
        assert!(
            authorization.as_deref() == expected_auth,
            "unexpected RPC authentication header"
        );
        let length = length.unwrap();
        assert!(length > 0 && length <= 1024);
        let mut body = vec![0; length];
        input.read_exact(&mut body).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), expected);
        drop(input);
        write!(stream, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            advertised_length).unwrap();
        stream.write_all(&reply).unwrap();
    }
}

#[test]
fn bitcoin_regtest_observation_replays_exact_loopback_blocks_and_refuses_tip_change() {
    use bitcoin::{block::Header, consensus::deserialize, hex::FromHex};

    let root = directory();
    let retained = root.join("bitcoin-captures");
    private_directory(&retained);
    let refused_captures = root.join("refused-captures");
    private_directory(&refused_captures);
    let archive: Value = serde_json::from_slice(include_bytes!(
        "../fixtures/bitcoin_funding_spend_archive_v1.json"
    ))
    .unwrap();
    let funding: Value =
        serde_json::from_slice(include_bytes!("../fixtures/bitcoin_funding_proof_v1.json"))
            .unwrap();
    let terms: Value =
        serde_json::from_slice(include_bytes!("../fixtures/bitcoin_v1b_funding_v1.json")).unwrap();
    let selected = &archive["cases"]["known_claim"];
    let blocks = selected["archive"].as_array().unwrap();
    let headers = Vec::from_hex(selected["headers_hex"].as_str().unwrap()).unwrap();
    let tip_height = headers.len() / 80 - 1;
    let frontier =
        json!({"chain":"regtest","blocks":tip_height,"bestblockhash":selected["tip_hash"]});
    let mut calls = vec![("getblockchaininfo", json!([]), frontier.clone())];
    for bytes in headers.as_chunks::<80>().0.iter().rev() {
        let header: Header = deserialize(bytes).unwrap();
        calls.push((
            "getblockheader",
            json!([header.block_hash().to_string(), false]),
            json!(hex(bytes)),
        ));
    }
    calls.push((
        "gettxoutproof",
        json!([[funding["txid"]], blocks[0]["hash"]]),
        selected["funding_merkle_hex"].clone(),
    ));
    for block in blocks {
        calls.push(("getblock", json!([block["hash"], 0]), block["hex"].clone()));
    }
    calls.push(("getblockchaininfo", json!([]), frontier));

    let raw_funding = root.join("funding.bin");
    fs::write(
        &raw_funding,
        Vec::from_hex(funding["transaction_hex"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let config_path = root.join("observation.json");
    let config = json!({
        "schema":"ptlc-bitcoin-regtest-observation-v1","curl":test_curl(),"operator_source":hex(&[22; 32]),
        "tip":{"height":tip_height,"hash":selected["tip_hash"]},"funding_block":{"height":1,"hash":blocks[0]["hash"]},
        "alice_xonly":terms["alice_xonly"],"bob_xonly":terms["bob_xonly"],"refund_locktime":funding["refund_locktime"],
        "amount_sat":terms["amount_sat"],"txid":funding["txid"],"vout":funding["vout"],"raw_transaction":raw_funding,
    });
    let run_config = |config: &Value, disconnect_stdout: bool| {
        fs::write(&config_path, serde_json::to_vec(config).unwrap()).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_ptlc-review"));
        command.arg("--bitcoin-regtest-observe").arg(&config_path);
        if disconnect_stdout {
            let mut child = command
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            drop(child.stdout.take().unwrap());
            child.wait_with_output().unwrap()
        } else {
            command.output().unwrap()
        }
    };
    let run = |directory: &Path,
               plan: Vec<(&str, Value, Value)>,
               wrong_id: bool,
               auth: Option<(&Path, &str)>,
               status: &str,
               disconnect_stdout: bool| {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut config = config.clone();
        config["endpoint"] = json!(listener.local_addr().unwrap().to_string());
        config["capture_directory"] = json!(directory);
        let expected_auth = auth.map(|(path, authorization)| {
            config["rpc_cookie"] = json!(path);
            authorization.to_owned()
        });
        let exchanges = plan
            .into_iter()
            .enumerate()
            .map(|(index, (method, params, result))| {
                let id = index + 1;
                (
                    json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}),
                    serde_json::to_vec(
                        &json!({"jsonrpc":"2.0","id":id + usize::from(wrong_id),"result":result}),
                    )
                    .unwrap(),
                )
            })
            .collect::<Vec<_>>();
        let status = status.to_owned();
        let server = thread::spawn(move || {
            serve_observation_with_auth(&listener, exchanges, expected_auth.as_deref(), &status);
            listener
        });
        let output = run_config(&config, disconnect_stdout);
        let listener = server.join().unwrap();
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        );
        output
    };
    let output = run(&retained, calls.clone(), false, None, "200 OK", false);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result = String::from_utf8(output.stdout).unwrap();
    assert!(!result.contains(root.to_str().unwrap()));
    let report: Value = serde_json::from_str(&result).unwrap();
    assert_eq!(report["archive_sha256"], selected["archive_sha256"]);
    assert_eq!(report["headers_sha256"], selected["headers_sha256"]);
    assert_eq!(report["spend_references"], 1);
    assert_eq!(report["action_permission"], "none");
    assert_eq!(report["source_authentication"], "not_established");
    assert!(report.get("rpc_client_authentication").is_none());
    assert_eq!(fs::read_dir(&retained).unwrap().count(), 4 + blocks.len());
    let proof = root.join("replay.json");
    fs::write(&proof, serde_json::to_vec(&report["proof_config"]).unwrap()).unwrap();
    let offline = Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
        .arg("--bitcoin-funding-proof")
        .arg(&proof)
        .current_dir(&retained)
        .output()
        .unwrap();
    assert!(
        offline.status.success(),
        "{}",
        String::from_utf8_lossy(&offline.stderr)
    );
    let replayed: Value = serde_json::from_slice(&offline.stdout).unwrap();
    assert_eq!(
        replayed["funding_spend_scan"]["archive_sha256"],
        report["archive_sha256"]
    );
    assert_eq!(
        replayed["funding_spend_scan"]["spends"][0]["wtxid"],
        selected["spends"][0]["wtxid"]
    );

    let refuse = |output: Output, code| {
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stderr).unwrap(),
            json!({"schema":"ptlc-bitcoin-regtest-observation-error-v1","code":code})
        );
        assert_eq!(fs::read_dir(&refused_captures).unwrap().count(), 0);
    };
    let cookie_path = root.join("synthetic-rpc-cookie");
    let password = "3a".repeat(32);
    let cookie = format!("__cookie__:{password}");
    let authorization = format!("Basic {}", STANDARD.encode(&cookie));
    fs::write(&cookie_path, &cookie).unwrap();
    fs::set_permissions(&cookie_path, fs::Permissions::from_mode(0o600)).unwrap();
    let authenticated = root.join("authenticated-captures");
    private_directory(&authenticated);
    let auth = Some((cookie_path.as_path(), authorization.as_str()));
    let output = run(&authenticated, calls.clone(), false, auth, "200 OK", false);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    let result = String::from_utf8(output.stdout).unwrap();
    assert!(!result.contains(root.to_str().unwrap()));
    assert!(!result.contains(&password));
    assert!(!result.contains(&authorization));
    let authenticated_report: Value = serde_json::from_str(&result).unwrap();
    assert_eq!(
        authenticated_report["rpc_client_authentication"],
        "bitcoin_core_cookie_sent"
    );
    assert_eq!(
        authenticated_report["source_authentication"],
        "not_established"
    );
    assert_eq!(authenticated_report["proof_config"], report["proof_config"]);
    assert_eq!(
        fs::read_dir(&authenticated).unwrap().count(),
        4 + blocks.len()
    );
    for entry in fs::read_dir(&authenticated).unwrap() {
        let entry = entry.unwrap();
        if entry.path().extension().unwrap() == "bitcoin" {
            assert_eq!(
                fs::read(entry.path()).unwrap(),
                fs::read(retained.join(entry.file_name())).unwrap()
            );
        }
    }
    assert_eq!(fs::read_to_string(&cookie_path).unwrap(), cookie);

    let interrupted = root.join("interrupted-captures");
    private_directory(&interrupted);
    let lost = run(&interrupted, calls.clone(), false, auth, "200 OK", true);
    assert_eq!(lost.status.code(), Some(1));
    assert!(lost.stdout.is_empty() && lost.stderr.is_empty());
    assert_eq!(
        fs::read_dir(&interrupted).unwrap().count(),
        4 + blocks.len()
    );
    let written = fs::read(&config_path).unwrap();
    let mut recovery: Value = serde_json::from_slice(&written).unwrap();
    recovery["curl"] = json!("unused-curl");
    recovery["rpc_cookie"] = json!("unused-cookie");
    let replay = |inputs: &Value| {
        fs::write(&config_path, serde_json::to_vec(inputs).unwrap()).unwrap();
        Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
            .arg("--bitcoin-regtest-replay")
            .arg(&config_path)
            .output()
            .unwrap()
    };
    let reopened = replay(&recovery);
    assert!(
        reopened.status.success(),
        "{}",
        String::from_utf8_lossy(&reopened.stderr)
    );
    let recovered: Value = serde_json::from_slice(&reopened.stdout).unwrap();
    assert_eq!(recovered["status"], "replayed_selected_archive");
    assert_eq!(recovered["proof_config"], report["proof_config"]);
    assert_eq!(recovered["archive_sha256"], report["archive_sha256"]);
    assert_eq!(recovered["source_authentication"], "not_established");
    assert_eq!(recovered["action_permission"], "none");
    assert!(recovered.get("rpc_client_authentication").is_none());
    let manifest = interrupted.join(format!(
        "{}.bobs",
        recovered["selection_id"].as_str().unwrap()
    ));
    let original = fs::read(&manifest).unwrap();
    assert_eq!(
        recovered["manifest_sha256"],
        hex(&Sha256::digest(&original))
    );
    assert_eq!(replay(&recovery).stdout, reopened.stdout);
    assert_eq!(fs::read(&manifest).unwrap(), original);

    fs::write(
        &proof,
        serde_json::to_vec(&recovered["proof_config"]).unwrap(),
    )
    .unwrap();
    let history = root.join("bitcoin-history");
    private_directory(&history);
    let initialized = Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
        .arg("--bitcoin-history-init")
        .arg(&history)
        .arg(&proof)
        .current_dir(&interrupted)
        .output()
        .unwrap();
    assert!(
        initialized.status.success(),
        "{}",
        String::from_utf8_lossy(&initialized.stderr)
    );
    let initialized: Value = serde_json::from_slice(&initialized.stdout).unwrap();
    fs::write(&config_path, serde_json::to_vec(&json!({
        "schema":"ptlc-bitcoin-history-replay-v1","required_head":initialized["head"]["checkpoint"],"proofs":[proof],
    })).unwrap()).unwrap();
    let history_replay = Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
        .arg("--bitcoin-history-replay")
        .arg(&history)
        .arg(&config_path)
        .current_dir(&interrupted)
        .output()
        .unwrap();
    assert!(
        history_replay.status.success(),
        "{}",
        String::from_utf8_lossy(&history_replay.stderr)
    );
    let history_replay: Value = serde_json::from_slice(&history_replay.stdout).unwrap();
    assert_eq!(history_replay["replayed_proofs"], 1);
    assert_eq!(
        history_replay["receipt_integrity"],
        "replayed_exact_stored_bytes"
    );

    let mut different_source = recovery.clone();
    different_source["operator_source"] = json!(hex(&[23; 32]));
    refuse(
        replay(&different_source),
        "bitcoin_observation_manifest_missing",
    );
    let mut different_mode = recovery.clone();
    different_mode.as_object_mut().unwrap().remove("rpc_cookie");
    refuse(
        replay(&different_mode),
        "bitcoin_observation_manifest_missing",
    );
    fs::write(&manifest, &original[..original.len() - 1]).unwrap();
    refuse(replay(&recovery), "bitcoin_observation_manifest_invalid");
    assert_eq!(fs::read(&manifest).unwrap(), original[..original.len() - 1]);
    fs::write(&manifest, &original).unwrap();
    let retained_funding = interrupted.join(
        recovered["proof_config"]["raw_transaction"]
            .as_str()
            .unwrap(),
    );
    let mut damaged = fs::read(&retained_funding).unwrap();
    damaged[0] ^= 1;
    fs::write(&retained_funding, &damaged).unwrap();
    refuse(replay(&recovery), "bitcoin_observation_retained_object");
    assert_eq!(fs::read(&retained_funding).unwrap(), damaged);

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut rejected = config.clone();
    rejected["capture_directory"] = json!(&refused_captures);
    rejected["endpoint"] = json!(listener.local_addr().unwrap().to_string());
    rejected["rpc_cookie"] = json!(&cookie_path);
    fs::set_permissions(&cookie_path, fs::Permissions::from_mode(0o644)).unwrap();
    refuse(
        run_config(&rejected, false),
        "bitcoin_observation_credentials",
    );
    fs::set_permissions(&cookie_path, fs::Permissions::from_mode(0o600)).unwrap();
    for invalid_cookie in [
        format!("{cookie}\nextra"),
        format!("{cookie}\n\n"),
        format!("__cookie__:{}", "g".repeat(64)),
    ] {
        fs::write(&cookie_path, invalid_cookie).unwrap();
        refuse(
            run_config(&rejected, false),
            "bitcoin_observation_credentials",
        );
    }
    assert!(matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
    rejected["endpoint"] = json!("192.0.2.1:1");
    refuse(run_config(&rejected, false), "bitcoin_observation_source");
    fs::write(&cookie_path, format!("{cookie}\r\n")).unwrap();
    refuse(
        run(
            &refused_captures,
            vec![calls[0].clone()],
            false,
            auth,
            "401 Unauthorized",
            false,
        ),
        "bitcoin_observation_transfer",
    );

    let mut other = calls.clone();
    other.last_mut().unwrap().2["bestblockhash"] = json!("22".repeat(32));
    refuse(
        run(&refused_captures, other, false, None, "200 OK", false),
        "bitcoin_observation_changed_tip",
    );
    let mut wrong_network = vec![calls[0].clone()];
    wrong_network[0].2["chain"] = json!("main");
    refuse(
        run(
            &refused_captures,
            wrong_network,
            false,
            None,
            "200 OK",
            false,
        ),
        "bitcoin_observation_network",
    );
    refuse(
        run(
            &refused_captures,
            vec![calls[0].clone()],
            true,
            None,
            "200 OK",
            false,
        ),
        "bitcoin_observation_reply",
    );
    let mut wrong_block = calls;
    wrong_block.pop();
    let invalid = wrong_block.last_mut().unwrap();
    assert_eq!(invalid.0, "getblock");
    let mut bytes = Vec::from_hex(invalid.2.as_str().unwrap()).unwrap();
    bytes[0] ^= 1;
    invalid.2 = json!(hex(&bytes));
    refuse(
        run(&refused_captures, wrong_block, false, None, "200 OK", false),
        "bitcoin_observation_archive",
    );
}

#[test]
fn observation_command_collects_exact_loopback_reads_for_offline_review() {
    let root = directory();
    let input = root.join("observation input.json");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = listener.local_addr().unwrap();
    let source_id = LoopbackHttpSource::source_identifier(endpoint, [12; 32]).unwrap();
    let (mut review_config, prior) =
        configure_archives(&root, ArchiveSetup::Uninitialized(source_id));
    let signed: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_momentum_view_v1.json")).unwrap();
    let entries = signed_entries(&signed);
    let mut config = observation_config(&review_config, prior, endpoint, &entries[1]);
    let attempt = hex(&[29; 32]);
    config["policy"]["collection_attempt"] = json!(attempt);
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    assert!(retained_files(&root).is_empty());
    let source = observe("--source-id", &input);
    assert!(
        source.status.success(),
        "{}",
        String::from_utf8_lossy(&source.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&source.stdout).unwrap(),
        json!({"schema":"ptlc-nom-observation-source-v1","source_id":hex(&source_id)})
    );
    assert!(matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
    let mut derive = config.clone();
    derive["history"]["source_id"] = json!(hex(&[0; 32]));
    derive["policy"]["producer_selection"] = json!(hex(&[0; 32]));
    fs::write(&input, serde_json::to_vec(&derive).unwrap()).unwrap();
    let pins = observe("--pins", &input);
    assert!(
        pins.status.success(),
        "{}",
        String::from_utf8_lossy(&pins.stderr)
    );
    let pins: Value = serde_json::from_slice(&pins.stdout).unwrap();
    assert_eq!(pins["source_id"], config["history"]["source_id"]);
    assert_eq!(
        pins["producer_selection"],
        config["policy"]["producer_selection"]
    );
    assert!(retained_files(&root).is_empty());
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let created = observe("--initialize", &input);
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    assert!(!String::from_utf8_lossy(&created.stdout).contains(root.to_str().unwrap()));
    assert_eq!(
        serde_json::from_slice::<Value>(&created.stdout).unwrap()["state"],
        "initialized"
    );
    assert!(matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
    let before = retained_files(&root);
    assert_eq!(before.len(), 2);
    let absent = observe("--collection-progress", &input);
    assert_eq!(
        serde_json::from_slice::<Value>(&absent.stderr).unwrap()["code"],
        "collection_attempt_missing"
    );

    let vector: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_exchange_v1.json")).unwrap();
    let anchor_height = review_config["history"]["anchor"]["height"]
        .as_u64()
        .unwrap();
    let exchanges = observation_replies(&entries, anchor_height, &vector["short"]["create"]);
    let server = thread::spawn(move || {
        serve_observation_with_auth(&listener, exchanges, None, "200 OK");
        listener
    });
    let _read_only = ReadOnlyStores::protect_selected(&root, &["journal"]);
    let observed = observe("--collect", &input);
    assert!(
        observed.status.success(),
        "{}",
        String::from_utf8_lossy(&observed.stderr)
    );
    let listener = server.join().unwrap();
    assert!(!String::from_utf8_lossy(&observed.stdout).contains(root.to_str().unwrap()));
    assert!(!String::from_utf8_lossy(&observed.stdout).contains(&endpoint.to_string()));
    let result: Value = serde_json::from_slice(&observed.stdout).unwrap();
    assert_eq!(result["schema"], "ptlc-nom-observation-result-v1");
    let journal = observe("--journal-checkpoint", &input);
    assert!(journal.status.success());
    let journal: Value = serde_json::from_slice(&journal.stdout).unwrap();
    assert_eq!(
        result["capture_journal_checkpoint"],
        journal["journal_checkpoint"]
    );
    assert_eq!(result["source_id"], hex(&source_id));
    assert_eq!(result["tip"], config["policy"]["expected_tip"]);
    assert_ne!(result["checkpoint"], hex(&prior));
    assert_eq!(fs::read_dir(root.join("rpc")).unwrap().count(), 1);
    assert_eq!(fs::read_dir(root.join("captures")).unwrap().count(), 2);
    let archived = retained_files(&root);
    let found = observe("--collection-progress", &input);
    assert!(
        found.status.success(),
        "{}",
        String::from_utf8_lossy(&found.stderr)
    );
    let progress: Value = serde_json::from_slice(&found.stdout).unwrap();
    assert_eq!(
        progress,
        json!({
            "schema":"ptlc-nom-collection-progress-v1","collection_attempt":attempt,"status":"already_recorded",
            "capture_manifest":result["capture_manifest"],"snapshot":result["snapshot"],"checkpoint":result["checkpoint"],
            "capture_journal_checkpoint":result["capture_journal_checkpoint"],
            "current_head":result["checkpoint"],"action_permission":"none",
        })
    );
    let finish_attempt = || {
        Command::new(env!("CARGO_BIN_EXE_ptlc-recover"))
            .arg("--finish-attempt")
            .arg(&input)
            .output()
            .unwrap()
    };
    let completed = finish_attempt();
    assert!(
        completed.status.success(),
        "{}",
        String::from_utf8_lossy(&completed.stderr)
    );
    let completed: Value = serde_json::from_slice(&completed.stdout).unwrap();
    assert_eq!(completed["action"], "already_recorded");
    assert_eq!(completed["checkpoint"], result["checkpoint"]);
    assert_eq!(retained_files(&root), archived);

    let history = root.join("views");
    let restored = root.join("restored-views");
    let torn_source = root.join("torn-views");
    private_directory(&torn_source);
    let log = history.join("views-v1.log");
    let baseline = &before.iter().find(|(path, _)| *path == log).unwrap().1;
    let committed_log = fs::read(&log).unwrap();
    let torn_log = &committed_log[..baseline.len() + 17];
    let snapshot = format!("{}.nview", result["snapshot"].as_str().unwrap());
    let expected_snapshot = fs::read(history.join(&snapshot)).unwrap();
    for (name, bytes) in [
        ("views-v1.log", torn_log),
        (&snapshot, expected_snapshot.as_slice()),
    ] {
        let path = torn_source.join(name);
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut restored_config = config.clone();
    restored_config["directories"]["view_history"] = json!(torn_source);
    restored_config["policy"]["transport"]["curl"] = json!("unused-curl");
    fs::write(&input, serde_json::to_vec(&restored_config).unwrap()).unwrap();
    let blocked = finish_attempt();
    assert_eq!(
        serde_json::from_slice::<Value>(&blocked.stderr).unwrap()["code"],
        "view_history"
    );
    let inspected = Command::new(env!("CARGO_BIN_EXE_ptlc-recover"))
        .arg("--inspect-history")
        .arg(&input)
        .output()
        .unwrap();
    assert!(inspected.status.success());
    let inspected: Value = serde_json::from_slice(&inspected.stdout).unwrap();
    let source_digest = hex(&Sha256::digest(torn_log));
    let prefix_digest = hex(&Sha256::digest(baseline));
    assert_eq!(inspected["status"], "incomplete_tail");
    assert_eq!(inspected["source_log_sha256"], source_digest);
    assert_eq!(inspected["verified_prefix"]["tail"], prefix_digest);
    assert_eq!(inspected["verified_prefix"]["bytes"], baseline.len());
    assert_eq!(inspected["trailing_bytes"], 17);
    assert_eq!(inspected["verified_prefix"]["head"], Value::Null);
    let copy_history = |target: &Path, digest: &str, tail: &str| {
        Command::new(env!("CARGO_BIN_EXE_ptlc-recover"))
            .arg("--recover-history-copy")
            .arg(&input)
            .arg(target)
            .arg(digest)
            .arg(tail)
            .output()
            .unwrap()
    };
    let refuse_copy = |output: Output, code: &str| {
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stderr).unwrap()["code"],
            code
        );
    };
    refuse_copy(
        copy_history(&restored, &hex(&[0; 32]), &prefix_digest),
        "history_log_digest_mismatch",
    );
    refuse_copy(
        copy_history(&restored, &source_digest, &hex(&[0; 32])),
        "history_prefix_or_attempt_mismatch",
    );
    refuse_copy(
        copy_history(&torn_source.join("nested"), &source_digest, &prefix_digest),
        "history_recovery_destination",
    );
    let mut different_tail = torn_log.to_vec();
    different_tail[baseline.len()] ^= 1;
    let source_log = torn_source.join("views-v1.log");
    fs::write(&source_log, &different_tail).unwrap();
    refuse_copy(
        copy_history(
            &restored,
            &hex(&Sha256::digest(&different_tail)),
            &prefix_digest,
        ),
        "history_prefix_or_attempt_mismatch",
    );
    assert!(!restored.exists());
    assert_eq!(fs::read(&source_log).unwrap(), different_tail);
    fs::write(&source_log, torn_log).unwrap();
    let copied = copy_history(&restored, &source_digest, &prefix_digest);
    assert!(
        copied.status.success(),
        "{}",
        String::from_utf8_lossy(&copied.stderr)
    );
    assert!(!String::from_utf8_lossy(&copied.stdout).contains(root.to_str().unwrap()));
    let copied: Value = serde_json::from_slice(&copied.stdout).unwrap();
    assert_eq!(copied["copy_log_sha256"], prefix_digest);
    assert_eq!(
        copied["pending_checkpoint"]["checkpoint"],
        result["checkpoint"]
    );
    assert_eq!(fs::read(restored.join("views-v1.log")).unwrap(), *baseline);
    assert_eq!(
        fs::read(restored.join(&snapshot)).unwrap(),
        expected_snapshot
    );
    refuse_copy(
        copy_history(&restored, &source_digest, &prefix_digest),
        "history_recovery_destination_exists",
    );
    assert_eq!(fs::read(&source_log).unwrap(), torn_log);
    restored_config["directories"]["view_history"] = json!(restored);
    fs::write(&input, serde_json::to_vec(&restored_config).unwrap()).unwrap();
    let manifest = result["capture_manifest"].as_str().unwrap();
    let manifest_path = root.join("captures").join(format!("{manifest}.nswap"));
    let withheld = root.join("withheld synthetic manifest");
    fs::rename(&manifest_path, &withheld).unwrap();
    let incomplete = observe("--collection-progress", &input);
    let refused = finish_attempt();
    assert_eq!(fs::read(restored.join("views-v1.log")).unwrap(), *baseline);
    assert!(!manifest_path.exists());
    fs::rename(&withheld, &manifest_path).unwrap();
    assert!(
        incomplete.status.success(),
        "{}",
        String::from_utf8_lossy(&incomplete.stderr)
    );
    let incomplete: Value = serde_json::from_slice(&incomplete.stdout).unwrap();
    assert_eq!(incomplete["status"], "incomplete");
    assert!(incomplete.get("capture_manifest").is_none());
    assert_eq!(refused.status.code(), Some(1));
    assert_eq!(
        serde_json::from_slice::<Value>(&refused.stderr).unwrap()["code"],
        "collection_attempt_incomplete"
    );
    let resumed = finish_attempt();
    assert!(
        resumed.status.success(),
        "{}",
        String::from_utf8_lossy(&resumed.stderr)
    );
    assert!(!String::from_utf8_lossy(&resumed.stdout).contains(root.to_str().unwrap()));
    let resumed: Value = serde_json::from_slice(&resumed.stdout).unwrap();
    assert_eq!(resumed["action"], "appended_checkpoint");
    assert_eq!(resumed["capture_manifest"], result["capture_manifest"]);
    assert_eq!(resumed["checkpoint"], result["checkpoint"]);
    assert_eq!(resumed["action_permission"], "none");
    assert_eq!(
        fs::read(restored.join("views-v1.log")).unwrap(),
        committed_log
    );
    assert_eq!(fs::read(&source_log).unwrap(), torn_log);
    let again = finish_attempt();
    assert!(again.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&again.stdout).unwrap()["action"],
        "already_recorded"
    );
    assert_eq!(
        fs::read(restored.join("views-v1.log")).unwrap(),
        committed_log
    );
    assert_eq!(retained_files(&root), archived);

    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let duplicate = observe("--collect", &input);
    assert_eq!(
        serde_json::from_slice::<Value>(&duplicate.stderr).unwrap()["code"],
        "collection_attempt_exists"
    );
    let mut changed = config.clone();
    changed["policy"]["short"]["create"] = json!(hex(&[33; 32]));
    fs::write(&input, serde_json::to_vec(&changed).unwrap()).unwrap();
    let wrong = observe("--collection-progress", &input);
    assert_eq!(
        serde_json::from_slice::<Value>(&wrong.stderr).unwrap()["code"],
        "collection_attempt_selection"
    );
    let wrong = finish_attempt();
    assert_eq!(wrong.status.code(), Some(1));
    assert_eq!(
        serde_json::from_slice::<Value>(&wrong.stderr).unwrap()["code"],
        "collection_attempt_selection"
    );
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let record_path = root.join("captures").join(format!("{attempt}.ncollect"));
    let record = fs::read(&record_path).unwrap();
    let torn = &record[..record.len() - 1];
    fs::write(&record_path, torn).unwrap();
    let incomplete = observe("--collection-progress", &input);
    assert!(incomplete.status.success());
    let incomplete: Value = serde_json::from_slice(&incomplete.stdout).unwrap();
    assert_eq!(incomplete["status"], "incomplete");
    assert!(incomplete.get("capture_manifest").is_none());
    assert_eq!(fs::read(&record_path).unwrap(), torn);
    let incomplete = finish_attempt();
    assert_eq!(incomplete.status.code(), Some(1));
    assert_eq!(
        serde_json::from_slice::<Value>(&incomplete.stderr).unwrap()["code"],
        "collection_attempt_incomplete"
    );
    assert_eq!(fs::read(&record_path).unwrap(), torn);
    let mut invalid = record.clone();
    *invalid.last_mut().unwrap() ^= 1;
    fs::write(&record_path, invalid).unwrap();
    let invalid = observe("--collection-progress", &input);
    assert_eq!(
        serde_json::from_slice::<Value>(&invalid.stderr).unwrap()["code"],
        "collection_attempt_invalid"
    );
    fs::write(&record_path, record).unwrap();
    assert!(matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
    assert_eq!(retained_files(&root), archived);
    for (path, original) in before {
        if path.starts_with(root.join("journal")) {
            assert_eq!(fs::read(path).unwrap(), original);
        }
    }
    review_config["capture_manifest"] = result["capture_manifest"].clone();
    review_config["policy"]["expected_head"] = result["checkpoint"].clone();
    fs::write(&input, serde_json::to_vec(&review_config).unwrap()).unwrap();
    let report = review(&input);
    assert!(
        report.status.success(),
        "{}",
        String::from_utf8_lossy(&report.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&report.stdout).unwrap()["head"]["digest"],
        result["checkpoint"]
    );
    assert_eq!(retained_files(&root), archived);

    let mut next = config.clone();
    next["policy"]["required_checkpoint"] = result["checkpoint"].clone();
    next["policy"]["expected_tip"] =
        json!({"height":entries[0]["height"],"hash":entries[0]["hash"]});
    next["policy"]["collection_attempt"] = json!(hex(&[30; 32]));
    fs::write(&input, serde_json::to_vec(&next).unwrap()).unwrap();
    let replies = observation_replies(&entries[..1], anchor_height, &vector["short"]["create"]);
    let server = thread::spawn(move || serve_observation(listener, replies));
    let later = observe("--collect", &input);
    assert!(
        later.status.success(),
        "{}",
        String::from_utf8_lossy(&later.stderr)
    );
    server.join().unwrap();
    let later: Value = serde_json::from_slice(&later.stdout).unwrap();
    assert_ne!(later["checkpoint"], result["checkpoint"]);
    let advanced = retained_files(&root);

    config["policy"]["required_checkpoint"] = later["checkpoint"].clone();
    config["policy"]["transport"]["curl"] = json!("unused-curl");
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let found = observe("--collection-progress", &input);
    assert!(
        found.status.success(),
        "{}",
        String::from_utf8_lossy(&found.stderr)
    );
    let found: Value = serde_json::from_slice(&found.stdout).unwrap();
    assert_eq!(found["status"], "already_recorded");
    assert_eq!(found["current_head"], later["checkpoint"]);
    assert_eq!(found["checkpoint"], result["checkpoint"]);
    assert_eq!(found["capture_manifest"], result["capture_manifest"]);
    let recovered = finish_attempt();
    assert!(
        recovered.status.success(),
        "{}",
        String::from_utf8_lossy(&recovered.stderr)
    );
    let recovered: Value = serde_json::from_slice(&recovered.stdout).unwrap();
    assert_eq!(recovered["action"], "already_recorded");
    assert_eq!(recovered["checkpoint"], result["checkpoint"]);
    assert_eq!(recovered["capture_manifest"], result["capture_manifest"]);
    assert_eq!(retained_files(&root), advanced);
}

#[test]
fn collection_restarts_after_a_partial_http_reply_and_changed_signed_frontier() {
    let root = directory();
    let input = root.join("interrupted observation.json");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = listener.local_addr().unwrap();
    let source_id = LoopbackHttpSource::source_identifier(endpoint, [12; 32]).unwrap();
    let (mut review_config, prior) = configure_archives(&root, ArchiveSetup::Observe(source_id));
    let vector: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_exchange_v1.json")).unwrap();
    let signed: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_momentum_view_v1.json")).unwrap();
    let entries = signed_entries(&signed);
    let mut config = observation_config(&review_config, prior, endpoint, &entries[1]);
    let short = &vector["short"]["create"];
    let long = &vector["long"]["create"];
    config["policy"]["long"] = json!({"create":long["hash"]});
    config["policy"]["track_attempt_accounts"] = json!(true);
    let anchor = review_config["history"]["anchor"]["height"]
        .as_u64()
        .unwrap();
    let collect_responses = || {
        let mut replies = Vec::from(observation_replies(&entries, anchor, short));
        replies.insert(
            3,
            (
                json!({"jsonrpc":"2.0","id":95,"method":"ledger.getAccountBlockByHash",
            "params":[long["hash"]]}),
                reply(95, long.clone()),
            ),
        );
        replies
            .into_iter()
            .map(|(request, reply)| {
                let length = reply.len();
                (request, reply, length)
            })
            .collect::<Vec<_>>()
    };
    let run = |listener: TcpListener, config: &Value, responses| {
        fs::write(&input, serde_json::to_vec(config).unwrap()).unwrap();
        let server = thread::spawn(move || {
            serve_observation_responses(&listener, responses, None, "200 OK");
            listener
        });
        let outcome = observe("--collect", &input);
        (server.join().unwrap(), outcome)
    };
    let refuse = |output: Output, code| {
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stderr).unwrap(),
            json!({"schema":"ptlc-nom-observation-error-v1","code":code})
        );
    };
    let confirm_incomplete = || {
        let progress = observe("--collection-progress", &input);
        assert!(progress.status.success());
        let progress: Value = serde_json::from_slice(&progress.stdout).unwrap();
        assert_eq!(progress["status"], "incomplete");
        assert_eq!(progress["action_permission"], "none");
        assert!(progress.get("capture_manifest").is_none());
        let refused = Command::new(env!("CARGO_BIN_EXE_ptlc-recover"))
            .arg("--finish-attempt")
            .arg(&input)
            .output()
            .unwrap();
        assert_eq!(refused.status.code(), Some(1));
        assert_eq!(
            serde_json::from_slice::<Value>(&refused.stderr).unwrap()["code"],
            "collection_attempt_incomplete"
        );
        progress["account_progress"].clone()
    };
    let history_log = root.join("views/views-v1.log");
    let prior_log = fs::read(&history_log).unwrap();
    let journal_log = root.join("journal/nom-recovery-v1.log");
    let prior_journal = fs::read(&journal_log).unwrap();
    let _read_only = ReadOnlyStores::protect_selected(&root, &["journal"]);

    config["policy"]["collection_attempt"] = json!(hex(&[41; 32]));
    let mut cut = collect_responses();
    cut.truncate(4);
    // Send valid JSON and close before the advertised HTTP body is complete.
    cut[3].2 += 1;
    let (listener, outcome) = run(listener, &config, cut);
    refuse(outcome, "rpc_reply_incomplete");
    let tracked = confirm_incomplete();
    assert_eq!(fs::read(&history_log).unwrap(), prior_log);
    let partial = retained_files(&root);
    assert_eq!(fs::read_dir(root.join("captures")).unwrap().count(), 2);
    let mut rpc_files = fs::read_dir(root.join("rpc")).unwrap();
    let retained_short = rpc_files.next().unwrap().unwrap().path();
    assert!(rpc_files.next().is_none());
    let digest = bytes(&json!(
        retained_short.file_stem().unwrap().to_str().unwrap()
    ));
    let stored = ExchangeArchive::open(&root.join("rpc"))
        .unwrap()
        .load(&digest)
        .unwrap();
    assert_eq!(stored.reply, reply(94, short.clone()));
    assert_eq!(
        tracked,
        json!({"receipts":[{
        "block_hash":short["hash"],"receipt_digest":hex(&digest),"request_sha256":hex(&stored.receipt.request_digest),
    }],"trailing_bytes":0})
    );

    config["policy"]["collection_attempt"] = json!(hex(&[42; 32]));
    let mut changed = collect_responses();
    let closing = reply(93, entries[0].clone());
    changed[4].2 = closing.len();
    changed[4].1 = closing;
    let (listener, outcome) = run(listener, &config, changed);
    refuse(outcome, "frontier_changed");
    let tracked = confirm_incomplete();
    assert_eq!(tracked["receipts"].as_array().unwrap().len(), 2);
    assert_eq!(tracked["receipts"][0]["block_hash"], short["hash"]);
    assert_eq!(tracked["receipts"][1]["block_hash"], long["hash"]);
    let progress_file = root
        .join("captures")
        .join(format!("{}.ncollect-accounts", hex(&[42; 32])));
    let original = fs::read(&progress_file).unwrap();
    let torn = &original[..original.len() - 1];
    fs::write(&progress_file, torn).unwrap();
    assert_eq!(
        confirm_incomplete(),
        json!({"receipts":[tracked["receipts"][0]],"trailing_bytes":63})
    );
    assert_eq!(fs::read(&progress_file).unwrap(), torn);
    let mut invalid = original.clone();
    *invalid.last_mut().unwrap() ^= 1;
    fs::write(&progress_file, &invalid).unwrap();
    refuse(
        observe("--collection-progress", &input),
        "collection_attempt_invalid",
    );
    assert_eq!(fs::read(&progress_file).unwrap(), invalid);
    fs::write(&progress_file, original).unwrap();
    assert_eq!(
        retained_files(&root)
            .iter()
            .filter(|(path, _)| path.starts_with(root.join("views")))
            .count(),
        2
    );
    assert_eq!(fs::read(&history_log).unwrap(), prior_log);
    assert_eq!(fs::read_dir(root.join("captures")).unwrap().count(), 4);
    assert_eq!(fs::read_dir(root.join("rpc")).unwrap().count(), 2);
    for (path, original) in &partial {
        assert_eq!(fs::read(path).unwrap(), *original);
    }
    let after_change = retained_files(&root);

    config["policy"]["collection_attempt"] = json!(hex(&[43; 32]));
    let (listener, outcome) = run(listener, &config, collect_responses());
    assert!(
        outcome.status.success(),
        "{}",
        String::from_utf8_lossy(&outcome.stderr)
    );
    let collected: Value = serde_json::from_slice(&outcome.stdout).unwrap();
    assert_eq!(collected["tip"], config["policy"]["expected_tip"]);
    let complete = observe("--collection-progress", &input);
    assert!(
        complete.status.success(),
        "{}",
        String::from_utf8_lossy(&complete.stderr)
    );
    let complete: Value = serde_json::from_slice(&complete.stdout).unwrap();
    assert_eq!(complete["status"], "already_recorded");
    assert_eq!(complete["checkpoint"], collected["checkpoint"]);
    assert_eq!(complete["account_progress"], tracked);
    let committed_log = fs::read(&history_log).unwrap();
    assert!(committed_log.starts_with(&prior_log));
    assert_eq!(committed_log.len(), prior_log.len() + 64);
    assert_eq!(fs::read(&journal_log).unwrap(), prior_journal);
    assert_eq!(fs::read_dir(root.join("captures")).unwrap().count(), 7);
    assert_eq!(fs::read_dir(root.join("rpc")).unwrap().count(), 2);
    for (path, original) in after_change {
        if path != history_log {
            assert_eq!(fs::read(path).unwrap(), original);
        }
    }
    review_config["capture_manifest"] = collected["capture_manifest"].clone();
    review_config["policy"]["expected_head"] = collected["checkpoint"].clone();
    fs::write(&input, serde_json::to_vec(&review_config).unwrap()).unwrap();
    let verified = review(&input);
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );
    let reviewed: Value = serde_json::from_slice(&verified.stdout).unwrap();
    assert_eq!(reviewed["head"]["digest"], collected["checkpoint"]);
    assert!(matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
}

#[test]
fn observation_initialization_resumes_a_clean_journal_only_setup() {
    let root = directory();
    let fixture = directory();
    let input = root.join("observation input.json");
    let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
    let source_id = LoopbackHttpSource::source_identifier(endpoint, [12; 32]).unwrap();
    configure_archives(&fixture, ArchiveSetup::Observe(source_id));
    let (review_config, prior) = configure_archives(&root, ArchiveSetup::Uninitialized(source_id));
    let signed: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_momentum_view_v1.json")).unwrap();
    let config = observation_config(&review_config, prior, endpoint, &signed_entries(&signed)[1]);
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let journal = root.join("journal/nom-recovery-v1.log");
    fs::copy(fixture.join("journal/nom-recovery-v1.log"), &journal).unwrap();
    let original = fs::read(&journal).unwrap();
    let created = observe("--initialize", &input);
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&created.stdout).unwrap()["state"],
        "initialized"
    );
    let before = retained_files(&root);
    assert_eq!(before.len(), 2);
    let repeated = observe("--initialize", &input);
    assert!(repeated.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&repeated.stdout).unwrap()["state"],
        "existing"
    );
    assert_eq!(retained_files(&root), before);
    assert_eq!(fs::read(journal).unwrap(), original);
}

#[test]
fn observation_initialization_refuses_missing_history_with_retained_evidence() {
    let root = directory();
    let input = root.join("observation input.json");
    let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
    let source_id = LoopbackHttpSource::source_identifier(endpoint, [12; 32]).unwrap();
    let (review_config, prior) = configure_archives(&root, ArchiveSetup::Uninitialized(source_id));
    let signed: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_momentum_view_v1.json")).unwrap();
    let config = observation_config(&review_config, prior, endpoint, &signed_entries(&signed)[1]);
    let mut required = config.clone();
    required["policy"]["required_checkpoint"] = json!(hex(&[9; 32]));
    fs::write(&input, serde_json::to_vec(&required).unwrap()).unwrap();
    let result = observe("--initialize", &input);
    assert_eq!(result.status.code(), Some(1));
    assert_eq!(
        serde_json::from_slice::<Value>(&result.stderr).unwrap()["code"],
        "required_checkpoint"
    );
    assert!(retained_files(&root).is_empty());

    fs::write(
        root.join("captures").join("synthetic-retained-evidence"),
        b"fixture",
    )
    .unwrap();
    let prior_files = retained_files(&root);
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let result = observe("--initialize", &input);
    assert_eq!(result.status.code(), Some(1));
    assert_eq!(
        serde_json::from_slice::<Value>(&result.stderr).unwrap()["code"],
        "initialization_conflict"
    );
    assert_eq!(retained_files(&root), prior_files);
}

#[test]
fn journal_checkpoint_cli_pins_the_same_journal_across_offline_commands() {
    let root = directory();
    let input = root.join("observation input.json");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = listener.local_addr().unwrap();
    let source = LoopbackHttpSource::source_identifier(endpoint, [12; 32]).unwrap();
    let (mut review_config, prior) = configure_archives(
        &root,
        ArchiveSetup::Compare {
            source,
            prefix: false,
            context: 3,
        },
    );
    let momentums: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_momentum_view_v1.json")).unwrap();
    let mut observation = observation_config(
        &review_config,
        prior,
        endpoint,
        &signed_entries(&momentums)[1],
    );
    let original = retained_files(&root);
    let _read_only = ReadOnlyStores::protect(&root);
    fs::write(&input, serde_json::to_vec(&observation).unwrap()).unwrap();
    let output = observe("--journal-checkpoint", &input);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let pin: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(pin["schema"], "ptlc-nom-journal-checkpoint-v1");
    assert_eq!(pin["journal_checkpoint"].as_str().unwrap().len(), 64);

    observation["required_journal_checkpoint"] = pin["journal_checkpoint"].clone();
    fs::write(&input, serde_json::to_vec(&observation).unwrap()).unwrap();
    assert_eq!(
        observe("--journal-checkpoint", &input).stdout,
        output.stdout
    );
    review_config["required_journal_checkpoint"] = pin["journal_checkpoint"].clone();
    fs::write(&input, serde_json::to_vec(&review_config).unwrap()).unwrap();
    assert!(review(&input).status.success());

    observation["required_journal_checkpoint"] = json!(hex(&[9; 32]));
    fs::write(&input, serde_json::to_vec(&observation).unwrap()).unwrap();
    for command in [
        "--journal-checkpoint",
        "--journal-status",
        "--initialize",
        "--collect",
    ] {
        let refused = observe(command, &input);
        assert_eq!(refused.status.code(), Some(1));
        assert!(refused.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&refused.stderr).unwrap()["code"],
            "required_journal_checkpoint"
        );
    }
    review_config["required_journal_checkpoint"] = json!(hex(&[9; 32]));
    fs::write(&input, serde_json::to_vec(&review_config).unwrap()).unwrap();
    assert_error(review(&input), "required_journal_checkpoint");
    fs::write(
        &input,
        serde_json::to_vec(&recovery_config(&review_config, prior)).unwrap(),
    )
    .unwrap();
    for refused in [check_recovery(&input), recover(&input)] {
        assert_eq!(refused.status.code(), Some(1));
        assert!(refused.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&refused.stderr).unwrap()["code"],
            "required_journal_checkpoint"
        );
    }
    assert!(matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
    assert_eq!(retained_files(&root), original);
}

#[test]
fn journal_status_reports_the_exact_phase_without_opening_other_stores() {
    let root = directory();
    let input = root.join("journal status input.json");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let (review, prior) = configure_archives(&root, ArchiveSetup::RetainedLongOriginal);
    let views: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_momentum_view_v1.json")).unwrap();
    let mut config = observation_config(
        &review,
        prior,
        listener.local_addr().unwrap(),
        &signed_entries(&views)[1],
    );
    for store in ["view_history", "captures", "rpc"] {
        config["directories"][store] = json!(root.join(format!("unavailable {store}")));
    }
    config["policy"]["transport"]["curl"] = json!(root.join("unavailable fixture curl"));
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let before = retained_files(&root);
    let _read_only = ReadOnlyStores::protect(&root);

    let checkpoint = observe("--journal-checkpoint", &input);
    assert!(
        checkpoint.status.success(),
        "{}",
        String::from_utf8_lossy(&checkpoint.stderr)
    );
    let pin =
        serde_json::from_slice::<Value>(&checkpoint.stdout).unwrap()["journal_checkpoint"].clone();
    let offline = observe("--journal-status", &input);
    assert!(
        offline.status.success(),
        "{}",
        String::from_utf8_lossy(&offline.stderr)
    );
    let mut expected = json!({
        "schema":"ptlc-nom-journal-status-v1",
        "status":"long_original_retained",
        "journal_checkpoint":pin,
        "required_journal_checkpoint":null,
    });
    assert_eq!(
        serde_json::from_slice::<Value>(&offline.stdout).unwrap(),
        expected
    );

    config["required_journal_checkpoint"] = pin.clone();
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let pinned = observe("--journal-status", &input);
    assert!(
        pinned.status.success(),
        "{}",
        String::from_utf8_lossy(&pinned.stderr)
    );
    expected["required_journal_checkpoint"] = pin;
    assert_eq!(
        serde_json::from_slice::<Value>(&pinned.stdout).unwrap(),
        expected
    );
    assert!(matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
    assert_eq!(retained_files(&root), before);
}

#[test]
fn long_original_review_binds_identity_and_preserves_handoff_state() {
    let root = directory();
    let input = root.join("long original review input.json");
    let (review, _) = configure_archives(&root, ArchiveSetup::RetainedLongOriginal);
    let vector: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_exchange_v1.json")).unwrap();
    let views: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_momentum_view_v1.json")).unwrap();
    let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
    let mut config = json!({"schema":"ptlc-nom-journal-review-v1",
        "journal":review["directories"]["journal"],"agreement":review["agreement"]});
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let retained = retained_files(&root);
    let before: Value = {
        let _read_only = ReadOnlyStores::protect(&root);
        let report = observe("--journal-long-original", &input);
        assert!(
            report.status.success(),
            "{}",
            String::from_utf8_lossy(&report.stderr)
        );
        serde_json::from_slice(&report.stdout).unwrap()
    };
    assert_eq!(
        before,
        json!({"schema":"ptlc-nom-journal-long-original-v1",
        "status":"long_original_retained","journal_checkpoint":before["journal_checkpoint"],
        "original_sha256":vector["long"]["unlock_digest"],"block_hash":vector["long"]["unlock_hash"],
        "required_journal_checkpoint":null})
    );
    assert_eq!(retained_files(&root), retained);

    let legacy = observation_config(&review, [0; 32], endpoint, &signed_entries(&views)[1]);
    fs::write(&input, serde_json::to_vec(&legacy).unwrap()).unwrap();
    let inputs =
        cli_config::read::<Value, Option<Value>>(&input, "ptlc-nom-collection-observation-v1")
            .unwrap();
    let terms = PreparedTerms::new(&inputs.terms).unwrap();
    let pin = bytes(&before["journal_checkpoint"]);
    let mut writer =
        RecoveryJournal::open_with_checkpoint(&inputs.directories.journal, &terms, Some(pin))
            .unwrap();
    let selected = writer.prepare_handoff().unwrap();
    assert_eq!(
        hex(&Sha256::digest(&selected.original)),
        before["original_sha256"]
    );
    let handoff = writer.checkpoint().unwrap();
    drop(writer);

    let handed_off = retained_files(&root);
    let _read_only = ReadOnlyStores::protect(&root);
    config["required_journal_checkpoint"] = json!(hex(&pin));
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let report = observe("--journal-long-original", &input);
    assert!(
        report.status.success(),
        "{}",
        String::from_utf8_lossy(&report.stderr)
    );
    let after: Value = serde_json::from_slice(&report.stdout).unwrap();
    let mut expected = before;
    expected["status"] = json!("handoff_outcome_unknown");
    expected["required_journal_checkpoint"] = json!(hex(&pin));
    expected["journal_checkpoint"] = json!(hex(&handoff));
    assert_eq!(after, expected);
    assert_ne!(handoff, pin);
    assert_eq!(retained_files(&root), handed_off);

    let empty = directory();
    let (empty_review, _) = configure_archives(&empty, ArchiveSetup::Review);
    config["journal"] = empty_review["directories"]["journal"].clone();
    config
        .as_object_mut()
        .unwrap()
        .remove("required_journal_checkpoint");
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let refused = observe("--journal-long-original", &input);
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&refused.stderr).unwrap()["code"],
        "long_original_unavailable"
    );
}

#[test]
fn retained_long_original_review_reconciles_two_signed_checkpoints_after_handoff() {
    let root = directory();
    let input = root.join("long view review input.json");
    let (review, prior) = configure_archives(&root, ArchiveSetup::RetainedLongOriginal);
    let vector: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_exchange_v1.json")).unwrap();
    let signed: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_momentum_view_v1.json")).unwrap();
    let entries = signed_entries(&signed);
    let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
    let mut config = observation_config(&review, prior, endpoint, &entries[1]);
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let inputs =
        cli_config::read::<Value, Option<Value>>(&input, "ptlc-nom-collection-observation-v1")
            .unwrap();
    let terms = PreparedTerms::new(&inputs.terms).unwrap();
    let mut writer = RecoveryJournal::open(&inputs.directories.journal, &terms).unwrap();
    writer.prepare_handoff().unwrap();
    let journal_pin = writer.checkpoint().unwrap();
    drop(writer);

    let producers = inputs.computed_producer_pins().unwrap();
    let mut history = ViewHistory::open_pinned(
        &inputs.directories.view_history,
        inputs.anchor,
        producers,
        None,
    )
    .unwrap();
    let extension = history.append(91, &transcript(&entries)).unwrap();
    let shortened = history.append(91, &transcript(&entries[..1])).unwrap();
    drop(history);
    config["required_journal_checkpoint"] = json!(hex(&journal_pin));
    config["policy"]["required_checkpoint"] = json!(hex(&shortened.digest));
    config["policy"]["transport"]["curl"] = json!(root.join("unavailable fixture curl"));
    config["directories"]["captures"] = json!(root.join("unavailable capture archive"));
    config["directories"]["rpc"] = json!(root.join("unavailable RPC archive"));
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let archives = retained_files(&root);
    let _read_only = ReadOnlyStores::protect(&root);
    let verify = |baseline: &[u8; 32]| {
        Command::new(env!("CARGO_BIN_EXE_ptlc-observe"))
            .arg("--verify-long-view")
            .arg(&input)
            .arg(hex(baseline))
            .output()
            .unwrap()
    };
    let output = verify(&extension.digest);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema"], "ptlc-nom-long-view-review-v1");
    assert_eq!(report["status"], "handoff_outcome_unknown");
    assert_eq!(report["journal_checkpoint"], hex(&journal_pin));
    assert_eq!(report["block_hash"], vector["long"]["unlock_hash"]);
    assert_eq!(report["original_sha256"], vector["long"]["unlock_digest"]);
    assert_eq!(
        report["reconciliation"],
        json!({
            "baseline_checkpoint":hex(&extension.digest),"selected_checkpoint":hex(&shortened.digest),
            "relation":"shorter_prefix","before":{"status":"outside_selected_view"},"after":{"status":"outside_selected_view"},
        })
    );

    config["policy"]["required_checkpoint"] = json!(hex(&extension.digest));
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let reversed = verify(&shortened.digest);
    assert_eq!(reversed.status.code(), Some(1));
    assert!(reversed.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&reversed.stderr).unwrap()["code"],
        "checkpoint_order"
    );
    assert_eq!(retained_files(&root), archives);
}

#[test]
fn journal_status_distinguishes_lock_contention_from_invalid_inputs() {
    let root = directory();
    let input = root.join("journal status errors.json");
    let (review, prior) = configure_archives(&root, ArchiveSetup::RetainedLongOriginal);
    let views: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_momentum_view_v1.json")).unwrap();
    let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
    let config = observation_config(&review, prior, endpoint, &signed_entries(&views)[1]);
    let before = retained_files(&root);
    let check = |settings: &Value, code| {
        fs::write(&input, serde_json::to_vec(settings).unwrap()).unwrap();
        let refused = observe("--journal-status", &input);
        assert_eq!(refused.status.code(), Some(1));
        assert!(refused.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&refused.stderr).unwrap(),
            json!({"schema":"ptlc-nom-observation-error-v1","code":code})
        );
    };

    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let inputs =
        cli_config::read::<Value, Option<Value>>(&input, "ptlc-nom-collection-observation-v1")
            .unwrap();
    let terms = PreparedTerms::new(&inputs.terms).unwrap();
    let writer = RecoveryJournal::open(&inputs.directories.journal, &terms).unwrap();
    check(&config, "journal_busy");
    let legacy = observe("--journal-checkpoint", &input);
    assert_eq!(legacy.status.code(), Some(1));
    assert_eq!(
        serde_json::from_slice::<Value>(&legacy.stderr).unwrap()["code"],
        "recovery_journal"
    );
    drop(writer);
    assert!(observe("--journal-status", &input).status.success());

    let mut wrong_agreement = config.clone();
    wrong_agreement["agreement"]["context_root"] = json!(hex(&[8; 32]));
    check(&wrong_agreement, "journal_agreement_mismatch");
    let mut missing = config.clone();
    missing["directories"]["journal"] = json!(root.join("missing journal"));
    check(&missing, "journal_unavailable");

    let malformed = directory();
    let log = malformed.join("nom-recovery-v1.log");
    fs::write(&log, b"synthetic incomplete journal").unwrap();
    fs::set_permissions(&log, fs::Permissions::from_mode(0o600)).unwrap();
    let mut incomplete = config;
    incomplete["directories"]["journal"] = json!(malformed);
    check(&incomplete, "invalid_journal");
    assert_eq!(fs::read(log).unwrap(), b"synthetic incomplete journal");
    assert_eq!(retained_files(&root), before);
}

#[test]
fn compare_journals_reports_exact_prefixes_and_divergence_under_read_locks() {
    let left = directory();
    let right = directory();
    let foreign = directory();
    let views: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_momentum_view_v1.json")).unwrap();
    let entries = signed_entries(&views);
    let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
    let write_config = |root: &Path, setup| {
        let (review, prior) = configure_archives(root, setup);
        let mut config = observation_config(&review, prior, endpoint, &entries[1]);
        for store in ["view_history", "captures", "rpc"] {
            config["directories"][store] = json!(root.join(format!("unavailable {store}")));
        }
        config["policy"]["transport"]["curl"] = json!(root.join("unavailable fixture curl"));
        let path = root.join("journal comparison input.json");
        fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
        (path, config)
    };
    let (left_input, _) = write_config(&left, ArchiveSetup::RetainedLongOriginal);
    let (right_input, mut right_config) = write_config(&right, ArchiveSetup::Review);
    let (foreign_input, _) = write_config(
        &foreign,
        ArchiveSetup::Compare {
            source: [1; 32],
            prefix: false,
            context: 4,
        },
    );
    let compare = |first: &Path, second: &Path| {
        Command::new(env!("CARGO_BIN_EXE_ptlc-observe"))
            .arg("--compare-journals")
            .arg(first)
            .arg(second)
            .output()
            .unwrap()
    };
    let report = |first, second| {
        let output = compare(first, second);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let left_before = retained_files(&left);
    let right_before = retained_files(&right);
    let _left_read_only = ReadOnlyStores::protect(&left);
    let prefix = report(&left_input, &right_input);
    assert_eq!(prefix["schema"], "ptlc-nom-journal-comparison-v1");
    assert_eq!(prefix["relation"], "right_is_prefix");
    assert_eq!(
        prefix["common_checkpoint"],
        prefix["right"]["journal_checkpoint"]
    );
    assert_eq!(prefix["left"]["status"], "long_original_retained");
    assert_eq!(prefix["right"]["status"], "empty");
    assert_eq!(
        report(&right_input, &left_input)["relation"],
        "left_is_prefix"
    );
    let same = report(&left_input, &left_input);
    assert_eq!(same["relation"], "same");
    assert_eq!(
        same["common_checkpoint"],
        prefix["left"]["journal_checkpoint"]
    );
    let mismatched = compare(&left_input, &foreign_input);
    assert_eq!(mismatched.status.code(), Some(1));
    assert!(mismatched.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&mismatched.stderr).unwrap()["code"],
        "journal_agreement_mismatch"
    );

    right_config["required_journal_checkpoint"] = prefix["left"]["journal_checkpoint"].clone();
    fs::write(&right_input, serde_json::to_vec(&right_config).unwrap()).unwrap();
    let rollback = compare(&left_input, &right_input);
    assert_eq!(rollback.status.code(), Some(1));
    assert!(rollback.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&rollback.stderr).unwrap()["code"],
        "required_journal_checkpoint"
    );
    assert_eq!(retained_files(&right), right_before);

    right_config["required_journal_checkpoint"] = prefix["common_checkpoint"].clone();
    fs::write(&right_input, serde_json::to_vec(&right_config).unwrap()).unwrap();
    let inputs = cli_config::read::<Value, Option<Value>>(
        &right_input,
        "ptlc-nom-collection-observation-v1",
    )
    .unwrap();
    let terms = PreparedTerms::new(&inputs.terms).unwrap();
    let short: Value =
        serde_json::from_slice::<Value>(include_bytes!("../fixtures/nom_exchange_v1.json"))
            .unwrap()["short"]
            .clone();
    let original = STANDARD
        .decode(short["unlock_original"].as_str().unwrap())
        .unwrap();
    let mut writer = RecoveryJournal::open(&inputs.directories.journal, &terms).unwrap();
    writer
        .recover(ShortObservation {
            selection: unlock_selection(&short, &original),
            receipt_digest: [9; 32],
        })
        .unwrap();
    drop(writer);

    let right_diverged = retained_files(&right);
    let _right_read_only = ReadOnlyStores::protect(&right);
    let diverged = report(&left_input, &right_input);
    assert_eq!(diverged["relation"], "diverged");
    assert_eq!(diverged["common_checkpoint"], prefix["common_checkpoint"]);
    assert_eq!(
        diverged["right"]["required_journal_checkpoint"],
        prefix["common_checkpoint"]
    );
    assert_eq!(diverged["right"]["status"], "long_completion_retained");
    assert_ne!(
        diverged["left"]["journal_checkpoint"],
        diverged["right"]["journal_checkpoint"]
    );
    assert_eq!(retained_files(&left), left_before);
    assert_eq!(retained_files(&right), right_diverged);
}

#[test]
fn journal_review_configuration_preserves_terms_and_checkpoint_validation() {
    let root = directory();
    let legacy_path = root.join("observation input.json");
    let review_path = root.join("journal review input.json");
    let (review, prior) = configure_archives(&root, ArchiveSetup::RetainedLongOriginal);
    let views: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_momentum_view_v1.json")).unwrap();
    let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
    let mut legacy = observation_config(&review, prior, endpoint, &signed_entries(&views)[1]);
    fs::write(&legacy_path, serde_json::to_vec(&legacy).unwrap()).unwrap();
    let before = retained_files(&root);
    let _read_only = ReadOnlyStores::protect(&root);
    let checkpoint = observe("--journal-checkpoint", &legacy_path);
    assert!(checkpoint.status.success());
    let pin =
        serde_json::from_slice::<Value>(&checkpoint.stdout).unwrap()["journal_checkpoint"].clone();
    legacy["required_journal_checkpoint"] = pin.clone();
    fs::write(&legacy_path, serde_json::to_vec(&legacy).unwrap()).unwrap();
    let mut minimal = json!({
        "schema":"ptlc-nom-journal-review-v1",
        "journal":legacy["directories"]["journal"],
        "agreement":legacy["agreement"],
        "required_journal_checkpoint":pin,
    });
    fs::write(&review_path, serde_json::to_vec(&minimal).unwrap()).unwrap();
    assert_eq!(
        observe("--journal-checkpoint", &review_path).stdout,
        checkpoint.stdout
    );
    let status = observe("--journal-status", &review_path);
    assert!(
        status.status.success(),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );
    assert_eq!(
        status.stdout,
        observe("--journal-status", &legacy_path).stdout
    );
    let mixed = Command::new(env!("CARGO_BIN_EXE_ptlc-observe"))
        .arg("--compare-journals")
        .arg(&legacy_path)
        .arg(&review_path)
        .output()
        .unwrap();
    assert!(
        mixed.status.success(),
        "{}",
        String::from_utf8_lossy(&mixed.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&mixed.stdout).unwrap()["relation"],
        "same"
    );

    minimal["required_journal_checkpoint"] = json!(hex(&[9; 32]));
    fs::write(&review_path, serde_json::to_vec(&minimal).unwrap()).unwrap();
    let missing = observe("--journal-status", &review_path);
    assert_eq!(missing.status.code(), Some(1));
    assert!(missing.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&missing.stderr).unwrap()["code"],
        "required_journal_checkpoint"
    );
    minimal["history"] = json!({});
    fs::write(&review_path, serde_json::to_vec(&minimal).unwrap()).unwrap();
    let unexpected = observe("--journal-status", &review_path);
    assert_eq!(unexpected.status.code(), Some(1));
    assert!(unexpected.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&unexpected.stderr).unwrap()["code"],
        "config_format"
    );
    assert_eq!(retained_files(&root), before);
}

#[test]
fn journal_inspection_reports_only_a_checked_prefix_of_a_torn_copy() {
    let root = directory();
    let (review, _) = configure_archives(&root, ArchiveSetup::RetainedLongOriginal);
    let input = root.join("journal inspection input.json");
    let log = root.join("journal").join("nom-recovery-v1.log");
    let complete = fs::read(&log).unwrap();
    let mut config = json!({"schema":"ptlc-nom-journal-review-v1",
        "journal":review["directories"]["journal"],"agreement":review["agreement"]});
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let checked = observe("--inspect-journal", &input);
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stderr)
    );
    let expected: Value = serde_json::from_slice(&checked.stdout).unwrap();
    assert_eq!(expected["schema"], "ptlc-nom-journal-inspection-v1");
    assert_eq!(expected["status"], "complete");
    assert_eq!(
        expected["verified_prefix"]["phase"],
        "long_original_retained"
    );
    assert_eq!(expected["verified_prefix"]["bytes"], complete.len());
    assert_eq!(expected["trailing_bytes"], 0);
    assert_eq!(expected["journal_sha256"], hex(&Sha256::digest(&complete)));

    let mut torn = complete;
    torn.extend([0, 0]);
    fs::write(&log, &torn).unwrap();
    config["required_journal_checkpoint"] = expected["verified_prefix"]["checkpoint"].clone();
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let partial = observe("--inspect-journal", &input);
    assert!(
        partial.status.success(),
        "{}",
        String::from_utf8_lossy(&partial.stderr)
    );
    let partial: Value = serde_json::from_slice(&partial.stdout).unwrap();
    assert_eq!(partial["status"], "incomplete_tail");
    assert_eq!(partial["verified_prefix"], expected["verified_prefix"]);
    assert_eq!(partial["trailing_bytes"], 2);
    assert_eq!(partial["journal_sha256"], hex(&Sha256::digest(&torn)));
    assert_eq!(
        partial["required_journal_checkpoint"],
        expected["verified_prefix"]["checkpoint"]
    );
    let inspect_pinned = |digest: &str| {
        Command::new(env!("CARGO_BIN_EXE_ptlc-observe"))
            .arg("--inspect-journal")
            .arg(&input)
            .arg(digest)
            .output()
            .unwrap()
    };
    let pin = partial["journal_sha256"].as_str().unwrap();
    let same = inspect_pinned(pin);
    assert!(
        same.status.success(),
        "{}",
        String::from_utf8_lossy(&same.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&same.stdout).unwrap(),
        partial
    );
    let refused = observe("--journal-status", &input);
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&refused.stderr).unwrap()["code"],
        "invalid_journal"
    );
    assert_eq!(fs::read(&log).unwrap(), torn);

    *torn.last_mut().unwrap() = 1;
    fs::write(&log, &torn).unwrap();
    let other = observe("--inspect-journal", &input);
    assert!(
        other.status.success(),
        "{}",
        String::from_utf8_lossy(&other.stderr)
    );
    let other: Value = serde_json::from_slice(&other.stdout).unwrap();
    assert_eq!(other["verified_prefix"], partial["verified_prefix"]);
    assert_eq!(other["trailing_bytes"], partial["trailing_bytes"]);
    assert_eq!(other["journal_sha256"], hex(&Sha256::digest(&torn)));
    assert_ne!(other["journal_sha256"], partial["journal_sha256"]);
    for (digest, code) in [
        (pin, "journal_digest_mismatch"),
        ("invalid", "journal_digest"),
    ] {
        let refused = inspect_pinned(digest);
        assert_eq!(refused.status.code(), Some(1));
        assert!(refused.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&refused.stderr).unwrap()["code"],
            code
        );
    }
    assert_eq!(fs::read(&log).unwrap(), torn);

    let complete_tail = torn.len() - 3;
    torn[complete_tail] ^= 1;
    fs::write(&log, &torn).unwrap();
    let corrupt = observe("--inspect-journal", &input);
    assert_eq!(corrupt.status.code(), Some(1));
    assert!(corrupt.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&corrupt.stderr).unwrap()["code"],
        "invalid_journal"
    );
    assert_eq!(fs::read(log).unwrap(), torn);
}

#[test]
fn observation_command_refuses_remote_or_unpinned_sources_before_transport() {
    let root = directory();
    let input = root.join("observation input.json");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = listener.local_addr().unwrap();
    let source_id = LoopbackHttpSource::source_identifier(endpoint, [12; 32]).unwrap();
    let (review_config, prior) = configure_archives(&root, ArchiveSetup::Observe(source_id));
    let signed: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_momentum_view_v1.json")).unwrap();
    let entries = signed_entries(&signed);
    let config = observation_config(&review_config, prior, endpoint, &entries[1]);
    let before = retained_files(&root);
    let mut wrong_source = config.clone();
    wrong_source["history"]["source_id"] = json!(hex(&[9; 32]));
    let mut remote = config;
    remote["policy"]["transport"]["endpoint"] =
        json!(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 1)).to_string());
    for (attempt, code) in [
        (wrong_source, "source_selection"),
        (remote, "rpc_transport"),
    ] {
        fs::write(&input, serde_json::to_vec(&attempt).unwrap()).unwrap();
        let output = observe("--collect", &input);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stderr).unwrap(),
            json!({"schema":"ptlc-nom-observation-error-v1", "code":code})
        );
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        );
        assert_eq!(retained_files(&root), before);
    }
}

#[test]
fn short_scan_command_replays_a_complete_no_witness_scan_offline() {
    let root = directory();
    let input = root.join("short scan input.json");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = listener.local_addr().unwrap();
    let source = LoopbackHttpSource::source_identifier(endpoint, [12; 32]).unwrap();
    let (review, prior) = configure_archives(&root, ArchiveSetup::Observe(source));
    let momentums: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_momentum_view_v1.json")).unwrap();
    let mut config = observation_config(&review, prior, endpoint, &signed_entries(&momentums)[1]);
    let fixture: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_short_rpc_v1.json")).unwrap();
    let sender = fixture["address"].as_str().unwrap();
    config["schema"] = json!("ptlc-nom-short-observation-v1");
    config["policy"] = json!({"producer_selection":config["policy"]["producer_selection"],
        "required_checkpoint":config["policy"]["required_checkpoint"], "transport":config["policy"]["transport"],
        "first_request_id":51, "first_account_height":2, "known_hashes":[],
        "sender":hex(&bech32::decode(sender).unwrap().1)});
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let prior_files = retained_files(&root);
    let pool = json!({"jsonrpc":"2.0","id":51,"method":"ledger.getUnconfirmedBlocksByAddress","params":[sender,0,16]});
    let history = json!({"jsonrpc":"2.0","id":52,"method":"ledger.getAccountBlocksByHeight","params":[sender,2,64]});
    let empty_pool = reply(51, json!({"list":[],"count":0,"more":false}));
    let observed = listener.try_clone().unwrap();
    let complete_responses = [
        (pool.clone(), empty_pool.clone()),
        (
            history.clone(),
            reply(52, json!({"list":[],"count":1,"more":false})),
        ),
    ];
    let server = thread::spawn(move || serve_observation(observed, complete_responses));
    let recorded = observe("--record-short-scan", &input);
    assert!(
        recorded.status.success(),
        "{}",
        String::from_utf8_lossy(&recorded.stderr)
    );
    server.join().unwrap();
    let report: Value = serde_json::from_slice(&recorded.stdout).unwrap();
    assert_eq!(report["schema"], "ptlc-nom-short-scan-v1");
    assert_eq!(report["status"], "no_witness_in_replies");
    assert_eq!(report["queries"], 2);
    let digest = report["transcript"].as_str().unwrap();
    let transcript = root.join("captures").join(format!("{digest}.nscan"));
    assert_eq!(hex(&Sha256::digest(fs::read(&transcript).unwrap())), digest);
    assert_eq!(fs::read_dir(root.join("rpc")).unwrap().count(), 0);

    let wrong_id = reply(53, json!({"list":[],"count":1,"more":false}));
    let served_wrong_id = wrong_id.clone();
    let broken = listener.try_clone().unwrap();
    let broken_responses = [
        (pool.clone(), empty_pool.clone()),
        (history.clone(), served_wrong_id),
    ];
    let server = thread::spawn(move || serve_observation(broken, broken_responses));
    let stopped = observe("--record-short-scan", &input);
    assert_eq!(stopped.status.code(), Some(1));
    assert!(stopped.stdout.is_empty());
    server.join().unwrap();
    let failure: Value = serde_json::from_slice(&stopped.stderr).unwrap();
    assert_eq!(failure["code"], "scan_incomplete");
    assert_eq!(failure["responses"], 2);
    assert_eq!(failure["cause"], "rpc_reply");
    let incomplete = failure["transcript"].as_str().unwrap();
    let raw = fs::read(root.join("captures").join(format!("{incomplete}.nscan"))).unwrap();
    assert_eq!(hex(&Sha256::digest(&raw)), incomplete);
    assert!(raw.ends_with(&wrong_id));
    assert_ne!(incomplete, digest);

    let attempt = hex(&[7; 32]);
    config["policy"]["short_scan_attempt"] = json!(attempt);
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let server = thread::spawn(move || {
        serve_observation(
            listener,
            [
                (pool, empty_pool),
                (
                    history,
                    reply(52, json!({"list":[],"count":1,"more":false})),
                ),
            ],
        )
    });
    let sealed = observe("--record-short-scan", &input);
    assert!(
        sealed.status.success(),
        "{}",
        String::from_utf8_lossy(&sealed.stderr)
    );
    server.join().unwrap();
    let sealed_report: Value = serde_json::from_slice(&sealed.stdout).unwrap();
    assert_eq!(sealed_report["status"], "no_witness_in_replies");
    assert_eq!(sealed_report["attempt"], attempt);
    let sealed_digest = sealed_report["transcript"].as_str().unwrap();
    let progress = observe("--short-scan-progress", &input);
    assert!(
        progress.status.success(),
        "{}",
        String::from_utf8_lossy(&progress.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&progress.stdout).unwrap(),
        json!({
            "schema":"ptlc-nom-short-scan-progress-v1","attempt":attempt,"status":"complete",
            "responses":2,"transcript":sealed_digest,
        })
    );
    let attempt_path = root
        .join("captures")
        .join(format!("{attempt}.nscan-attempt"));
    let sealed_bytes = fs::read(&attempt_path).unwrap();
    assert_eq!(hex(&Sha256::digest(&sealed_bytes)), sealed_digest);
    for (path, original) in prior_files {
        assert_eq!(fs::read(path).unwrap(), original);
    }

    let stored = retained_files(&root);
    let _read_only = ReadOnlyStores::protect(&root);
    config["policy"]["transport"]["curl"] = json!(root.join("unavailable fixture curl"));
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let replayed_attempt = Command::new(env!("CARGO_BIN_EXE_ptlc-observe"))
        .arg("--verify-short-scan")
        .arg(&input)
        .arg(sealed_digest)
        .output()
        .unwrap();
    assert!(
        replayed_attempt.status.success(),
        "{}",
        String::from_utf8_lossy(&replayed_attempt.stderr)
    );
    assert_eq!(replayed_attempt.stdout, sealed.stdout);
    config["policy"]
        .as_object_mut()
        .unwrap()
        .remove("short_scan_attempt");
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let verify = || {
        Command::new(env!("CARGO_BIN_EXE_ptlc-observe"))
            .arg("--verify-short-scan")
            .arg(&input)
            .arg(digest)
            .output()
            .unwrap()
    };
    let replayed = verify();
    assert!(
        replayed.status.success(),
        "{}",
        String::from_utf8_lossy(&replayed.stderr)
    );
    assert_eq!(replayed.stdout, recorded.stdout);
    let refused = Command::new(env!("CARGO_BIN_EXE_ptlc-observe"))
        .arg("--verify-short-scan")
        .arg(&input)
        .arg(incomplete)
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&refused.stderr).unwrap()["code"],
        "scan_incomplete"
    );
    config["policy"]["short_scan_transcript"] = json!(digest);
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let no_witness = verify_short(&input, &hex(&[9; 32]));
    assert_eq!(no_witness.status.code(), Some(1));
    assert!(no_witness.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&no_witness.stderr).unwrap()["code"],
        "scan_receipt"
    );
    config["policy"]
        .as_object_mut()
        .unwrap()
        .remove("short_scan_transcript");
    config["policy"]["first_account_height"] = json!(3);
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let refused = verify();
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&refused.stderr).unwrap()["code"],
        "scan_transcript"
    );
    assert_eq!(retained_files(&root), stored);
}

#[test]
fn short_observation_command_retains_the_verified_public_witness_without_mutating_journal_or_history()
 {
    let root = directory();
    let input = root.join("short observation input.json");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = listener.local_addr().unwrap();
    let source_id = LoopbackHttpSource::source_identifier(endpoint, [12; 32]).unwrap();
    let (review, prior) = configure_archives(&root, ArchiveSetup::Uninitialized(source_id));
    let momentums: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_momentum_view_v1.json")).unwrap();
    let mut config = observation_config(&review, prior, endpoint, &signed_entries(&momentums)[1]);
    let signed: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_send_v1.json")).unwrap();
    for leg in signed["vectors"].as_array().unwrap() {
        let label = leg["leg"].as_str().unwrap();
        let entry: [u8; 32] = bytes(&leg["entry_id"]);
        let recipient: [u8; 20] = bytes(&leg["block"]["address_hex"]);
        let entry_key: [u8; 32] = bytes(&leg["entry_key"]);
        let adaptor: [u8; 33] = bytes(&leg["adaptor_point"]);
        let legacy: [u8; 65] = bytes(&leg["legacy_pre_signature"]);
        let chain = leg["block"]["chain_id"].as_str().unwrap().parse().unwrap();
        let unlock = FixedUnlock::new(chain, entry, recipient).unwrap();
        let pre = import_legacy(
            &legacy,
            &VerificationKey::from_bytes(entry_key).unwrap(),
            &AdaptorPoint::from_bytes(adaptor).unwrap(),
            unlock.message(),
        )
        .unwrap()
        .to_bytes();
        config["agreement"]["adaptor"] = json!(hex(&adaptor));
        let selected = &mut config["agreement"][label];
        selected["entry_id"] = json!(hex(&entry));
        selected["recipient"] = json!(hex(&recipient));
        selected["entry_key"] = json!(hex(&entry_key));
        selected["pre_signature"] = json!(hex(&pre));
    }
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let initialized = observe("--initialize", &input);
    assert!(
        initialized.status.success(),
        "{}",
        String::from_utf8_lossy(&initialized.stderr)
    );
    let anchor = AnchorPin {
        source_id,
        chain_id: config["agreement"]["chain_id"].as_u64().unwrap(),
        anchor: MomentumId {
            height: review["history"]["anchor"]["height"].as_u64().unwrap(),
            hash: bytes(&review["history"]["anchor"]["hash"]),
        },
    };
    let pins: Vec<_> = review["history"]["producers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| ProducerPin {
            momentum: MomentumId {
                height: row["momentum"]["height"].as_u64().unwrap(),
                hash: bytes(&row["momentum"]["hash"]),
            },
            public_key: bytes(&row["public_key"]),
        })
        .collect();
    let producers = ProducerPins::new(
        Selection {
            source_id,
            chain_id: anchor.chain_id,
            anchor: anchor.anchor,
            first_request_id: 1,
        },
        &pins,
    )
    .unwrap();
    let mut history =
        ViewHistory::open_pinned(&root.join("views"), anchor, producers, None).unwrap();
    let signed_views = signed_entries(&momentums);
    let checkpoint = history.append(91, &transcript(&signed_views[..1])).unwrap();
    let extension = history.append(91, &transcript(&signed_views)).unwrap();
    let shortened = history.append(91, &transcript(&signed_views[..1])).unwrap();
    drop(history);
    let block: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_short_rpc_v1.json")).unwrap();
    let sender = bech32::decode(block["address"].as_str().unwrap())
        .unwrap()
        .1;
    config["schema"] = json!("ptlc-nom-short-observation-v1");
    config["policy"] = json!({"producer_selection":config["policy"]["producer_selection"],
        "required_checkpoint":hex(&checkpoint.digest), "first_request_id":51, "first_account_height":2, "known_hashes":[block["hash"]],
        "sender":hex(&sender), "transport":config["policy"]["transport"]});
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let prior_files = retained_files(&root);
    let _read_only = ReadOnlyStores::protect_selected(&root, &["journal", "views"]);
    let expected_request = json!({"jsonrpc":"2.0","id":51,"method":"ledger.getAccountBlockByHash","params":[block["hash"]]});
    let expected_reply = reply(51, block.clone());
    let served_reply = expected_reply.clone();
    let served_request = expected_request.clone();
    let individual_listener = listener.try_clone().unwrap();
    let server = thread::spawn(move || {
        serve_observation(individual_listener, [(served_request, served_reply)])
    });
    let output = observe("--find-short", &input);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    server.join().unwrap();
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result.as_object().unwrap().len(), 5);
    assert_eq!(result["schema"], "ptlc-nom-short-observation-result-v1");
    assert_eq!(result["status"], "matched");
    assert_eq!(result["source_id"], hex(&source_id));
    assert_eq!(result["block_hash"], block["hash"]);
    let rpc = ExchangeArchive::open(&root.join("rpc")).unwrap();
    let retained = rpc.load(&bytes(&result["receipt"])).unwrap();
    assert_eq!(retained.reply, expected_reply);
    assert_eq!(retained.receipt.source_id, source_id);
    assert_eq!(fs::read_dir(root.join("rpc")).unwrap().count(), 1);
    for (path, original) in prior_files {
        assert_eq!(fs::read(path).unwrap(), original);
    }

    let server =
        thread::spawn(move || serve_observation(listener, [(expected_request, expected_reply)]));
    let scan = observe("--record-short-scan", &input);
    assert!(
        scan.status.success(),
        "{}",
        String::from_utf8_lossy(&scan.stderr)
    );
    server.join().unwrap();
    let scan: Value = serde_json::from_slice(&scan.stdout).unwrap();
    assert_eq!(scan["receipt"], result["receipt"]);
    assert_eq!(fs::read_dir(root.join("rpc")).unwrap().count(), 1);
    let archived = retained_files(&root);
    let _capture_read_only = ReadOnlyStores::protect_selected(&root, &["rpc", "captures"]);
    config["policy"]["transport"]["curl"] = json!(root.join("unavailable fixture curl"));
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let digest = result["receipt"].as_str().unwrap();
    let offline = verify_short(&input, digest);
    assert!(
        offline.status.success(),
        "{}",
        String::from_utf8_lossy(&offline.stderr)
    );
    assert!(!String::from_utf8_lossy(&offline.stdout).contains(root.to_str().unwrap()));
    let offline_report: Value = serde_json::from_slice(&offline.stdout).unwrap();
    assert_eq!(
        offline_report,
        json!({
            "schema":"ptlc-nom-short-receipt-check-v1","source_id":hex(&source_id),
            "receipt":digest,"block_hash":block["hash"],
            "membership":{"status":"outside_selected_view","checkpoint":hex(&checkpoint.digest),"momentum":null},
            "journal":{"status":"empty","admission":"unrecorded"},
        })
    );

    config["policy"]["short_scan_transcript"] = scan["transcript"].clone();
    config["directories"]["rpc"] = json!(root.join("unavailable individual receipt archive"));
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let from_scan = verify_short(&input, digest);
    assert!(
        from_scan.status.success(),
        "{}",
        String::from_utf8_lossy(&from_scan.stderr)
    );
    let mut scan_report: Value = serde_json::from_slice(&from_scan.stdout).unwrap();
    assert_eq!(
        scan_report.as_object_mut().unwrap().remove("transcript"),
        Some(scan["transcript"].clone())
    );
    assert_eq!(scan_report, offline_report);
    let wrong_receipt = verify_short(&input, &hex(&[9; 32]));
    assert_eq!(wrong_receipt.status.code(), Some(1));
    assert!(wrong_receipt.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&wrong_receipt.stderr).unwrap()["code"],
        "scan_receipt"
    );

    config["policy"]["require_journal_match"] = json!(true);
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    for (output, code) in [
        (verify_short(&input, digest), "short_journal_mismatch"),
        (observe("--find-short", &input), "journal_match_policy"),
    ] {
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stderr).unwrap()["code"],
            code
        );
    }
    config["policy"]["require_journal_match"] = json!(false);
    config["policy"]["required_checkpoint"] = Value::Null;
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let without_view = verify_short(&input, digest);
    assert!(without_view.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&without_view.stdout).unwrap()["membership"],
        json!({"status":"not_checked"})
    );

    config["policy"]["baseline_checkpoint"] = json!(hex(&extension.digest));
    config["policy"]["required_checkpoint"] = json!(hex(&shortened.digest));
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let reconciled = verify_short(&input, digest);
    assert!(
        reconciled.status.success(),
        "{}",
        String::from_utf8_lossy(&reconciled.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&reconciled.stdout).unwrap()["reconciliation"],
        json!({
            "baseline_checkpoint":hex(&extension.digest), "selected_checkpoint":hex(&shortened.digest),
            "relation":"shorter_prefix", "before":{"status":"outside_selected_view"}, "after":{"status":"outside_selected_view"},
        })
    );
    config["policy"]["baseline_checkpoint"] = json!(hex(&shortened.digest));
    config["policy"]["required_checkpoint"] = json!(hex(&extension.digest));
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let reversed = verify_short(&input, digest);
    assert_eq!(reversed.status.code(), Some(1));
    assert!(reversed.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&reversed.stderr).unwrap()["code"],
        "checkpoint_order"
    );

    config["policy"]["baseline_checkpoint"] = Value::Null;
    config["policy"]["known_hashes"] = json!([hex(&[9; 32])]);
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let wrong_window = verify_short(&input, digest);
    assert_eq!(wrong_window.status.code(), Some(1));
    assert!(wrong_window.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&wrong_window.stderr).unwrap()["code"],
        "scan_transcript"
    );
    config["required_journal_checkpoint"] = json!(hex(&[9; 32]));
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let refused = verify_short(&input, digest);
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&refused.stderr).unwrap()["code"],
        "required_journal_checkpoint"
    );
    config
        .as_object_mut()
        .unwrap()
        .remove("required_journal_checkpoint");
    assert_eq!(retained_files(&root), archived);

    drop(_read_only);
    config["policy"]["known_hashes"] = json!([block["hash"]]);
    config["policy"]["require_journal_match"] = json!(true);
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let inputs =
        cli_config::read::<Value, Option<Value>>(&input, "ptlc-nom-short-observation-v1").unwrap();
    let terms = PreparedTerms::new(&inputs.terms).unwrap();
    let mut journal = RecoveryJournal::open(&inputs.directories.journal, &terms).unwrap();
    let opening = journal.checkpoint().unwrap();
    journal
        .recover_from_rpc(RpcObservation {
            block_json: &serde_json::to_vec(&block).unwrap(),
            capture_digest: retained.receipt.capture_digest,
            block_hash: retained.receipt.block_hash,
            receipt_digest: retained.receipt.digest(),
        })
        .unwrap();
    let reviewed = journal.checkpoint().unwrap();
    assert_ne!(opening, reviewed);
    drop(journal);

    let recorded = retained_files(&root);
    let _review_only = ReadOnlyStores::protect_selected(&root, &["journal", "views"]);
    config["required_journal_checkpoint"] = json!(hex(&opening));
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let confirmed = verify_short(&input, digest);
    assert!(
        confirmed.status.success(),
        "{}",
        String::from_utf8_lossy(&confirmed.stderr)
    );
    let mut report: Value = serde_json::from_slice(&confirmed.stdout).unwrap();
    assert_eq!(
        report["journal"],
        json!({"status":"long_completion_retained","admission":"exact_charge"})
    );
    assert_eq!(
        report["journal_checkpoints"],
        json!({"required":hex(&opening),"reviewed":hex(&reviewed)})
    );

    report.as_object_mut().unwrap().remove("transcript");
    config["policy"]
        .as_object_mut()
        .unwrap()
        .remove("short_scan_transcript");
    config["directories"]["rpc"] = json!(root.join("rpc"));
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let from_exchange = verify_short(&input, digest);
    assert!(
        from_exchange.status.success(),
        "{}",
        String::from_utf8_lossy(&from_exchange.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&from_exchange.stdout).unwrap(),
        report
    );
    assert_eq!(retained_files(&root), recorded);
}

#[test]
fn recovery_command_completes_one_checkpoint_and_then_repeats_without_writing() {
    let root = directory();
    let input = root.join("recovery input.json");
    let (review_config, prior_checkpoint) = configure_archives(&root, ArchiveSetup::Interrupted);
    let config = recovery_config(&review_config, prior_checkpoint);
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let before = retained_files(&root);
    let preview: Value = {
        let _read_only = ReadOnlyStores::protect(&root);
        let output = check_recovery(&input);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stderr.is_empty());
        assert!(!String::from_utf8_lossy(&output.stdout).contains(root.to_str().unwrap()));
        assert_eq!(retained_files(&root), before);
        serde_json::from_slice(&output.stdout).unwrap()
    };
    assert_eq!(preview["schema"], "ptlc-nom-collection-recovery-check-v1");
    assert_eq!(preview["action"], "append_checkpoint");
    assert_eq!(preview["current_head"], hex(&prior_checkpoint));
    let _read_only = ReadOnlyStores::protect_selected(&root, &["journal", "captures", "rpc"]);

    let output = recover(&input);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    assert!(!String::from_utf8_lossy(&output.stdout).contains(root.to_str().unwrap()));
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["schema"], "ptlc-nom-collection-recovery-result-v1");
    assert_eq!(result["capture_manifest"], config["capture_manifest"]);
    assert_eq!(
        result["checkpoint"],
        review_config["policy"]["expected_head"]
    );
    for field in ["capture_manifest", "checkpoint", "snapshot", "tip"] {
        assert_eq!(result[field], preview[field]);
    }
    let snapshot = result["snapshot"].as_str().unwrap();
    assert_eq!(
        hex(&Sha256::digest(
            fs::read(root.join("views").join(format!("{snapshot}.nview"))).unwrap()
        )),
        snapshot
    );

    let after = retained_files(&root);
    assert_eq!(before.len(), after.len());
    let log_path = root.join("views").join("views-v1.log");
    for ((path, original), (checked_path, current)) in before.iter().zip(&after) {
        assert_eq!(path, checked_path);
        if *path == log_path {
            assert_eq!(current.len(), original.len() + 64);
            assert!(current.starts_with(original));
        } else {
            assert_eq!(original, current);
        }
    }
    let again = recover(&input);
    assert!(again.status.success());
    assert_eq!(again.stdout, output.stdout);
    assert_eq!(retained_files(&root), after);
    let checked_again = check_recovery(&input);
    assert!(checked_again.status.success());
    let current: Value = serde_json::from_slice(&checked_again.stdout).unwrap();
    assert_eq!(current["action"], "already_recorded");
    assert_eq!(current["current_head"], result["checkpoint"]);
    assert_eq!(current["checkpoint"], result["checkpoint"]);
    assert_eq!(retained_files(&root), after);

    fs::write(&input, serde_json::to_vec(&review_config).unwrap()).unwrap();
    let reviewed = review(&input);
    assert!(
        reviewed.status.success(),
        "{}",
        String::from_utf8_lossy(&reviewed.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&reviewed.stdout).unwrap()["head"]["digest"],
        result["checkpoint"]
    );
}

#[test]
fn recovery_command_repairs_a_real_short_checkpoint_write_in_a_new_history() {
    let root = directory();
    let sample = root.join("file-limit-sample");
    let limit_setup = "trap '' XFSZ || exit 2\nulimit -f 1 || exit 2\n";
    let measured = Command::new("/bin/sh")
        .arg("-c")
        .arg(format!("{limit_setup}printf '%2048s' '' > \"$1\""))
        .arg("ptlc-limit-probe")
        .arg(&sample)
        .output()
        .unwrap();
    assert!(!measured.status.success());
    let limit = fs::metadata(&sample).unwrap().len() as usize;
    assert!((512..2048).contains(&limit));

    let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
    let source_id = LoopbackHttpSource::source_identifier(endpoint, [12; 32]).unwrap();
    let (review_config, _) = configure_archives(&root, ArchiveSetup::Observe(source_id));
    let signed: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_momentum_view_v1.json")).unwrap();
    let entries = signed_entries(&signed);
    let inputs = cli_config::parse::<Value, cli_config::Hex<32>>(
        &serde_json::to_vec(&review_config).unwrap(),
        "ptlc-nom-resolution-review-v1",
    )
    .unwrap();
    let producers = inputs
        .producer_pins(bytes(&review_config["policy"]["producer_selection"]))
        .unwrap();
    let terms = PreparedTerms::new(&inputs.terms).unwrap();
    let journal = inputs.open_journal(&terms).unwrap();
    let captures = CaptureArchive::open(&inputs.directories.captures).unwrap();
    let rpc = ExchangeArchive::open(&inputs.directories.rpc).unwrap();
    let mut history = ViewHistory::open_pinned(
        &inputs.directories.view_history,
        inputs.anchor,
        producers,
        None,
    )
    .unwrap();
    let log = inputs.directories.view_history.join("views-v1.log");
    let mut count = 1;
    let mut head = history.latest().unwrap().unwrap().0;
    while fs::metadata(&log).unwrap().len() as usize + 64 <= limit {
        count = 3 - count;
        head = history.append(91, &transcript(&entries[..count])).unwrap();
    }
    let baseline = fs::read(&log).unwrap();
    assert!(baseline.len() < limit && limit < baseline.len() + 64);

    count = 3 - count;
    let tip = &entries[count - 1];
    let vector: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_exchange_v1.json")).unwrap();
    let create = &vector["short"]["create"];
    let replies = observation_replies(&entries[..count], inputs.anchor.anchor.height, create);
    let mut source = CollectionReplies {
        source_id,
        rpc: &rpc,
        replies: replies.into(),
    };
    let plan = CollectionPlan {
        expected_tip: MomentumId {
            height: tip["height"].as_u64().unwrap(),
            hash: bytes(&tip["hash"]),
        },
        first_request_id: 91,
        short: Some(LegBlocks {
            create: bytes(&create["hash"]),
            create_receive: None,
            unlock_receive: None,
            recipient_receive: None,
            reclaim: None,
        }),
        long: None,
    };
    let id = [35; 32];
    let mut collection =
        Collection::with_read_only_journal(&journal, &mut history, &rpc, &captures);
    let retained = collection
        .observe_attempt(&mut source, id, plan, &inputs.funding, &inputs.assets)
        .unwrap();
    assert!(source.replies.is_empty());
    drop((history, journal));
    let committed = retained_files(&root);
    let complete = fs::read(&log).unwrap();
    assert_eq!(complete.len(), baseline.len() + 64);
    fs::write(&log, &baseline).unwrap();

    let input = root.join("file-limit-observation.json");
    let mut config = observation_config(&review_config, head.digest, endpoint, tip);
    config["policy"]["collection_attempt"] = json!(hex(&id));
    config["policy"]["transport"]["curl"] = json!("unused-curl");
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let failed = Command::new("/bin/sh")
        .arg("-c")
        .arg(format!("{limit_setup}exec \"$@\""))
        .arg("ptlc-checkpoint-limit")
        .arg(env!("CARGO_BIN_EXE_ptlc-recover"))
        .arg("--finish-attempt")
        .arg(&input)
        .output()
        .unwrap();
    assert_eq!(failed.status.code(), Some(1));
    assert!(failed.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&failed.stderr).unwrap()["code"],
        "checkpoint_write_outcome_unknown"
    );
    let torn = fs::read(&log).unwrap();
    assert_eq!(torn, complete[..limit]);
    for (path, original) in &committed {
        if *path != log {
            assert_eq!(fs::read(path).unwrap(), *original);
        }
    }

    let copied = root.join("file-limit-recovered-views");
    let recovered = Command::new(env!("CARGO_BIN_EXE_ptlc-recover"))
        .arg("--recover-history-copy")
        .arg(&input)
        .arg(&copied)
        .arg(hex(&Sha256::digest(&torn)))
        .arg(hex(&head.digest))
        .output()
        .unwrap();
    assert!(
        recovered.status.success(),
        "{}",
        String::from_utf8_lossy(&recovered.stderr)
    );
    let recovered: Value = serde_json::from_slice(&recovered.stdout).unwrap();
    assert_eq!(recovered["trailing_bytes"], limit - baseline.len());
    assert_eq!(
        recovered["verified_prefix"]["head"]["checkpoint"],
        hex(&head.digest)
    );
    assert_eq!(
        recovered["pending_checkpoint"]["checkpoint"],
        hex(&retained.checkpoint.digest)
    );
    let copied_log = copied.join("views-v1.log");
    assert_eq!(fs::read(&copied_log).unwrap(), baseline);
    config["directories"]["view_history"] = json!(copied);
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let finish = || {
        Command::new(env!("CARGO_BIN_EXE_ptlc-recover"))
            .arg("--finish-attempt")
            .arg(&input)
            .output()
            .unwrap()
    };
    let finished = finish();
    assert!(
        finished.status.success(),
        "{}",
        String::from_utf8_lossy(&finished.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&finished.stdout).unwrap()["action"],
        "appended_checkpoint"
    );
    let repeated = finish();
    assert!(repeated.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&repeated.stdout).unwrap()["action"],
        "already_recorded"
    );
    assert_eq!(fs::read(copied_log).unwrap(), complete);
    assert_eq!(fs::read(log).unwrap(), torn);
}

#[test]
fn recovery_command_refuses_unmatched_selections_without_changing_archives() {
    let root = directory();
    let input = root.join("recovery input.json");
    let (review_config, prior_checkpoint) = configure_archives(&root, ArchiveSetup::Interrupted);
    let config = recovery_config(&review_config, prior_checkpoint);
    let before = retained_files(&root);
    for (field, code) in [
        ("producer_selection", "producer_selection"),
        ("required_checkpoint", "required_checkpoint"),
        ("snapshot", "snapshot_selection"),
    ] {
        let mut altered = config.clone();
        altered["policy"][field] = json!("09".repeat(32));
        fs::write(&input, serde_json::to_vec(&altered).unwrap()).unwrap();
        for run in [check_recovery as fn(&Path) -> Output, recover] {
            let output = run(&input);
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stdout.is_empty());
            assert_eq!(
                serde_json::from_slice::<Value>(&output.stderr).unwrap(),
                json!({"schema":"ptlc-nom-collection-recovery-error-v1", "code":code})
            );
            assert_eq!(retained_files(&root), before);
        }
    }
}

#[test]
fn recovery_check_replays_account_receipts_before_reporting_a_checkpoint() {
    let root = directory();
    let input = root.join("recovery input.json");
    let (review_config, prior_checkpoint) = configure_archives(&root, ArchiveSetup::Interrupted);
    let config = recovery_config(&review_config, prior_checkpoint);
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let mut exchanges = fs::read_dir(root.join("rpc")).unwrap();
    let exchange = exchanges.next().unwrap().unwrap().path();
    assert!(exchanges.next().is_none());
    let mut damaged = fs::read(&exchange).unwrap();
    damaged[0] ^= 1;
    fs::write(exchange, damaged).unwrap();
    let before = retained_files(&root);

    for run in [check_recovery as fn(&Path) -> Output, recover] {
        let output = run(&input);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let error: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(
            error,
            json!({"schema":"ptlc-nom-collection-recovery-error-v1","code":"rpc_archive"})
        );
        assert_eq!(retained_files(&root), before);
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
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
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
fn same_source_capture_comparison_replays_each_checkpoint_without_advancing_custody() {
    let root = directory();
    let input = root.join("capture comparison.json");
    let (mut config, _) = configure_archives(&root, ArchiveSetup::Review);
    let mut head_review = config.clone();
    let original_manifest = config["capture_manifest"].as_str().unwrap();
    let raw = fs::read(
        root.join("captures")
            .join(format!("{original_manifest}.nswap")),
    )
    .unwrap();
    let fields = raw
        .strip_prefix(b"PTLC-NOM-RESOLUTION-RPC-CAPTURES-v2\0")
        .unwrap();
    let mut legacy = Vec::from(&b"PTLC-NOM-RESOLUTION-RPC-CAPTURES-v1\0"[..]);
    legacy.extend_from_slice(&fields[..64]);
    legacy.extend_from_slice(&fields[96..]);
    let old_candidate_manifest = hex(&Sha256::digest(&legacy));
    let old_manifest_path = root
        .join("captures")
        .join(format!("{old_candidate_manifest}.nswap"));
    fs::write(&old_manifest_path, &legacy).unwrap();
    fs::set_permissions(&old_manifest_path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let inputs = cli_config::read::<Value, Value>(&input, "ptlc-nom-resolution-review-v1").unwrap();
    let terms = PreparedTerms::new(&inputs.terms).unwrap();
    let vector: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_exchange_v1.json")).unwrap();
    let signed: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_momentum_view_v1.json")).unwrap();
    let entries = signed_entries(&signed);
    let short_wire = STANDARD
        .decode(vector["short"]["unlock_original"].as_str().unwrap())
        .unwrap();
    let long_wire = STANDARD
        .decode(vector["long"]["unlock_original"].as_str().unwrap())
        .unwrap();
    let mut journal = RecoveryJournal::open(&inputs.directories.journal, &terms).unwrap();
    let old_journal = journal.checkpoint().unwrap();
    journal
        .recover(ShortObservation {
            selection: unlock_selection(&vector["short"], &short_wire),
            receipt_digest: [8; 32],
        })
        .unwrap();
    let before_long_original = journal.checkpoint().unwrap();
    let producers = inputs.computed_producer_pins().unwrap();
    let mut history = ViewHistory::open_pinned(
        &inputs.directories.view_history,
        inputs.anchor,
        producers,
        None,
    )
    .unwrap();
    let rpc = ExchangeArchive::open(&inputs.directories.rpc).unwrap();
    let captures = CaptureArchive::open(&inputs.directories.captures).unwrap();
    let leg_evidence = |leg: &str, id| {
        let body = &vector[leg]["create"];
        let request = serde_json::to_vec(
            &json!({"jsonrpc":"2.0","id":id,"method":"ledger.getAccountBlockByHash",
            "params":[body["hash"]]}),
        )
        .unwrap();
        let reply = reply(id, body.clone());
        let receipt = Receipt {
            source_id: inputs.anchor.source_id,
            block_hash: bytes(&body["hash"]),
            request_digest: Sha256::digest(&request).into(),
            reply_digest: Sha256::digest(&reply).into(),
            capture_digest: Sha256::digest(serde_json::to_vec(body).unwrap()).into(),
        };
        rpc.retain(&receipt, &request, &reply).unwrap();
        ResolutionRpcLegEvidence {
            unlock: RpcLegEvidence {
                create: receipt.digest(),
                create_receive: None,
                unlock_receive: None,
                recipient_receive: None,
            },
            reclaim: None,
        }
    };
    let mut intermediate = transcript(&entries);
    intermediate.frontier_before.push(b'\n');
    let intermediate = history.append(91, &intermediate).unwrap();
    let previous_head = history.append(91, &transcript(&entries)).unwrap();
    let short_evidence = leg_evidence("short", 97);
    let long_evidence = leg_evidence("long", 98);
    let expected_rpc = [short_evidence.unlock.create, long_evidence.unlock.create];
    let older_without_rejection = captures
        .retain_resolution_at(
            &rpc,
            &journal,
            &history,
            &intermediate.digest,
            &inputs.funding,
            &inputs.assets,
            ResolutionRpcEvidence {
                short: Some(leg_evidence("short", 97)),
                long: None,
            },
        )
        .unwrap();
    let before_long_capture = captures
        .retain_resolution_at(
            &rpc,
            &journal,
            &history,
            &previous_head.digest,
            &inputs.funding,
            &inputs.assets,
            ResolutionRpcEvidence {
                short: Some(short_evidence),
                long: Some(long_evidence),
            },
        )
        .unwrap();
    journal
        .retain_long(unlock_selection(&vector["long"], &long_wire))
        .unwrap();
    let current_head = history.append(91, &transcript(&entries[..1])).unwrap();
    let current_before_handoff = captures
        .retain_resolution_at(
            &rpc,
            &journal,
            &history,
            &current_head.digest,
            &inputs.funding,
            &inputs.assets,
            ResolutionRpcEvidence {
                short: None,
                long: Some(leg_evidence("long", 98)),
            },
        )
        .unwrap();
    journal.prepare_handoff().unwrap();
    let journal_checkpoint = journal.checkpoint().unwrap();
    let previous = captures
        .retain_resolution_at(
            &rpc,
            &journal,
            &history,
            &previous_head.digest,
            &inputs.funding,
            &inputs.assets,
            ResolutionRpcEvidence {
                short: Some(leg_evidence("short", 97)),
                long: None,
            },
        )
        .unwrap();
    let current = captures
        .retain_resolution_at(
            &rpc,
            &journal,
            &history,
            &current_head.digest,
            &inputs.funding,
            &inputs.assets,
            ResolutionRpcEvidence {
                short: None,
                long: Some(leg_evidence("long", 98)),
            },
        )
        .unwrap();
    drop(history);
    drop(journal);

    config["schema"] = json!("ptlc-nom-capture-comparison-v1");
    config["policy"] = json!({"producer_selection":config["policy"]["producer_selection"],"expected_head":hex(&current_head.digest)});
    config["capture_manifest"] =
        json!({"previous":hex(&previous.digest),"current":hex(&current.digest)});
    config["required_journal_checkpoint"] = json!(hex(&journal_checkpoint));
    let retained = retained_files(&root);
    let _read_only = ReadOnlyStores::protect(&root);
    let compare = |settings: &Value| {
        fs::write(&input, serde_json::to_vec(settings).unwrap()).unwrap();
        Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
            .arg("--compare-captures")
            .arg(&input)
            .output()
            .unwrap()
    };
    let output = compare(&config);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema"], "ptlc-nom-capture-comparison-report-v1");
    assert_eq!(report["current_relation_to_previous"], "shorter_prefix");
    assert_eq!(report["common_tip"], report["current"]["tip"]);
    assert_eq!(report["previous"]["checkpoint"], hex(&previous_head.digest));
    assert_eq!(report["current"]["checkpoint"], hex(&current_head.digest));
    assert_eq!(report["previous"]["snapshot"], hex(&previous_head.snapshot));
    assert_eq!(report["current"]["snapshot"], hex(&current_head.snapshot));
    assert_eq!(report["previous"]["short"]["resolution"], "unresolved");
    assert!(report["previous"]["long"].is_null());
    assert!(report["current"]["short"].is_null());
    assert_eq!(report["current"]["long"]["resolution"], "unresolved");
    assert_eq!(report["journal_checkpoint"], hex(&journal_checkpoint));
    assert_eq!(report["journal_phase"], "handoff_outcome_unknown");
    assert_eq!(
        report["previous_journal"],
        json!({"checkpoint":hex(&journal_checkpoint),
        "phase":"handoff_outcome_unknown","selection":"manifest_checkpoint"})
    );
    assert_eq!(
        report["current"]["capture_journal_checkpoint"],
        hex(&journal_checkpoint)
    );
    assert!(report.get("short_admission").is_none());
    assert!(report.get("credit_evidence").is_none());
    assert!(
        report
            .get("previous_receive_placement_in_current")
            .is_none()
    );
    assert!(report.get("handoff_timing").is_none());
    assert_eq!(report["canonicality"], "not_established");
    assert_eq!(report["finality"], "not_established");
    assert_eq!(report["action_permission"], "none");
    assert!(!String::from_utf8_lossy(&output.stdout).contains(root.to_str().unwrap()));
    let refuse = |settings: &Value, code| {
        let output = compare(settings);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stderr).unwrap(),
            json!({"schema":"ptlc-nom-capture-comparison-error-v1","code":code})
        );
    };
    let mut changed = config.clone();
    changed["policy"]["recorded_handoff"] = json!({
        "reviewed_checkpoint":hex(&before_long_original), "review_receipt_digest":hex(&[8; 32]),
        "original_digest":hex(&[9; 32]), "block_hash":vector["long"]["unlock_hash"],
    });
    refuse(&changed, "handoff_selection_unavailable");
    changed = config.clone();
    changed["policy"]["expected_head"] = json!(hex(&previous_head.digest));
    refuse(&changed, "head_mismatch");
    changed = config.clone();
    changed["capture_manifest"]["current"] = json!(hex(&previous.digest));
    refuse(&changed, "capture_checkpoint");
    changed["capture_manifest"]["current"] = json!(hex(&current_before_handoff.digest));
    refuse(&changed, "capture_journal_checkpoint");
    changed = config.clone();
    changed["capture_manifest"]["previous"] = json!(old_candidate_manifest);
    refuse(&changed, "candidate_selection");
    changed["policy"]["previous_journal_checkpoint"] = json!(hex(&[9; 32]));
    refuse(&changed, "previous_journal_checkpoint");
    changed["policy"]["previous_journal_checkpoint"] = json!(hex(&old_journal));
    changed["policy"]["include_short_admission"] = json!(true);
    let historical = compare(&changed);
    assert!(
        historical.status.success(),
        "{}",
        String::from_utf8_lossy(&historical.stderr)
    );
    let report: Value = serde_json::from_slice(&historical.stdout).unwrap();
    assert_eq!(
        report["previous"]["capture_manifest"],
        old_candidate_manifest
    );
    assert!(
        report["previous"]
            .get("capture_journal_checkpoint")
            .is_none()
    );
    assert_eq!(
        report["previous_journal"],
        json!({"checkpoint":hex(&old_journal),"phase":"empty","selection":"caller_selected_prefix"})
    );
    assert_eq!(report["journal_phase"], "handoff_outcome_unknown");
    assert_eq!(report["short_admission"]["status"], "retained");
    assert_eq!(
        report["short_admission"]["recorded_receipt_digest"],
        hex(&[8; 32])
    );
    assert_eq!(
        report["short_admission"]["block_hash"],
        vector["short"]["unlock_hash"]
    );
    assert_eq!(report["short_admission"]["previously_admitted"], false);
    assert_eq!(
        report["short_admission"]["previous_placement"]["status"],
        "outside_selected_view"
    );
    assert_eq!(
        report["short_admission"]["current_placement"]["status"],
        "outside_selected_view"
    );

    changed = config.clone();
    changed["capture_manifest"]["previous"] = json!(hex(&before_long_capture.digest));
    changed["policy"]["include_short_admission"] = json!(true);
    changed["policy"]["include_credit_evidence"] = json!(true);
    let automatic = compare(&changed);
    assert!(
        automatic.status.success(),
        "{}",
        String::from_utf8_lossy(&automatic.stderr)
    );
    changed["policy"]["previous_journal_checkpoint"] = json!(hex(&old_journal));
    refuse(&changed, "capture_journal_checkpoint");
    changed["policy"]["previous_journal_checkpoint"] = json!(hex(&[9; 32]));
    refuse(&changed, "capture_journal_checkpoint");
    changed["policy"]["previous_journal_checkpoint"] = json!(hex(&before_long_original));
    let historical = compare(&changed);
    assert!(
        historical.status.success(),
        "{}",
        String::from_utf8_lossy(&historical.stderr)
    );
    assert_eq!(historical.stdout, automatic.stdout);
    let report: Value = serde_json::from_slice(&historical.stdout).unwrap();
    assert_eq!(
        report["previous"]["capture_manifest"],
        hex(&before_long_capture.digest)
    );
    assert_eq!(report["previous"]["checkpoint"], hex(&previous_head.digest));
    assert_eq!(
        report["previous_journal"],
        json!({"checkpoint":hex(&before_long_original),
        "phase":"long_completion_retained","selection":"manifest_checkpoint"})
    );
    assert_eq!(report["journal_checkpoint"], hex(&journal_checkpoint));
    assert_eq!(report["journal_phase"], "handoff_outcome_unknown");
    assert_eq!(report["current"]["capture_manifest"], hex(&current.digest));
    assert_eq!(report["action_permission"], "none");
    assert_eq!(report["short_admission"]["kind"], "original");
    assert_eq!(report["short_admission"]["previously_admitted"], true);
    assert_eq!(report["short_admission"]["action_permission"], "none");
    assert_eq!(
        report["credit_evidence"],
        json!({
            "previous":{"short":null,"long":null},"current":{"short":null,"long":null},"action_permission":"none",
        })
    );
    assert!(
        report
            .get("previous_receive_placement_in_current")
            .is_none()
    );
    changed["policy"]["include_prior_receive_placement"] = json!(true);
    let with_placement = compare(&changed);
    assert!(
        with_placement.status.success(),
        "{}",
        String::from_utf8_lossy(&with_placement.stderr)
    );
    let with_placement: Value = serde_json::from_slice(&with_placement.stdout).unwrap();
    assert_eq!(
        with_placement["previous_receive_placement_in_current"],
        json!({"short":null, "long":null, "action_permission":"none"})
    );
    let mut old_report = with_placement.clone();
    old_report
        .as_object_mut()
        .unwrap()
        .remove("previous_receive_placement_in_current");
    assert_eq!(old_report, report);

    changed["policy"]["handoff_timing"] = json!({
        "reference_time":704,"maximum_age_seconds":2,"long_confirmation_seconds":5,
    });
    let output = compare(&changed);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let timed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        timed["handoff_timing"],
        json!({
            "reference_time":704,"maximum_age_seconds":2,"long_confirmation_seconds":5,
            "previous":{"tip_timestamp":702,"age_seconds":2,"freshness":"within_age_bound",
                "assessment":{"timing_check":{"status":"missing","reason":"verified_short_send_unobserved"},
                    "observed_short_send":null}},
            "current":{"tip_timestamp":701,"age_seconds":3,"freshness":"stale_tip","assessment":null},
            "action_permission":"none",
        })
    );
    let mut untimed = timed.clone();
    untimed.as_object_mut().unwrap().remove("handoff_timing");
    assert_eq!(untimed, with_placement);
    let mut with_depth = changed.clone();
    with_depth["policy"]["minimum_short_send_successors"] = json!(0);
    let output = compare(&with_depth);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let depth_report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let mut without_depth = depth_report.clone();
    for side in ["previous", "current"] {
        assert_eq!(
            depth_report["handoff_timing"][side]["short_confirmation_depth"],
            json!({
                "minimum_successors":0, "observation":{"status":"unobserved"}, "action_permission":"none",
            })
        );
        without_depth["handoff_timing"][side]
            .as_object_mut()
            .unwrap()
            .remove("short_confirmation_depth");
    }
    assert_eq!(without_depth, timed);
    let mut different_budget = with_depth.clone();
    different_budget["policy"]["handoff_timing"]["long_confirmation_seconds"] = json!(6);
    let mut different_depth = with_depth.clone();
    different_depth["policy"]["minimum_short_send_successors"] = json!(1);
    check_capture_comparison_receipt(
        &root,
        &with_depth,
        &depth_report,
        &[different_budget, different_depth, changed.clone()],
        [
            previous_head.snapshot,
            current_head.snapshot,
            intermediate.snapshot,
        ],
        expected_rpc,
    );
    with_depth["policy"]
        .as_object_mut()
        .unwrap()
        .remove("handoff_timing");
    refuse(&with_depth, "handoff_timing_required");
    let mut retained_rejection = changed.clone();
    retained_rejection["policy"]["retained_short_rejection"] =
        json!(hex(&older_without_rejection.digest));
    refuse(&retained_rejection, "retained_short_rejection");
    retained_rejection["policy"]["retained_short_rejection"] =
        json!(hex(&before_long_capture.digest));
    refuse(&retained_rejection, "archive_review");
    retained_rejection["policy"]["retained_short_rejection"] = json!(old_candidate_manifest);
    refuse(&retained_rejection, "retained_short_rejection");
    retained_rejection["policy"]
        .as_object_mut()
        .unwrap()
        .remove("handoff_timing");
    refuse(&retained_rejection, "retained_short_rejection");
    changed["policy"]["handoff_timing"]["reference_time"] = json!(701);
    refuse(&changed, "future_tip");
    changed["policy"]["handoff_timing"]["reference_time"] = json!(704);
    changed["policy"]["handoff_timing"]["long_confirmation_seconds"] = json!(0);
    refuse(&changed, "config_format");

    changed = config.clone();
    changed["required_journal_checkpoint"] = json!(hex(&old_journal));
    refuse(&changed, "journal_tail_mismatch");
    changed
        .as_object_mut()
        .unwrap()
        .remove("required_journal_checkpoint");
    refuse(&changed, "required_journal_checkpoint");

    head_review["capture_manifest"] = json!(hex(&current.digest));
    head_review["required_journal_checkpoint"] = json!(hex(&journal_checkpoint));
    head_review["policy"]["expected_head"] = json!(hex(&current_head.digest));
    head_review["policy"]["reference_time"] = json!(704);
    head_review["policy"]["maximum_age_seconds"] = json!(10);
    let write_head =
        |settings: &Value| fs::write(&input, serde_json::to_vec(settings).unwrap()).unwrap();
    write_head(&head_review);
    let receipt = make_receipt(&input);
    assert!(
        receipt.status.success(),
        "{}",
        String::from_utf8_lossy(&receipt.stderr)
    );
    head_review["policy"]["retained_short_rejection"] = json!(hex(&older_without_rejection.digest));
    write_head(&head_review);
    assert_error(review(&input), "long_confirmation_budget_required");
    head_review["policy"]["long_confirmation_after_short_seconds"] = json!(5);
    write_head(&head_review);
    assert_error(review(&input), "retained_short_rejection");
    assert_error(make_receipt(&input), "retained_short_rejection");
    head_review["policy"]["retained_short_rejection"] = json!(hex(&current.digest));
    write_head(&head_review);
    assert_error(review(&input), "archive_review");
    head_review["policy"]["retained_short_rejection"] = json!(old_candidate_manifest);
    write_head(&head_review);
    assert_error(review(&input), "retained_short_rejection");
    assert_eq!(retained_files(&root), retained);
}

#[test]
fn same_source_comparison_binds_the_exact_recorded_handoff_across_a_rollback() {
    let root = directory();
    let input = root.join("capture comparison.json");
    let receipt = root.join("saved handoff receipt.json");
    let pins = root.join("independent pins.json");
    let (mut config, preflight_pins, original) =
        configure_handoff_review(&root, &input, &receipt, &pins);
    let inputs =
        cli_config::read::<Value, cli_config::Hex<32>>(&input, "ptlc-nom-resolution-review-v1")
            .unwrap();
    let terms = PreparedTerms::new(&inputs.terms).unwrap();
    let archives = CaptureArchive::open(&inputs.directories.captures).unwrap();
    let (_, receipts) = archives
        .resolution_files(
            &inputs.open_journal(&terms).unwrap(),
            &inputs.capture_manifest.0,
        )
        .unwrap();
    let [short_create] = receipts.as_slice() else {
        panic!("expected the earlier short Create receipt");
    };
    let source_path = inputs
        .directories
        .captures
        .join(format!("{}.nswap", hex(&inputs.capture_manifest.0)));
    let source_bytes = fs::read(source_path).unwrap();
    let source_fields = source_bytes
        .strip_prefix(b"PTLC-NOM-RESOLUTION-RPC-CAPTURES-v2\0")
        .unwrap();
    let source_head: [u8; 32] = source_fields[32..64].try_into().unwrap();
    let selection = ptlc_swap_engine::HandoffSelection {
        reviewed_checkpoint: original.checkpoint,
        original_digest: original.original_digest,
        block_hash: original.block_hash,
        review_receipt_digest: bytes(&preflight_pins["receipt_digest"]),
    };
    let mut journal = RecoveryJournal::open(&inputs.directories.journal, &terms).unwrap();
    let earlier_head = bytes(&config["policy"]["expected_head"]);
    let producers = inputs.computed_producer_pins().unwrap();
    let mut history = ViewHistory::open_pinned(
        &inputs.directories.view_history,
        inputs.anchor,
        producers,
        Some(earlier_head),
    )
    .unwrap();
    let rpc = ExchangeArchive::open(&inputs.directories.rpc).unwrap();
    let evidence = || ResolutionRpcEvidence {
        short: Some(ResolutionRpcLegEvidence {
            unlock: RpcLegEvidence {
                create: *short_create,
                create_receive: None,
                unlock_receive: None,
                recipient_receive: None,
            },
            reclaim: None,
        }),
        long: None,
    };
    let previous = archives
        .retain_resolution_at(
            &rpc,
            &journal,
            &history,
            &earlier_head,
            &inputs.funding,
            &inputs.assets,
            evidence(),
        )
        .unwrap();
    journal.prepare_selected_handoff(selection).unwrap();
    let tail = journal.checkpoint().unwrap();
    let source = archives
        .retain_resolution_at(
            &rpc,
            &journal,
            &history,
            &source_head,
            &inputs.funding,
            &inputs.assets,
            evidence(),
        )
        .unwrap();
    let signed: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_momentum_view_v1.json")).unwrap();
    let head = history
        .append(91, &transcript(&signed_entries(&signed)[..1]))
        .unwrap();
    let current = archives
        .retain_resolution_at(
            &rpc,
            &journal,
            &history,
            &head.digest,
            &inputs.funding,
            &inputs.assets,
            evidence(),
        )
        .unwrap();
    drop((journal, history));

    let current_path = inputs
        .directories
        .captures
        .join(format!("{}.nswap", hex(&current.digest)));
    let raw = fs::read(current_path).unwrap();
    let payload = raw
        .strip_prefix(b"PTLC-NOM-RESOLUTION-RPC-CAPTURES-v2\0")
        .unwrap();
    let mut legacy = Vec::from(&b"PTLC-NOM-RESOLUTION-RPC-CAPTURES-v1\0"[..]);
    legacy.extend_from_slice(&payload[..64]);
    legacy.extend_from_slice(&payload[96..]);
    let legacy_digest = hex(&Sha256::digest(&legacy));
    let legacy_path = inputs
        .directories
        .captures
        .join(format!("{legacy_digest}.nswap"));
    fs::write(&legacy_path, legacy).unwrap();
    fs::set_permissions(&legacy_path, fs::Permissions::from_mode(0o600)).unwrap();

    config["schema"] = json!("ptlc-nom-capture-comparison-v1");
    config["capture_manifest"] =
        json!({"previous":hex(&previous.digest), "current":hex(&current.digest)});
    config["required_journal_checkpoint"] = json!(hex(&tail));
    let pins = json!({
        "reviewed_checkpoint":hex(&selection.reviewed_checkpoint), "original_digest":hex(&selection.original_digest),
        "block_hash":hex(&selection.block_hash), "review_receipt_digest":hex(&selection.review_receipt_digest),
    });
    config["policy"] = json!({"expected_head":hex(&head.digest),
        "producer_selection":preflight_pins["producer_selection"], "recorded_handoff":pins});
    let archived = retained_files(&root);
    let _read_only = ReadOnlyStores::protect(&root);
    let command = |flag, config: &Value| {
        fs::write(&input, serde_json::to_vec(config).unwrap()).unwrap();
        Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
            .arg(flag)
            .arg(&input)
            .output()
            .unwrap()
    };
    let output = command("--compare-captures", &config);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["current_relation_to_previous"], "shorter_prefix");
    assert_eq!(report["journal_phase"], "handoff_outcome_unknown");
    let missing = json!({"send":{"status":"outside_selected_view"},
        "contract_receive":{"status":"not_established"}, "recipient_credit":{"status":"not_established"}});
    assert_eq!(
        report["recorded_handoff"],
        json!({
            "scope":"selected_momentum_windows", "selection":pins, "previous":missing, "current":missing,
            "previous_send_confirmation_retained":null, "previous_contract_receive_in_current":null,
            "previous_payout_in_current":null, "previous_signed_credit_in_current":null,
            "account_pool_frontier":"not_established", "transport_outcome":"not_established",
            "finality":"not_established", "action_permission":"none",
        })
    );
    let issued = command("--capture-comparison-receipt", &config);
    assert!(
        issued.status.success(),
        "{}",
        String::from_utf8_lossy(&issued.stderr)
    );
    let receipt: Value = serde_json::from_slice(&issued.stdout).unwrap();
    assert_eq!(receipt["payload"]["report"], report);
    let saved = root.join("comparison receipt.json");
    fs::write(&saved, &issued.stdout).unwrap();
    let verify = || {
        Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
            .arg("--verify-capture-comparison-receipt")
            .arg(&input)
            .arg(&saved)
            .output()
            .unwrap()
    };
    assert!(verify().status.success());
    let mut disabled = config.clone();
    disabled["policy"]["reconcile_retained_handoff_outcome"] = json!(false);
    assert_eq!(
        command("--capture-comparison-receipt", &disabled).stdout,
        issued.stdout
    );
    assert!(verify().status.success());
    let expect_error = |output: Output, schema, code| {
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stderr).unwrap(),
            json!({"schema":schema, "code":code})
        );
    };
    let mut unpinned = config.clone();
    unpinned["policy"]
        .as_object_mut()
        .unwrap()
        .remove("recorded_handoff");
    let plain = command("--compare-captures", &unpinned);
    assert!(plain.status.success());
    let mut expected = report;
    expected.as_object_mut().unwrap().remove("recorded_handoff");
    assert_eq!(
        serde_json::from_slice::<Value>(&plain.stdout).unwrap(),
        expected
    );
    expect_error(
        verify(),
        "ptlc-nom-capture-comparison-receipt-error-v1",
        "receipt_mismatch",
    );
    for name in [
        "reviewed_checkpoint",
        "original_digest",
        "block_hash",
        "review_receipt_digest",
    ] {
        let mut changed = config.clone();
        changed["policy"]["recorded_handoff"][name] = json!(hex(&[90; 32]));
        expect_error(
            command("--compare-captures", &changed),
            "ptlc-nom-capture-comparison-error-v1",
            "handoff_selection_mismatch",
        );
    }
    let mut retained = config.clone();
    retained["policy"]["reconcile_retained_handoff_outcome"] = json!(true);
    expect_error(
        command("--compare-captures", &retained),
        "ptlc-nom-capture-comparison-error-v1",
        "retained_handoff_outcome_required",
    );
    retained["policy"]["retained_handoff_outcome"] = json!(hex(&source.digest));
    expect_error(
        command("--compare-captures", &retained),
        "ptlc-nom-capture-comparison-error-v1",
        "retained_handoff_outcome",
    );
    expect_error(
        command("--capture-comparison-receipt", &retained),
        "ptlc-nom-capture-comparison-receipt-error-v1",
        "retained_handoff_outcome",
    );
    retained["policy"]["retained_handoff_outcome"] = json!(hex(&current.digest));
    expect_error(
        command("--compare-captures", &retained),
        "ptlc-nom-capture-comparison-error-v1",
        "retained_handoff_outcome_order",
    );
    retained["policy"]
        .as_object_mut()
        .unwrap()
        .remove("recorded_handoff");
    expect_error(
        command("--compare-captures", &retained),
        "ptlc-nom-capture-comparison-error-v1",
        "recorded_handoff_required",
    );
    config["capture_manifest"]["current"] = json!(legacy_digest);
    expect_error(
        command("--compare-captures", &config),
        "ptlc-nom-capture-comparison-error-v1",
        "current_capture_journal_checkpoint_required",
    );
    assert_eq!(retained_files(&root), archived);
}

fn check_capture_comparison_receipt(
    root: &Path,
    config: &Value,
    expected_report: &Value,
    alternates: &[Value],
    snapshots: [[u8; 32]; 3],
    rpc: [[u8; 32]; 2],
) {
    let input = root.join("receipt comparison input.json");
    let other_input = root.join("alternate receipt comparison input.json");
    let receipt_path = root.join("capture comparison receipt.json");
    let tool = env!("CARGO_BIN_EXE_ptlc-review");
    fs::write(&input, serde_json::to_vec(config).unwrap()).unwrap();
    let issue = Command::new(tool)
        .arg("--capture-comparison-receipt")
        .arg(&input)
        .output()
        .unwrap();
    assert!(
        issue.status.success(),
        "{}",
        String::from_utf8_lossy(&issue.stderr)
    );
    let receipt: Value = serde_json::from_slice(&issue.stdout).unwrap();
    assert_eq!(receipt["schema"], "ptlc-nom-capture-comparison-receipt-v1");
    assert_eq!(&receipt["payload"]["report"], expected_report);
    assert!(!String::from_utf8_lossy(&issue.stdout).contains(root.to_str().unwrap()));
    let digest = |payload: &Value| {
        let mut hash = Sha256::new();
        hash.update(b"Zenon/PTLC/NoM/capture-comparison-receipt/v1\0");
        hash.update(serde_json::to_vec(payload).unwrap());
        hex(&hash.finalize())
    };
    assert_eq!(receipt["digest"], digest(&receipt["payload"]));
    fs::write(&receipt_path, &issue.stdout).unwrap();
    let check = |input: &Path| {
        Command::new(tool)
            .arg("--verify-capture-comparison-receipt")
            .arg(input)
            .arg(&receipt_path)
            .output()
            .unwrap()
    };
    let mut respelled = config.clone();
    for value in respelled["directories"]
        .as_object_mut()
        .unwrap()
        .values_mut()
    {
        let name = Path::new(value.as_str().unwrap()).file_name().unwrap();
        *value = json!(root.join(".").join(name));
    }
    fs::write(&other_input, serde_json::to_vec_pretty(&respelled).unwrap()).unwrap();
    let verified = check(&other_input);
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&verified.stdout).unwrap(),
        json!({
            "schema":"ptlc-nom-capture-comparison-receipt-check-v1","receipt_digest":receipt["digest"],"verified":true,
        })
    );
    check_capture_comparison_inventory(root, &other_input, &receipt, snapshots, rpc);
    let refuse = |input: &Path, code| {
        let output = check(input);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stderr).unwrap(),
            json!({"schema":"ptlc-nom-capture-comparison-receipt-error-v1","code":code})
        );
    };
    for alternate in alternates {
        fs::write(&other_input, serde_json::to_vec(alternate).unwrap()).unwrap();
        refuse(&other_input, "receipt_mismatch");
    }
    let mut missing_rpc = config.clone();
    let empty_rpc = root.join("empty receipt RPC archive");
    private_directory(&empty_rpc);
    missing_rpc["directories"]["rpc"] = json!(empty_rpc);
    fs::write(&other_input, serde_json::to_vec(&missing_rpc).unwrap()).unwrap();
    refuse(&other_input, "rpc_archive");
    let incomplete = Command::new(tool)
        .arg("--capture-comparison-inventory")
        .arg(&other_input)
        .output()
        .unwrap();
    assert_eq!(incomplete.status.code(), Some(1));
    assert!(incomplete.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&incomplete.stderr).unwrap(),
        json!({"schema":"ptlc-nom-capture-comparison-inventory-error-v1","code":"rpc_archive"})
    );
    let mut changed = receipt;
    changed["payload"]["report"]["journal_phase"] = json!("empty");
    changed["digest"] = json!(digest(&changed["payload"]));
    fs::write(&receipt_path, format!("{changed}\n")).unwrap();
    refuse(&input, "receipt_mismatch");
    fs::write(&receipt_path, vec![b'x'; 16 * 1024 + 1]).unwrap();
    refuse(&other_input, "receipt_size");
}

fn check_capture_comparison_inventory(
    root: &Path,
    input: &Path,
    receipt: &Value,
    mut snapshots: [[u8; 32]; 3],
    mut rpc: [[u8; 32]; 2],
) {
    let output = Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
        .arg("--capture-comparison-inventory")
        .arg(input)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    assert!(!String::from_utf8_lossy(&output.stdout).contains(root.to_str().unwrap()));
    let fingerprint = |path: PathBuf| {
        let raw = fs::read(path).unwrap();
        json!({"sha256":hex(&Sha256::digest(&raw)),"bytes":raw.len()})
    };
    let report = &receipt["payload"]["report"];
    let selected_manifest = |side: &str| {
        let digest = report[side]["capture_manifest"].as_str().unwrap();
        fingerprint(root.join("captures").join(format!("{digest}.nswap")))
    };
    snapshots.sort_unstable();
    rpc.sort_unstable();
    let expected_snapshots: Vec<_> = snapshots
        .iter()
        .map(|digest| fingerprint(root.join("views").join(format!("{}.nview", hex(digest)))))
        .collect();
    let expected_rpc: Vec<_> = rpc
        .iter()
        .map(|digest| {
            json!({
                "receipt_digest":hex(digest),
                "file":fingerprint(root.join("rpc").join(format!("{}.nrpc", hex(digest)))),
            })
        })
        .collect();
    assert_eq!(
        fs::read_dir(root.join("rpc")).unwrap().count(),
        rpc.len() + 1
    );
    let inventory: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        inventory,
        json!({
            "schema":"ptlc-nom-capture-comparison-inventory-v1",
            "comparison_receipt_digest":receipt["digest"],
            "journal":{"checkpoint":report["journal_checkpoint"],"file":fingerprint(root.join("journal/nom-recovery-v1.log"))},
            "view_history":{
                "head":report["current"]["checkpoint"],
                "log":fingerprint(root.join("views/views-v1.log")),
                "snapshots":expected_snapshots,
            },
            "capture_manifests":{"previous":selected_manifest("previous"),"current":selected_manifest("current")},
            "rpc_exchanges":expected_rpc,
            "action_permission":"none",
        })
    );

    let replay = root.join("portable inventory replay");
    private_directory(&replay);
    let mut config: Value = serde_json::from_slice(&fs::read(input).unwrap()).unwrap();
    for (key, store) in [
        ("journal", "journal"),
        ("view_history", "views"),
        ("captures", "captures"),
        ("rpc", "rpc"),
    ] {
        private_directory(&replay.join(store));
        config["directories"][key] = json!(replay.join(store));
    }
    // Copy only the listed synthetic files into a fresh, bounded replay fixture.
    let mut copied = 0;
    let mut copy = |store: &str, name: &str, expected: &Value| {
        let size = expected["bytes"].as_u64().unwrap();
        copied += size;
        assert!(copied <= 1024 * 1024);
        let relative = Path::new(store).join(name);
        assert_eq!(
            fs::copy(root.join(&relative), replay.join(&relative)).unwrap(),
            size
        );
    };
    copy(
        "journal",
        "nom-recovery-v1.log",
        &inventory["journal"]["file"],
    );
    copy("views", "views-v1.log", &inventory["view_history"]["log"]);
    for snapshot in inventory["view_history"]["snapshots"].as_array().unwrap() {
        copy(
            "views",
            &format!("{}.nview", snapshot["sha256"].as_str().unwrap()),
            snapshot,
        );
    }
    for manifest in inventory["capture_manifests"].as_object().unwrap().values() {
        copy(
            "captures",
            &format!("{}.nswap", manifest["sha256"].as_str().unwrap()),
            manifest,
        );
    }
    for exchange in inventory["rpc_exchanges"].as_array().unwrap() {
        copy(
            "rpc",
            &format!("{}.nrpc", exchange["receipt_digest"].as_str().unwrap()),
            &exchange["file"],
        );
    }
    let replay_input = replay.join("comparison.json");
    fs::write(&replay_input, serde_json::to_vec(&config).unwrap()).unwrap();
    let check = Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
        .arg("--verify-capture-comparison-receipt")
        .arg(replay_input)
        .arg(root.join("capture comparison receipt.json"))
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&check.stdout).unwrap()["receipt_digest"],
        receipt["digest"]
    );
}

#[test]
fn compares_distinct_signed_source_histories_and_preserves_archive_bytes() {
    let left = directory();
    let peer = directory();
    let shorter = directory();
    let another_swap = directory();
    let prepare = |root: &Path, source, prefix, context| {
        let input = root.join("review input.json");
        let (config, _) = configure_archives(
            root,
            ArchiveSetup::Compare {
                source: [source; 32],
                prefix,
                context,
            },
        );
        fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
        input
    };
    let left_config = prepare(&left, 5, false, 3);
    let peer_config = prepare(&peer, 6, false, 3);
    let shorter_config = prepare(&shorter, 7, true, 3);
    let other_config = prepare(&another_swap, 8, false, 4);
    let roots = [&left, &peer, &shorter, &another_swap];
    let bytes_before: Vec<_> = roots.iter().map(|root| retained_files(root)).collect();
    let _read_only: Vec<_> = roots
        .iter()
        .map(|root| ReadOnlyStores::protect(root))
        .collect();
    for (first, second, relation) in [
        (&left_config, &peer_config, "same"),
        (&left_config, &shorter_config, "extension"),
        (&shorter_config, &left_config, "shorter_prefix"),
    ] {
        let output = compare(first, second);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stderr.is_empty());
        for root in roots {
            assert!(!String::from_utf8_lossy(&output.stdout).contains(root.to_str().unwrap()));
        }
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["schema"], "ptlc-nom-source-comparison-v1");
        assert_eq!(result["left_relation_to_right"], relation);
        assert_ne!(result["left"]["source_id"], result["right"]["source_id"]);
        assert_ne!(
            result["left"]["review"]["head"]["digest"],
            result["right"]["review"]["head"]["digest"]
        );
        let common = if relation == "extension" {
            "right"
        } else {
            "left"
        };
        assert_eq!(
            result["common_tip"],
            result[common]["review"]["head"]["tip"]
        );
    }
    assert_error(compare(&left_config, &left_config), "comparison_source");
    assert_error(compare(&left_config, &other_config), "comparison_terms");
    for (root, before) in roots.iter().zip(bytes_before) {
        assert_eq!(retained_files(root), before);
    }
}

#[test]
fn local_review_returns_only_bounded_error_codes_on_policy_failure() {
    let root = directory();
    let input = root.join("review input.json");
    let config = configure(&root);
    for (field, value, code) in [
        (
            "expected_head",
            Value::from("06".repeat(32)),
            "head_mismatch",
        ),
        ("reference_time", Value::from(707), "stale_tip"),
        (
            "producer_selection",
            Value::from("09".repeat(32)),
            "producer_selection",
        ),
    ] {
        let mut attempted = config.clone();
        attempted["policy"][field] = value;
        fs::write(&input, serde_json::to_vec(&attempted).unwrap()).unwrap();
        let output = review(&input);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let error: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(
            error,
            json!({"schema":"ptlc-nom-resolution-error-v1","code":code})
        );
    }
}

#[test]
fn offline_disclosure_timing_is_bound_into_the_review_receipt() {
    let root = directory();
    let input = root.join("review timing.json");
    let receipt = root.join("timing receipt.json");
    let mut config = configure(&root);
    let original_archives = retained_files(&root);
    let _read_only = ReadOnlyStores::protect(&root);
    let write = |config: &Value| fs::write(&input, serde_json::to_vec(config).unwrap()).unwrap();

    write(&config);
    let prior = review(&input);
    assert!(prior.status.success());
    let prior: Value = serde_json::from_slice(&prior.stdout).unwrap();
    assert!(prior.get("disclosure_timing").is_none());
    assert!(prior.get("send_confirmed_disclosure_timing").is_none());

    let reference_time = config["policy"]["reference_time"].as_u64().unwrap();
    let short_expiry = config["agreement"]["short"]["expires_at"].as_u64().unwrap();
    let long_expiry = config["agreement"]["long"]["expires_at"].as_u64().unwrap();
    let observation = long_expiry - reference_time - 5;
    config["policy"]["disclosure_budget"] = json!({
        "short_confirmation_seconds":2, "short_execution_observation_seconds":observation,
        "long_confirmation_seconds":3,
    });
    config["policy"]["send_confirmed_disclosure_budget"] = json!({
        "short_confirmation_seconds":2, "long_confirmation_seconds":3,
    });
    write(&config);
    let output = make_receipt(&input);
    assert!(output.status.success());
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        document["payload"]["report"]["disclosure_timing"],
        json!({
            "short_confirmation_seconds":2, "short_execution_observation_seconds":observation,
            "long_confirmation_seconds":3, "action_permission":"none",
            "short":{"confirmation_bound":reference_time + 2,"expires_at":short_expiry,"fits":true},
            "long":{"confirmation_bound":long_expiry,"expires_at":long_expiry,"fits":false},
        })
    );
    assert_eq!(
        document["payload"]["report"]["send_confirmed_disclosure_timing"],
        json!({
            "short_confirmation_seconds":2, "long_confirmation_seconds":3, "action_permission":"none",
            "short":{"confirmation_bound":reference_time + 2,"expires_at":short_expiry,"fits":true},
            "long":{"confirmation_bound":reference_time + 5,"expires_at":long_expiry,"fits":true},
        })
    );
    fs::write(&receipt, output.stdout).unwrap();
    assert!(verify_receipt(&input, &receipt).status.success());

    // The receipt binds each supplied assumption even when both bounds stay equal.
    config["policy"]["disclosure_budget"]["short_execution_observation_seconds"] =
        json!(observation - 1);
    config["policy"]["disclosure_budget"]["long_confirmation_seconds"] = json!(4);
    write(&config);
    assert_error(verify_receipt(&input, &receipt), "receipt_mismatch");
    config["policy"]["disclosure_budget"]["short_execution_observation_seconds"] =
        json!(observation);
    config["policy"]["disclosure_budget"]["long_confirmation_seconds"] = json!(3);
    config["policy"]["send_confirmed_disclosure_budget"]["long_confirmation_seconds"] = json!(4);
    write(&config);
    assert_error(verify_receipt(&input, &receipt), "receipt_mismatch");
    assert_eq!(retained_files(&root), original_archives);
}

#[test]
fn disclosure_timing_refuses_invalid_bounds_and_a_stale_view() {
    let root = directory();
    let input = root.join("review timing.json");
    let mut config = configure(&root);
    let write = |config: &Value| fs::write(&input, serde_json::to_vec(config).unwrap()).unwrap();
    config["policy"]["disclosure_budget"] = json!({
        "short_confirmation_seconds":1, "short_execution_observation_seconds":0, "long_confirmation_seconds":1,
    });
    write(&config);
    assert_error(review(&input), "timing_policy");
    config["policy"]["disclosure_budget"]["short_execution_observation_seconds"] = json!(u64::MAX);
    write(&config);
    assert_error(review(&input), "timing_overflow");
    config["policy"]
        .as_object_mut()
        .unwrap()
        .remove("disclosure_budget");
    config["policy"]["send_confirmed_disclosure_budget"] = json!({
        "short_confirmation_seconds":1, "long_confirmation_seconds":0,
    });
    write(&config);
    assert_error(review(&input), "timing_policy");
    config["policy"]["send_confirmed_disclosure_budget"]["long_confirmation_seconds"] =
        json!(u64::MAX);
    write(&config);
    assert_error(review(&input), "timing_overflow");
    config["policy"]["send_confirmed_disclosure_budget"]["long_confirmation_seconds"] = json!(1);
    config["policy"]["reference_time"] = json!(707);
    write(&config);
    assert_error(review(&input), "stale_tip");
}

#[test]
fn funding_sequence_report_binds_missing_evidence_without_changing_old_receipts() {
    let root = directory();
    let input = root.join("funding sequence review.json");
    let receipt = root.join("funding sequence receipt.json");
    let mut config = configure(&root);
    let original_archives = retained_files(&root);
    let _read_only = ReadOnlyStores::protect(&root);
    let write = |config: &Value| fs::write(&input, serde_json::to_vec(config).unwrap()).unwrap();
    write(&config);
    let original = make_receipt(&input);
    assert!(original.status.success());
    let original_doc: Value = serde_json::from_slice(&original.stdout).unwrap();
    assert!(
        original_doc["payload"]["report"]
            .get("funding_sequence")
            .is_none()
    );
    assert!(
        original_doc["payload"]["report"]
            .get("credit_evidence")
            .is_none()
    );

    config["policy"]["include_funding_sequence"] = json!(true);
    config["policy"]["include_credit_evidence"] = json!(true);
    write(&config);
    let requested = make_receipt(&input);
    assert!(requested.status.success());
    let document: Value = serde_json::from_slice(&requested.stdout).unwrap();
    assert_eq!(
        document["payload"]["report"]["funding_sequence"],
        json!({
            "previous":{"status":"unobserved"}, "current":{"status":"unobserved"}, "action_permission":"none",
        })
    );
    assert_eq!(
        document["payload"]["report"]["credit_evidence"],
        json!({
            "previous":{"short":null,"long":null},"current":{"short":null,"long":null},"action_permission":"none",
        })
    );
    fs::write(&receipt, requested.stdout).unwrap();
    assert!(verify_receipt(&input, &receipt).status.success());

    config["policy"]["include_credit_evidence"] = json!(false);
    write(&config);
    assert_error(verify_receipt(&input, &receipt), "receipt_mismatch");
    config["policy"]["include_funding_sequence"] = json!(false);
    write(&config);
    assert_eq!(make_receipt(&input).stdout, original.stdout);
    assert_eq!(retained_files(&root), original_archives);
}

#[test]
fn post_short_claim_timing_binds_the_budget_and_keeps_missing_claim_unobserved() {
    let root = directory();
    let input = root.join("post claim timing.json");
    let receipt = root.join("post claim timing receipt.json");
    let mut config = configure(&root);
    let original_archives = retained_files(&root);
    let _read_only = ReadOnlyStores::protect(&root);
    let write = |config: &Value| fs::write(&input, serde_json::to_vec(config).unwrap()).unwrap();
    write(&config);
    let original = review(&input);
    assert!(original.status.success());
    let original: Value = serde_json::from_slice(&original.stdout).unwrap();
    assert!(original.get("long_confirmation_after_short").is_none());

    config["policy"]["long_confirmation_after_short_seconds"] = json!(5);
    write(&config);
    let output = make_receipt(&input);
    assert!(output.status.success());
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        document["payload"]["report"]["long_confirmation_after_short"],
        json!({
            "long_confirmation_seconds":5, "observed_short_claim":null, "action_permission":"none",
        })
    );
    assert!(
        document["payload"]["report"]["long_confirmation_after_verified_send"]
            .get("short_confirmation")
            .is_none()
    );
    fs::write(&receipt, output.stdout).unwrap();
    assert!(verify_receipt(&input, &receipt).status.success());

    let confirmation_receipt = root.join("short send confirmation receipt.json");
    config["policy"]["include_short_send_confirmation"] = json!(true);
    write(&config);
    let extended = make_receipt(&input);
    assert!(extended.status.success());
    let extended_report: Value = serde_json::from_slice(&extended.stdout).unwrap();
    assert_eq!(
        extended_report["payload"]["report"]["long_confirmation_after_verified_send"]
            .get("short_confirmation"),
        Some(&Value::Null)
    );
    fs::write(&confirmation_receipt, extended.stdout).unwrap();
    assert!(
        verify_receipt(&input, &confirmation_receipt)
            .status
            .success()
    );
    assert_error(verify_receipt(&input, &receipt), "receipt_mismatch");
    config["policy"]
        .as_object_mut()
        .unwrap()
        .remove("long_confirmation_after_short_seconds");
    write(&config);
    assert_error(review(&input), "long_confirmation_budget_required");
    config["policy"]["long_confirmation_after_short_seconds"] = json!(5);
    config["policy"]["include_short_send_confirmation"] = json!(false);
    write(&config);
    assert!(verify_receipt(&input, &receipt).status.success());
    assert_error(
        verify_receipt(&input, &confirmation_receipt),
        "receipt_mismatch",
    );

    let depth_receipt = root.join("short send depth receipt.json");
    config["policy"]["minimum_short_send_successors"] = json!(0);
    config["policy"]
        .as_object_mut()
        .unwrap()
        .remove("long_confirmation_after_short_seconds");
    write(&config);
    assert_error(review(&input), "long_confirmation_budget_required");
    config["policy"]["long_confirmation_after_short_seconds"] = json!(5);
    write(&config);
    let output = make_receipt(&input);
    assert!(output.status.success());
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    let timing = &document["payload"]["report"]["long_confirmation_after_verified_send"];
    assert_eq!(
        timing["short_confirmation_depth"],
        json!({
            "minimum_successors":0,"observation":{"status":"unobserved"},"action_permission":"none",
        })
    );
    assert_eq!(timing.get("short_confirmation"), Some(&Value::Null));
    fs::write(&depth_receipt, output.stdout).unwrap();
    assert!(verify_receipt(&input, &depth_receipt).status.success());
    config["policy"]["minimum_short_send_successors"] = json!(1);
    write(&config);
    assert_error(verify_receipt(&input, &depth_receipt), "receipt_mismatch");
    config["policy"]["long_confirmation_after_short_seconds"] = json!(6);
    write(&config);
    assert_error(verify_receipt(&input, &receipt), "receipt_mismatch");
    config["policy"]["long_confirmation_after_short_seconds"] = json!(0);
    write(&config);
    assert_error(review(&input), "config_format");
    assert_eq!(retained_files(&root), original_archives);
}

#[test]
fn retained_long_review_binds_the_exact_tail_and_same_view_membership() {
    let root = directory();
    let input = root.join("bound long review.json");
    let receipt = root.join("bound long receipt.json");
    let (mut config, _) = configure_archives(&root, ArchiveSetup::RetainedLongOriginal);
    let write = |config: &Value| fs::write(&input, serde_json::to_vec(config).unwrap()).unwrap();
    write(&config);
    let inputs =
        cli_config::read::<Value, cli_config::Hex<32>>(&input, "ptlc-nom-resolution-review-v1")
            .unwrap();
    let terms = PreparedTerms::new(&inputs.terms).unwrap();
    let journal = inputs.open_journal(&terms).unwrap();
    let original = journal.review_long_original().unwrap().unwrap();
    drop(journal);
    let pin = hex(&original.checkpoint);
    config["required_journal_checkpoint"] = json!(pin);
    config["policy"]["retained_long_original"] = json!({
        "journal_checkpoint":pin, "original_sha256":hex(&original.original_digest), "block_hash":hex(&original.block_hash),
    });
    config["policy"]["long_confirmation_after_short_seconds"] = json!(5);
    write(&config);

    let archived = retained_files(&root);
    {
        let _read_only = ReadOnlyStores::protect(&root);
        let output = make_receipt(&input);
        assert!(output.status.success());
        let document: Value = serde_json::from_slice(&output.stdout).unwrap();
        let report = &document["payload"]["report"];
        assert_eq!(report["head"]["digest"], config["policy"]["expected_head"]);
        assert_eq!(
            report["retained_long_original"],
            json!({
                "journal_checkpoint":pin, "journal_phase":"long_original_retained",
                "original_sha256":hex(&original.original_digest), "block_hash":hex(&original.block_hash),
                "before":{"status":"outside_selected_view"}, "after":{"status":"outside_selected_view"},
                "action_permission":"none",
            })
        );
        assert_eq!(
            report["long_confirmation_after_short"]["observed_short_claim"],
            Value::Null
        );
        fs::write(&receipt, output.stdout).unwrap();
        assert!(verify_receipt(&input, &receipt).status.success());
        let mut contextual = config.clone();
        contextual["policy"]["retained_long_original"]["include_account_context"] = json!(true);
        write(&contextual);
        let output = review(&input);
        assert!(output.status.success());
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let fixture: Value =
            serde_json::from_slice(include_bytes!("../fixtures/nom_exchange_v1.json")).unwrap();
        let long = &fixture["long"];
        let previous = &fixture["short"]["create"];
        let context = &report["retained_long_original"]["account_context"];
        assert_eq!(
            context["predecessor"],
            json!({
                "height":previous["height"], "hash":previous["hash"],
                "before":{"status":"outside_selected_view"}, "after":{"status":"outside_selected_view"},
            })
        );
        assert_eq!(
            context["acknowledgment"],
            json!({
                "momentum":long["unlock_position"]["acknowledged"], "before":false, "after":false,
            })
        );
        assert_error(verify_receipt(&input, &receipt), "receipt_mismatch");
        contextual["policy"]["retained_long_original"]["include_account_context"] = json!(false);
        contextual["policy"]["retained_long_original"]["include_handoff_checks"] = json!(true);
        write(&contextual);
        let output = review(&input);
        assert!(output.status.success());
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            report["retained_long_original"]["account_context"],
            *context
        );
        assert_eq!(
            report["retained_long_original"]["handoff_checks"],
            json!({
                "journal":{"status":"observed","reason":"long_original_retained"},
                "short_payout":{"status":"missing","reason":"short_payout_unobserved"},
                "long_funding":{"status":"missing","reason":"long_funding_acceptance_unobserved"},
                "long_timing":{"status":"missing","reason":"verified_short_send_unobserved"},
                "predecessor":{"status":"missing","reason":"predecessor_outside_view"},
                "acknowledgment":{"status":"missing","reason":"acknowledgment_outside_view"},
                "long_send":{"status":"unknown","reason":"long_send_outside_view"},
                "action_permission":"none",
            })
        );
        assert_error(verify_receipt(&input, &receipt), "receipt_mismatch");

        let sender_receipt = root.join("sender position receipt.json");
        let mut sender_config = config.clone();
        sender_config["policy"]["retained_long_original"]["include_handoff_sender_check"] =
            json!(true);
        write(&sender_config);
        let output = make_receipt(&input);
        assert!(output.status.success());
        let document: Value = serde_json::from_slice(&output.stdout).unwrap();
        let selected = &document["payload"]["report"]["retained_long_original"];
        assert_eq!(selected["account_context"], *context);
        assert!(selected.get("account_progress").is_none());
        assert_eq!(
            selected["handoff_checks"]["sender_position"],
            json!({
                "status":"unknown", "reason":"account_pool_frontier_unestablished",
                "retained_height":long["unlock_position"]["height"],
                "selected_view":{"status":"sender_unobserved_in_window",
                    "membership":{"status":"outside_selected_view"},"highest_observed":null},
            })
        );
        assert_eq!(selected["handoff_checks"]["action_permission"], "none");
        fs::write(&sender_receipt, output.stdout).unwrap();
        assert!(verify_receipt(&input, &sender_receipt).status.success());
        assert_error(verify_receipt(&input, &receipt), "receipt_mismatch");

        let candidate_receipt = root.join("handoff candidate receipt.json");
        let mut candidate_config = config.clone();
        candidate_config["policy"]["retained_long_original"]["include_handoff_candidate"] =
            json!(true);
        write(&candidate_config);
        let output = make_receipt(&input);
        assert!(output.status.success());
        let document: Value = serde_json::from_slice(&output.stdout).unwrap();
        let report = &document["payload"]["report"];
        let checks = &report["retained_long_original"]["handoff_checks"];
        assert_eq!(
            checks["selected_view_candidate"],
            json!({
                "status":"incomplete", "scope":"selected_momentum_view",
                "blockers":[checks["long_timing"], checks["long_funding"], checks["predecessor"], checks["acknowledgment"]],
                "account_pool_frontier":"not_established", "action_permission":"none",
            })
        );
        assert_eq!(checks["short_payout"]["reason"], "short_payout_unobserved");
        assert_eq!(checks["sender_position"]["status"], "unknown");
        assert_eq!(
            report["long_confirmation_after_verified_send"]["short_confirmation"],
            Value::Null
        );
        fs::write(&candidate_receipt, output.stdout).unwrap();
        assert!(verify_receipt(&input, &candidate_receipt).status.success());
        assert_error(verify_receipt(&input, &sender_receipt), "receipt_mismatch");

        candidate_config["policy"]["minimum_short_send_successors"] = json!(0);
        write(&candidate_config);
        assert_error(
            verify_receipt(&input, &candidate_receipt),
            "receipt_mismatch",
        );
        let output = review(&input);
        assert!(output.status.success());
        let with_depth: Value = serde_json::from_slice(&output.stdout).unwrap();
        let selected =
            &with_depth["retained_long_original"]["handoff_checks"]["selected_view_candidate"];
        assert_eq!(selected["status"], "incomplete");
        assert!(selected["blockers"].as_array().unwrap().contains(&json!({
            "status":"missing", "reason":"short_send_depth_unobserved",
        })));

        let progress_receipt = root.join("account progress receipt.json");
        let mut progress_config = config.clone();
        progress_config["policy"]["retained_long_original"]["include_account_progress"] =
            json!(true);
        write(&progress_config);
        let output = make_receipt(&input);
        assert!(output.status.success());
        let document: Value = serde_json::from_slice(&output.stdout).unwrap();
        let report = &document["payload"]["report"];
        let unobserved = json!({"status":"outside_selected_view"});
        let sender = json!({"status":"sender_unobserved_in_window","membership":unobserved,
            "highest_observed":null});
        let short = &fixture["short"];
        assert_eq!(
            report["retained_long_original"]["account_progress"],
            json!({
                "scope":"selected_momentum_windows",
                "short":{"block_hash":short["unlock_hash"],"height":short["unlock_position"]["height"],
                    "before":unobserved,"after":unobserved},
                "long":{"block_hash":long["unlock_hash"],"height":long["unlock_position"]["height"],
                    "before":sender,"after":sender},
                "account_pool_frontier":"not_established","action_permission":"none",
            })
        );
        fs::write(&progress_receipt, output.stdout).unwrap();
        assert!(verify_receipt(&input, &progress_receipt).status.success());
        assert_error(verify_receipt(&input, &receipt), "receipt_mismatch");
        write(&config);
        assert!(verify_receipt(&input, &receipt).status.success());
        assert_error(verify_receipt(&input, &sender_receipt), "receipt_mismatch");
        assert_error(
            verify_receipt(&input, &candidate_receipt),
            "receipt_mismatch",
        );
        assert_error(
            verify_receipt(&input, &progress_receipt),
            "receipt_mismatch",
        );
    }
    assert_eq!(retained_files(&root), archived);

    assert_handoff_link_error(
        check_handoff_receipt(&input, &receipt, &pin),
        "handoff_selection_unavailable",
    );
    let mut outcome_config = config.clone();
    outcome_config["policy"]["retained_long_original"]["include_handoff_outcome"] = json!(true);
    write(&outcome_config);
    assert_error(review(&input), "handoff_selection_unavailable");
    write(&config);
    let document: Value = serde_json::from_slice(&fs::read(&receipt).unwrap()).unwrap();
    let review_receipt_digest: [u8; 32] = bytes(&document["digest"]);
    let mut journal = RecoveryJournal::open(&inputs.directories.journal, &terms).unwrap();
    journal
        .prepare_selected_handoff(ptlc_swap_engine::HandoffSelection {
            reviewed_checkpoint: original.checkpoint,
            original_digest: original.original_digest,
            block_hash: original.block_hash,
            review_receipt_digest,
        })
        .unwrap();
    let after = journal.checkpoint().unwrap();
    drop(journal);
    let archived = retained_files(&root);
    let _read_only = ReadOnlyStores::protect(&root);
    assert_error(review(&input), "long_journal_checkpoint_mismatch");
    assert_handoff_link_error(
        check_handoff_receipt(&input, &receipt, &pin),
        "journal_tail_mismatch",
    );
    let tail = hex(&after);
    let offline_input = root.join("handoff link with journal only.json");
    let mut offline_config = config.clone();
    for name in ["captures", "view_history", "rpc"] {
        offline_config["directories"][name] = json!(root.join("unavailable evidence").join(name));
    }
    fs::write(&offline_input, serde_json::to_vec(&offline_config).unwrap()).unwrap();
    let linked = check_handoff_receipt(&offline_input, &receipt, &tail);
    assert!(
        linked.status.success(),
        "{}",
        String::from_utf8_lossy(&linked.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&linked.stdout).unwrap(),
        json!({
            "schema":"ptlc-nom-handoff-receipt-link-v1", "status":"recorded_match",
            "journal_checkpoint":tail, "journal_phase":"handoff_outcome_unknown",
            "reviewed_checkpoint":pin, "receipt_digest":hex(&review_receipt_digest),
            "original_sha256":hex(&original.original_digest), "block_hash":hex(&original.block_hash),
            "reviewed_head":config["policy"]["expected_head"], "action_permission":"none",
        })
    );
    for (name, replacement) in [
        (
            "maximum_age_seconds",
            json!(
                offline_config["policy"]["maximum_age_seconds"]
                    .as_u64()
                    .unwrap()
                    + 1
            ),
        ),
        (
            "minimum_successors",
            json!(
                offline_config["policy"]["minimum_successors"]
                    .as_u64()
                    .unwrap()
                    + 1
            ),
        ),
        ("long_confirmation_after_short_seconds", json!(6)),
        ("long_confirmation_after_short_seconds", Value::Null),
        ("minimum_short_send_successors", json!(1)),
    ] {
        let mut changed = offline_config.clone();
        changed["policy"][name] = replacement;
        fs::write(&offline_input, serde_json::to_vec(&changed).unwrap()).unwrap();
        assert_handoff_link_error(
            check_handoff_receipt(&offline_input, &receipt, &tail),
            "handoff_receipt_context",
        );
    }
    fs::write(&offline_input, serde_json::to_vec(&offline_config).unwrap()).unwrap();
    let noncanonical = root.join("noncanonical review receipt.json");
    let mut noncanonical_bytes = fs::read(&receipt).unwrap();
    noncanonical_bytes.push(b'\n');
    fs::write(&noncanonical, noncanonical_bytes).unwrap();
    assert_handoff_link_error(
        check_handoff_receipt(&offline_input, &noncanonical, &tail),
        "receipt_mismatch",
    );
    offline_config["policy"]["expected_head"] = json!(hex(&[9; 32]));
    fs::write(&offline_input, serde_json::to_vec(&offline_config).unwrap()).unwrap();
    assert_handoff_link_error(
        check_handoff_receipt(&offline_input, &receipt, &tail),
        "handoff_receipt_context",
    );

    config["policy"]["retained_long_original"]["journal_checkpoint"] = json!(hex(&after));
    config["policy"]["retained_long_original"]["include_handoff_candidate"] = json!(true);
    write(&config);
    let output = review(&input);
    assert!(output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report["retained_long_original"]["journal_phase"],
        "handoff_outcome_unknown"
    );
    assert_eq!(
        report["retained_long_original"]["handoff_checks"]["journal"],
        json!({"status":"unknown","reason":"handoff_outcome_unknown"})
    );
    assert_eq!(
        report["retained_long_original"]["handoff_checks"]["selected_view_candidate"]["status"],
        "handoff_outcome_unknown"
    );
    assert_eq!(
        report["retained_long_original"]["original_sha256"],
        hex(&original.original_digest)
    );
    assert_eq!(
        report["retained_long_original"]["selected_handoff"],
        json!({
            "reviewed_checkpoint":pin,
            "review_receipt_digest":hex(&review_receipt_digest),
        })
    );
    assert_error(verify_receipt(&input, &receipt), "receipt_mismatch");
    let after_receipt = root.join("bound handoff receipt.json");
    let output = make_receipt(&input);
    assert!(output.status.success());
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        document["payload"]["report"]["retained_long_original"],
        report["retained_long_original"]
    );
    fs::write(&after_receipt, output.stdout).unwrap();
    assert!(verify_receipt(&input, &after_receipt).status.success());
    assert_handoff_link_error(
        check_handoff_receipt(&input, &after_receipt, &tail),
        "handoff_receipt_digest_mismatch",
    );
    config["policy"]["retained_long_original"]["include_handoff_outcome"] = json!(true);
    write(&config);
    let output = make_receipt(&input);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    let long = &document["payload"]["report"]["retained_long_original"];
    assert_eq!(
        long["selected_handoff"],
        report["retained_long_original"]["selected_handoff"]
    );
    assert_eq!(long["journal_phase"], "handoff_outcome_unknown");
    let missing = json!({
        "send":{"status":"outside_selected_view"}, "contract_receive":{"status":"not_established"},
        "recipient_credit":{"status":"not_established"},
    });
    assert_eq!(
        long["handoff_outcome"],
        json!({
            "scope":"selected_momentum_windows", "before":missing, "after":missing,
            "account_pool_frontier":"not_established", "finality":"not_established", "action_permission":"none",
        })
    );
    assert_error(verify_receipt(&input, &after_receipt), "receipt_mismatch");
    let outcome_receipt = root.join("handoff outcome receipt.json");
    fs::write(&outcome_receipt, output.stdout).unwrap();
    assert!(verify_receipt(&input, &outcome_receipt).status.success());
    assert_eq!(retained_files(&root), archived);
}

#[test]
fn handoff_receipt_link_checks_the_original_even_if_its_digest_was_recorded() {
    let root = directory();
    let input = root.join("selected long review.json");
    let receipt = root.join("selected long receipt.json");
    let (mut config, _) = configure_archives(&root, ArchiveSetup::RetainedLongOriginal);
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let inputs =
        cli_config::read::<Value, cli_config::Hex<32>>(&input, "ptlc-nom-resolution-review-v1")
            .unwrap();
    let terms = PreparedTerms::new(&inputs.terms).unwrap();
    let journal = inputs.open_journal(&terms).unwrap();
    let original = journal.review_long_original().unwrap().unwrap();
    drop(journal);
    config["policy"]["long_confirmation_after_short_seconds"] = json!(5);
    config["policy"]["retained_long_original"] = json!({
        "journal_checkpoint":hex(&original.checkpoint), "original_sha256":hex(&original.original_digest),
        "block_hash":hex(&original.block_hash),
    });
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let output = make_receipt(&input);
    assert!(output.status.success());
    let mut document: Value = serde_json::from_slice(&output.stdout).unwrap();
    document["payload"]["report"]["retained_long_original"]["original_sha256"] =
        json!(hex(&[9; 32]));
    document["digest"] = json!(receipt_digest(&document["payload"]));
    fs::write(&receipt, format!("{document}\n")).unwrap();

    let mut journal = RecoveryJournal::open(&inputs.directories.journal, &terms).unwrap();
    journal
        .prepare_selected_handoff(ptlc_swap_engine::HandoffSelection {
            reviewed_checkpoint: original.checkpoint,
            original_digest: original.original_digest,
            block_hash: original.block_hash,
            review_receipt_digest: bytes(&document["digest"]),
        })
        .unwrap();
    let tail = journal.checkpoint().unwrap();
    drop(journal);
    let archived = retained_files(&root);
    let _read_only = ReadOnlyStores::protect(&root);
    assert_handoff_link_error(
        check_handoff_receipt(&input, &receipt, &hex(&tail)),
        "handoff_receipt_context",
    );
    assert_eq!(retained_files(&root), archived);
}

fn configure_handoff_review(
    root: &Path,
    input: &Path,
    saved: &Path,
    pins: &Path,
) -> (Value, Value, ptlc_swap_engine::LongOriginalReview) {
    let (mut config, _) = configure_archives(root, ArchiveSetup::RetainedLongOriginal);
    let write =
        |path: &Path, config: &Value| fs::write(path, serde_json::to_vec(config).unwrap()).unwrap();
    write(input, &config);
    let inputs =
        cli_config::read::<Value, cli_config::Hex<32>>(input, "ptlc-nom-resolution-review-v1")
            .unwrap();
    let terms = PreparedTerms::new(&inputs.terms).unwrap();
    let original = inputs
        .open_journal(&terms)
        .unwrap()
        .review_long_original()
        .unwrap()
        .unwrap();
    config["required_journal_checkpoint"] = json!(hex(&original.checkpoint));
    config["policy"]["retained_long_original"] = json!({
        "journal_checkpoint":hex(&original.checkpoint), "original_sha256":hex(&original.original_digest),
        "block_hash":hex(&original.block_hash), "include_handoff_candidate":true,
    });
    config["policy"]["long_confirmation_after_short_seconds"] = json!(5);
    config["policy"]["minimum_short_send_successors"] = json!(1);
    write(input, &config);
    let output = make_receipt(input);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    fs::write(saved, &output.stdout).unwrap();
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    let selected = json!({
        "schema":"ptlc-nom-handoff-preflight-pins-v1", "receipt_digest":document["digest"],
        "journal_checkpoint":hex(&original.checkpoint), "terms_binding":hex(&terms.binding_digest()),
        "capture_manifest":config["capture_manifest"], "view_head":config["policy"]["expected_head"],
        "producer_selection":config["policy"]["producer_selection"], "reference_time":config["policy"]["reference_time"],
        "maximum_age_seconds":config["policy"]["maximum_age_seconds"], "minimum_successors":config["policy"]["minimum_successors"],
        "minimum_short_send_successors":1, "long_confirmation_seconds":5,
    });
    write(pins, &selected);
    (config, selected, original)
}

#[test]
fn handoff_preflight_rechecks_the_receipt_and_independent_pins() {
    let root = directory();
    let input = root.join("preflight review.json");
    let saved = root.join("preflight receipt.json");
    let pins = root.join("independent preflight pins.json");
    let (config, selected, original) = configure_handoff_review(&root, &input, &saved, &pins);
    let write =
        |path: &Path, config: &Value| fs::write(path, serde_json::to_vec(config).unwrap()).unwrap();
    let preflight = || {
        Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
            .arg("--preflight-handoff")
            .arg(&input)
            .arg(&saved)
            .arg(&pins)
            .output()
            .unwrap()
    };
    let record = || {
        Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
            .arg("--record-handoff-selection")
            .arg(&input)
            .arg(&saved)
            .arg(&pins)
            .output()
            .unwrap()
    };
    let expect_record_error = |code| {
        let output = record();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stderr).unwrap(),
            json!({"schema":"ptlc-nom-handoff-selection-record-error-v1", "code":code})
        );
    };
    let expect_error = |code| {
        let output = preflight();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stderr).unwrap(),
            json!({"schema":"ptlc-nom-handoff-preflight-error-v1", "code":code})
        );
    };
    let archived = retained_files(&root);
    {
        let _read_only = ReadOnlyStores::protect(&root);
        let output = preflight();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["status"], "incomplete");
        assert_eq!(result["receipt_digest"], selected["receipt_digest"]);
        assert_eq!(result["action_permission"], "none");
        assert!(result["selection"].is_null());
        for (field, changed) in [
            ("reference_time", json!(707)),
            ("view_head", json!(hex(&[19; 32]))),
            ("minimum_short_send_successors", json!(2)),
            ("long_confirmation_seconds", json!(6)),
        ] {
            let mut wrong = selected.clone();
            wrong[field] = changed;
            write(&pins, &wrong);
            expect_error("preflight_pins_mismatch");
        }
        let mut wrong_digest = selected.clone();
        wrong_digest["receipt_digest"] = json!(hex(&[20; 32]));
        write(&pins, &wrong_digest);
        expect_error("preflight_receipt_digest_mismatch");
        write(&pins, &selected);
        let mut changed = config.clone();
        changed["policy"]["include_credit_evidence"] = json!(true);
        write(&input, &changed);
        expect_error("receipt_mismatch");
        write(&input, &config);
        assert_eq!(retained_files(&root), archived);
    }

    expect_record_error("handoff_record_time_required");
    assert_eq!(retained_files(&root), archived);
    let mut record_pins = selected.clone();
    record_pins["record_reference_time"] = selected["reference_time"].clone();
    write(&pins, &record_pins);
    expect_record_error("handoff_record_short_confirmation_required");
    assert_eq!(retained_files(&root), archived);
    record_pins["short_confirmation"] = json!({
        "short_block_hash":hex(&[7; 32]), "short_included_at":{"height":82,"hash":hex(&[8; 32])},
        "short_send_timestamp":705,
    });
    write(&pins, &record_pins);
    expect_record_error("handoff_preflight_not_ready");
    write(&pins, &selected);
    assert_eq!(retained_files(&root), archived);
    let inputs =
        cli_config::read::<Value, cli_config::Hex<32>>(&input, "ptlc-nom-resolution-review-v1")
            .unwrap();
    let terms = PreparedTerms::new(&inputs.terms).unwrap();
    let mut journal = RecoveryJournal::open(&inputs.directories.journal, &terms).unwrap();
    journal
        .prepare_selected_handoff(ptlc_swap_engine::HandoffSelection {
            reviewed_checkpoint: original.checkpoint,
            original_digest: original.original_digest,
            block_hash: original.block_hash,
            review_receipt_digest: bytes(&selected["receipt_digest"]),
        })
        .unwrap();
    drop(journal);
    let archived = retained_files(&root);
    let _read_only = ReadOnlyStores::protect(&root);
    expect_error("long_journal_checkpoint_mismatch");
    write(&pins, &record_pins);
    expect_record_error("long_journal_checkpoint_mismatch");
    write(&pins, &selected);
    assert_eq!(retained_files(&root), archived);
}

#[test]
fn handoff_selection_inspection_distinguishes_a_lost_reply_from_a_torn_frame() {
    let root = directory();
    let input = root.join("inspection review.json");
    let saved = root.join("inspection receipt.json");
    let pins = root.join("independent inspection pins.json");
    let (mut config, selected, original) = configure_handoff_review(&root, &input, &saved, &pins);
    let inputs =
        cli_config::read::<Value, cli_config::Hex<32>>(&input, "ptlc-nom-resolution-review-v1")
            .unwrap();
    let terms = PreparedTerms::new(&inputs.terms).unwrap();
    let selection = ptlc_swap_engine::HandoffSelection {
        reviewed_checkpoint: original.checkpoint,
        original_digest: original.original_digest,
        block_hash: original.block_hash,
        review_receipt_digest: bytes(&selected["receipt_digest"]),
    };
    for store in ["view_history", "captures", "rpc"] {
        config["directories"][store] = json!(root.join(format!("unavailable {store}")));
    }
    let write = |config: &Value| fs::write(&input, serde_json::to_vec(config).unwrap()).unwrap();
    write(&config);
    let log = inputs.directories.journal.join("nom-recovery-v1.log");
    let inspect = || {
        Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
            .arg("--inspect-handoff-selection")
            .arg(&input)
            .arg(&saved)
            .arg(&pins)
            .output()
            .unwrap()
    };
    let inspect_state = |status: &str| {
        let archived = retained_files(&root);
        let _read_only = ReadOnlyStores::protect(&root);
        let output = inspect();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["schema"], "ptlc-nom-handoff-selection-inspection-v1");
        assert_eq!(result["status"], status);
        assert_eq!(result["scope"], "local_recovery_journal");
        assert_eq!(result["transport_outcome"], "not_established");
        assert_eq!(result["action_permission"], "none");
        assert_eq!(
            result["expected_selection"]["review_receipt_digest"],
            selected["receipt_digest"]
        );
        assert_eq!(retained_files(&root), archived);
        result
    };
    let expect_error = |code| {
        let output = inspect();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stderr).unwrap(),
            json!({"schema":"ptlc-nom-handoff-selection-inspection-error-v1", "code":code})
        );
    };
    let prefix = fs::read(&log).unwrap();
    let absent = inspect_state("record_absent");
    assert_eq!(
        absent["verified_prefix"]["checkpoint"],
        hex(&original.checkpoint)
    );
    assert_eq!(absent["verified_prefix"]["phase"], "long_original_retained");
    assert_eq!(absent["trailing_bytes"], 0);

    let mut writer = RecoveryJournal::open(&inputs.directories.journal, &terms).unwrap();
    expect_error("recovery_journal");
    writer.prepare_selected_handoff(selection).unwrap();
    let checkpoint = writer.checkpoint().unwrap();
    drop(writer);
    let complete = fs::read(&log).unwrap();
    let matched = inspect_state("recorded_match");
    assert_eq!(matched["verified_prefix"]["checkpoint"], hex(&checkpoint));
    assert_eq!(
        matched["verified_prefix"]["phase"],
        "handoff_outcome_unknown"
    );
    assert_eq!(matched["trailing_bytes"], 0);

    let mut claimed = selected.clone();
    claimed["short_confirmation"] = json!({
        "short_block_hash":hex(&[7; 32]), "short_included_at":{"height":82,"hash":hex(&[8; 32])},
        "short_send_timestamp":705,
    });
    fs::write(&pins, serde_json::to_vec(&claimed).unwrap()).unwrap();
    expect_error("handoff_short_confirmation_mismatch");
    assert_eq!(fs::read(&log).unwrap(), complete);
    fs::write(&pins, serde_json::to_vec(&selected).unwrap()).unwrap();

    let partial = &complete[..complete.len() - 1];
    fs::write(&log, partial).unwrap();
    let torn = inspect_state("incomplete_tail");
    assert_eq!(torn["verified_prefix"], absent["verified_prefix"]);
    assert_eq!(torn["trailing_bytes"], partial.len() - prefix.len());
    assert_eq!(torn["journal_sha256"], hex(&Sha256::digest(partial)));
    config["required_journal_checkpoint"] = json!(hex(&checkpoint));
    write(&config);
    expect_error("required_journal_checkpoint");
    config["required_journal_checkpoint"] = json!(hex(&selection.reviewed_checkpoint));
    write(&config);

    fs::write(&log, &prefix).unwrap();
    let mut writer = RecoveryJournal::open(&inputs.directories.journal, &terms).unwrap();
    writer
        .prepare_selected_handoff(ptlc_swap_engine::HandoffSelection {
            review_receipt_digest: [9; 32],
            ..selection
        })
        .unwrap();
    drop(writer);
    let conflicting = fs::read(&log).unwrap();
    expect_error("handoff_selection_mismatch");
    assert_eq!(fs::read(&log).unwrap(), conflicting);

    fs::write(&log, &prefix).unwrap();
    RecoveryJournal::open(&inputs.directories.journal, &terms)
        .unwrap()
        .prepare_handoff()
        .unwrap();
    let legacy = fs::read(&log).unwrap();
    expect_error("handoff_selection_mismatch");
    assert_eq!(fs::read(&log).unwrap(), legacy);

    let mut corrupt = complete;
    *corrupt.last_mut().unwrap() ^= 1;
    fs::write(&log, &corrupt).unwrap();
    expect_error("recovery_journal");
    assert_eq!(fs::read(&log).unwrap(), corrupt);
}

#[test]
fn handoff_selection_record_rechecks_both_heads_under_lock() {
    let root = directory();
    let input = root.join("record selection.json");
    let (config, baseline) = configure_archives(&root, ArchiveSetup::RetainedLongOriginal);
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let inputs =
        cli_config::read::<Value, cli_config::Hex<32>>(&input, "ptlc-nom-resolution-review-v1")
            .unwrap();
    let terms = PreparedTerms::new(&inputs.terms).unwrap();
    let original = inputs
        .open_journal(&terms)
        .unwrap()
        .review_long_original()
        .unwrap()
        .unwrap();
    let head = bytes(&inputs.policy["expected_head"]);
    let producer_selection = bytes(&inputs.policy["producer_selection"]);
    let producers = inputs.producer_pins(producer_selection).unwrap();
    let selection = ptlc_swap_engine::HandoffSelection {
        reviewed_checkpoint: original.checkpoint,
        original_digest: original.original_digest,
        block_hash: original.block_hash,
        review_receipt_digest: [8; 32],
    };
    assert_ne!(baseline, head);
    let mut journal = RecoveryJournal::open(&inputs.directories.journal, &terms).unwrap();
    let open_history = || {
        ViewHistory::open_pinned_for_review(
            &inputs.directories.view_history,
            inputs.anchor,
            producers.clone(),
            Some(baseline),
        )
        .unwrap()
    };
    {
        let history = open_history().at_checkpoint(&baseline).unwrap();
        assert!(matches!(
            journal.record_selected_handoff(selection, &history, baseline, producer_selection),
            Err(ptlc_swap_engine::Error::Observation)
        ));
    }
    let history = open_history();
    assert!(matches!(
        journal.record_selected_handoff(selection, &history, baseline, producer_selection),
        Err(ptlc_swap_engine::Error::Observation)
    ));
    assert!(matches!(
        journal.record_selected_handoff(selection, &history, head, [4; 32]),
        Err(ptlc_swap_engine::Error::Observation)
    ));
    let wrong_original = ptlc_swap_engine::HandoffSelection {
        original_digest: [4; 32],
        ..selection
    };
    assert!(matches!(
        journal.record_selected_handoff(wrong_original, &history, head, producer_selection),
        Err(ptlc_swap_engine::Error::DifferentOriginal)
    ));
    assert_eq!(journal.checkpoint().unwrap(), selection.reviewed_checkpoint);
    assert!(
        ViewHistory::open_pinned(
            &inputs.directories.view_history,
            inputs.anchor,
            producers,
            Some(head)
        )
        .is_err()
    );

    let checkpoint = journal
        .record_selected_handoff(selection, &history, head, producer_selection)
        .unwrap();
    assert_ne!(checkpoint, selection.reviewed_checkpoint);
    assert!(matches!(
        journal.record_selected_handoff(selection, &history, head, producer_selection),
        Err(ptlc_swap_engine::Error::Observation)
    ));
    assert_eq!(journal.checkpoint().unwrap(), checkpoint);
    drop((history, journal));

    let review = RecoveryJournal::open_for_review_with_checkpoint(
        &inputs.directories.journal,
        &terms,
        Some(checkpoint),
    )
    .unwrap();
    assert_eq!(
        review.status().unwrap(),
        ptlc_swap_engine::Status::HandoffOutcomeUnknown
    );
    assert_eq!(review.selected_handoff().unwrap(), Some(selection));
}

#[test]
fn replays_selected_handoff_after_journal_and_view_advance() {
    let root = directory();
    let input = root.join("historical review.json");
    let receipt = root.join("historical receipt.json");
    let (mut config, baseline) = configure_archives(&root, ArchiveSetup::RetainedLongOriginal);
    let write = |config: &Value| fs::write(&input, serde_json::to_vec(config).unwrap()).unwrap();
    write(&config);
    let inputs =
        cli_config::read::<Value, cli_config::Hex<32>>(&input, "ptlc-nom-resolution-review-v1")
            .unwrap();
    let terms = PreparedTerms::new(&inputs.terms).unwrap();
    let journal = inputs.open_journal(&terms).unwrap();
    let original = journal.review_long_original().unwrap().unwrap();
    drop(journal);
    let ptlc_swap_engine::LongOriginalReview {
        checkpoint,
        original_digest,
        block_hash,
        ..
    } = original;
    config["required_journal_checkpoint"] = json!(hex(&checkpoint));
    config["policy"]["long_confirmation_after_short_seconds"] = json!(5);
    config["policy"]["retained_long_original"] = json!({
        "journal_checkpoint":hex(&checkpoint), "original_sha256":hex(&original_digest), "block_hash":hex(&block_hash),
        "include_handoff_candidate":true,
    });
    write(&config);
    let original_receipt = make_receipt(&input);
    assert!(
        original_receipt.status.success(),
        "{}",
        String::from_utf8_lossy(&original_receipt.stderr)
    );
    fs::write(&receipt, &original_receipt.stdout).unwrap();
    let document: Value = serde_json::from_slice(&original_receipt.stdout).unwrap();
    let digest = bytes(&document["digest"]);
    let replay = |tail: &[u8; 32]| {
        Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
            .arg("--replay-handoff-receipt")
            .arg(&input)
            .arg(&receipt)
            .arg(hex(tail))
            .output()
            .unwrap()
    };
    let expect_error = |tail, code| {
        let output = replay(tail);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stderr).unwrap(),
            json!({"schema":"ptlc-nom-handoff-receipt-replay-error-v1", "code":code})
        );
    };
    expect_error(&checkpoint, "handoff_selection_unavailable");

    let mut journal = RecoveryJournal::open(&inputs.directories.journal, &terms).unwrap();
    journal
        .prepare_selected_handoff(ptlc_swap_engine::HandoffSelection {
            reviewed_checkpoint: checkpoint,
            original_digest,
            block_hash,
            review_receipt_digest: digest,
        })
        .unwrap();
    let tail = journal.checkpoint().unwrap();
    drop(journal);
    let head = bytes(&config["policy"]["expected_head"]);
    let producers = inputs.computed_producer_pins().unwrap();
    let mut history = ViewHistory::open_pinned(
        &inputs.directories.view_history,
        inputs.anchor,
        producers,
        Some(head),
    )
    .unwrap();
    let (baseline, _) = history.checked_view(&baseline).unwrap();
    let (request, transcript) = history.retained_transcript(&baseline.snapshot).unwrap();
    let later = history.append(request, &transcript).unwrap();
    assert_ne!(later.digest, head);
    assert_eq!(later.tip, baseline.tip);
    drop(history);
    let historical = ViewHistory::open_pinned_for_review(
        &inputs.directories.view_history,
        inputs.anchor,
        inputs.computed_producer_pins().unwrap(),
        Some(later.digest),
    )
    .unwrap()
    .at_checkpoint(&head)
    .unwrap();
    assert!(historical.checked_view(&baseline.digest).is_ok());
    assert!(matches!(
        historical.checked_view(&later.digest),
        Err(ptlc_swap_engine::view_history::Error::MissingCheckpoint)
    ));
    drop(historical);
    let archived = retained_files(&root);
    let _read_only = ReadOnlyStores::protect(&root);
    assert_error(
        verify_receipt(&input, &receipt),
        "long_journal_checkpoint_mismatch",
    );
    expect_error(&checkpoint, "journal_tail_mismatch");
    let output = replay(&tail);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        json!({
            "schema":"ptlc-nom-handoff-receipt-replay-v1", "status":"replayed_match",
            "journal_checkpoint":hex(&tail), "journal_phase":"handoff_outcome_unknown",
            "reviewed_checkpoint":hex(&checkpoint), "receipt_digest":hex(&digest),
            "original_sha256":hex(&original_digest), "block_hash":hex(&block_hash),
            "reviewed_head":hex(&head), "action_permission":"none",
        })
    );

    let mut changed = config.clone();
    changed["required_journal_checkpoint"] = json!(hex(&tail));
    write(&changed);
    expect_error(&tail, "required_journal_checkpoint");
    let mut changed = config.clone();
    changed["policy"]["include_credit_evidence"] = json!(true);
    write(&changed);
    expect_error(&tail, "receipt_mismatch");
    let mut changed = config.clone();
    changed["directories"]["view_history"] = json!(root.join("unavailable views"));
    write(&changed);
    expect_error(&tail, "view_history");
    assert!(
        check_handoff_receipt(&input, &receipt, &hex(&tail))
            .status
            .success()
    );
    assert_eq!(retained_files(&root), archived);
}

#[test]
fn retained_long_review_requires_the_budget_and_both_original_identifiers() {
    let root = directory();
    let input = root.join("bound long review.json");
    let (mut config, _) = configure_archives(&root, ArchiveSetup::RetainedLongOriginal);
    let write = |config: &Value| fs::write(&input, serde_json::to_vec(config).unwrap()).unwrap();
    write(&config);
    let inputs =
        cli_config::read::<Value, cli_config::Hex<32>>(&input, "ptlc-nom-resolution-review-v1")
            .unwrap();
    let terms = PreparedTerms::new(&inputs.terms).unwrap();
    let journal = inputs.open_journal(&terms).unwrap();
    let original = journal.review_long_original().unwrap().unwrap();
    drop(journal);

    let pins = json!({"journal_checkpoint":hex(&original.checkpoint),"original_sha256":hex(&original.original_digest),
        "block_hash":hex(&original.block_hash)});
    config["policy"]["retained_long_original"] = pins.clone();
    let archived = retained_files(&root);
    let _read_only = ReadOnlyStores::protect(&root);
    write(&config);
    assert_error(review(&input), "long_confirmation_budget_required");
    config["policy"]["long_confirmation_after_short_seconds"] = json!(5);
    for field in ["original_sha256", "block_hash"] {
        config["policy"]["retained_long_original"] = pins.clone();
        config["policy"]["retained_long_original"][field] = json!("ab".repeat(32));
        write(&config);
        assert_error(review(&input), "long_original_identity_mismatch");
    }
    assert_eq!(retained_files(&root), archived);

    let mut missing = configure(&directory());
    missing["policy"]["retained_long_original"] = pins;
    missing["policy"]["long_confirmation_after_short_seconds"] = json!(5);
    write(&missing);
    assert_error(review(&input), "long_original_unavailable");
}

#[test]
fn retained_long_entry_capture_matches_terms_without_certifying_chain_state() {
    let root = directory();
    let input = root.join("entry review.json");
    let receipt = root.join("entry review receipt.json");
    let request_file = root.join("entry request.json");
    let reply_file = root.join("entry reply.json");
    let (mut config, _) = configure_archives(&root, ArchiveSetup::RetainedLongOriginal);
    let write = |config: &Value| fs::write(&input, serde_json::to_vec(config).unwrap()).unwrap();
    write(&config);
    let inputs =
        cli_config::read::<Value, cli_config::Hex<32>>(&input, "ptlc-nom-resolution-review-v1")
            .unwrap();
    let terms = PreparedTerms::new(&inputs.terms).unwrap();
    let journal = inputs.open_journal(&terms).unwrap();
    let original = journal.review_long_original().unwrap().unwrap();
    drop(journal);

    let vector: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_exchange_v1.json")).unwrap();
    let long = &vector["long"];
    let create = &long["create"];
    let create_data = STANDARD.decode(create["data"].as_str().unwrap()).unwrap();
    let destination = bech32::encode::<bech32::Bech32>(
        bech32::Hrp::parse("z").unwrap(),
        &bytes::<20>(&long["recipient"]),
    )
    .unwrap();
    let request = serde_json::to_vec(&json!({
        "jsonrpc":"2.0", "id":62, "method":"embedded.ptlc.getById", "params":[long["entry_id"]],
    }))
    .unwrap();
    let mut reply = json!({"jsonrpc":"2.0","id":62,"result":{
        "id":long["entry_id"], "timeLocked":create["address"], "tokenStandard":create["tokenStandard"],
        "amount":long["amount"], "expirationTime":long["expires_at"], "pointType":1,
        "pointLock":STANDARD.encode(&create_data[164..]), "destination":destination,
    }});
    let encoded = serde_json::to_vec(&reply).unwrap();
    fs::write(&request_file, &request).unwrap();
    fs::write(&reply_file, &encoded).unwrap();
    let request_sha256 = hex(&Sha256::digest(&request));
    let reply_sha256 = hex(&Sha256::digest(&encoded));
    config["policy"]["retained_long_original"] = json!({
        "journal_checkpoint":hex(&original.checkpoint), "original_sha256":hex(&original.original_digest),
        "block_hash":hex(&original.block_hash), "include_handoff_checks":true,
        "frontier_entry_capture":{"request":request_file,"request_sha256":request_sha256,
            "reply":reply_file,"reply_sha256":reply_sha256},
    });
    config["policy"]["long_confirmation_after_short_seconds"] = json!(5);
    write(&config);
    let archives = retained_files(&root);
    let _read_only = ReadOnlyStores::protect(&root);
    let output = make_receipt(&input);
    assert!(output.status.success());
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    let long_report = &document["payload"]["report"]["retained_long_original"];
    assert_eq!(
        long_report["frontier_entry_capture"],
        json!({
            "status":"matched_terms","scope":"node_account_pool_frontier","chain_binding":"not_established",
            "request_sha256":request_sha256,"reply_sha256":reply_sha256,"action_permission":"none",
        })
    );
    assert_eq!(
        long_report["handoff_checks"]["long_funding"],
        json!({"status":"missing","reason":"long_funding_acceptance_unobserved"})
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains(root.to_str().unwrap()));
    fs::write(&receipt, output.stdout).unwrap();
    assert!(verify_receipt(&input, &receipt).status.success());

    reply["result"]["amount"] = json!("1");
    let changed = serde_json::to_vec(&reply).unwrap();
    fs::write(&reply_file, &changed).unwrap();
    assert_error(verify_receipt(&input, &receipt), "entry_capture_digest");
    config["policy"]["retained_long_original"]["frontier_entry_capture"]["reply_sha256"] =
        json!(hex(&Sha256::digest(&changed)));
    write(&config);
    assert_error(review(&input), "entry_capture_terms");
    assert_eq!(retained_files(&root), archives);
}

#[test]
fn review_binds_the_exact_signed_entry_patch_window_to_its_receipt() {
    let root = directory();
    let input = root.join("entry patches.json");
    let receipt = root.join("entry patch receipt.json");
    let (mut config, _) = configure_archives(&root, ArchiveSetup::RetainedLongOriginal);
    let write = |config: &Value| fs::write(&input, serde_json::to_vec(config).unwrap()).unwrap();
    write(&config);
    let inputs =
        cli_config::read::<Value, cli_config::Hex<32>>(&input, "ptlc-nom-resolution-review-v1")
            .unwrap();
    let terms = PreparedTerms::new(&inputs.terms).unwrap();
    let journal = inputs.open_journal(&terms).unwrap();
    let original = journal.review_long_original().unwrap().unwrap();
    drop(journal);

    let view: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_momentum_view_v1.json")).unwrap();
    let patches: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_momentum_patch_v1.json")).unwrap();
    let entries = signed_entries(&view);
    let pins: Vec<_> = entries.iter().enumerate().map(|(index, row)| {
        let path = root.join(format!("patch {index}.bin"));
        let encoded = patches[row["hash"].as_str().unwrap()].as_str().unwrap();
        let raw: Vec<_> = (0..encoded.len()).step_by(2)
            .map(|at| u8::from_str_radix(&encoded[at..at + 2], 16).unwrap()).collect();
        fs::write(&path, &raw).unwrap();
        json!({"path":path, "height":row["height"], "hash":row["hash"], "sha256":hex(&Sha256::digest(&raw))})
    }).collect();
    config["policy"]["retained_long_original"] = json!({
        "journal_checkpoint":hex(&original.checkpoint), "original_sha256":hex(&original.original_digest),
        "block_hash":hex(&original.block_hash), "include_handoff_checks":true, "entry_patch_window":pins,
    });
    config["policy"]["long_confirmation_after_short_seconds"] = json!(5);
    write(&config);
    let archives = retained_files(&root);
    let _read_only = ReadOnlyStores::protect(&root);
    let output = make_receipt(&input);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    let report = &document["payload"]["report"]["retained_long_original"];
    assert_eq!(
        report["entry_patch_window"],
        json!({
            "status":"unobserved", "scope":"producer_pinned_selected_view",
            "tip":{"height":entries[1]["height"],"hash":entries[1]["hash"]},
            "last_change":null, "patch_count":2,
            "window_sha256":"7022738b01a0835145ca9b05795817b2f42d1f1b7446d488bac354ff3f2162aa",
            "canonicality":"not_established", "finality":"not_established", "action_permission":"none",
        })
    );
    assert_eq!(
        report["handoff_checks"]["long_funding"],
        json!({"status":"missing","reason":"long_funding_acceptance_unobserved"})
    );
    assert!(report["handoff_checks"]["entry"].is_null());
    assert!(!String::from_utf8_lossy(&output.stdout).contains(root.to_str().unwrap()));
    fs::write(&receipt, output.stdout).unwrap();
    assert!(verify_receipt(&input, &receipt).status.success());

    let dumps: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_momentum_snapshot_v1.json"))
            .unwrap();
    let dump = |hash: &Value| {
        let encoded = dumps[hash.as_str().unwrap()].as_str().unwrap();
        (0..encoded.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&encoded[at..at + 2], 16).unwrap())
            .collect::<Vec<_>>()
    };
    let snapshot = root.join("state snapshot.bin");
    fs::write(&snapshot, dump(&view["signed_anchor"]["hash_hex"])).unwrap();
    let baseline_pin = "0bf7c53a153963ded7dd56f1e37e82b8965639bd3f5d4f2e40c4b096040cf7ef";
    fn config_patch(config: &mut Value) -> &mut Value {
        &mut config["policy"]["retained_long_original"]
    }
    config_patch(&mut config)["include_reclaim_lock"] = json!(true);
    config_patch(&mut config)["include_handoff_checks"] = json!(false);
    config_patch(&mut config)["include_entry_handoff_checks"] = json!(true);
    write(&config);
    let output = review(&input);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let patch_only: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        patch_only["retained_long_original"]["entry_patch_window"]["reclaim_lock"],
        json!({"status":"unobserved"})
    );
    let handoff = &patch_only["retained_long_original"]["handoff_checks"];
    assert_eq!(handoff["long_funding"]["status"], "missing");
    assert_eq!(
        handoff["entry"]["current_entry"]["reason"],
        "long_entry_unobserved"
    );
    assert_eq!(
        handoff["entry"]["funding_write"]["reason"],
        "long_create_receive_unobserved"
    );
    assert_eq!(handoff["entry"]["reclaim_policy"]["status"], "unknown");
    assert_eq!(handoff["entry"]["deadline"]["status"], "observed");
    assert_eq!(handoff["entry"]["action_permission"], "none");

    let mut candidate = config.clone();
    config_patch(&mut candidate)["include_entry_handoff_checks"] = json!(false);
    config_patch(&mut candidate)["include_handoff_candidate"] = json!(true);
    write(&candidate);
    let candidate_receipt = root.join("candidate entry receipt.json");
    let output = make_receipt(&input);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    let checks = &document["payload"]["report"]["retained_long_original"]["handoff_checks"];
    assert_eq!(checks["entry"], handoff["entry"]);
    let selected = &checks["selected_view_candidate"];
    assert_eq!(selected["status"], "incomplete");
    let blockers = selected["blockers"].as_array().unwrap();
    for reason in [
        "long_entry_unobserved",
        "long_create_receive_unobserved",
        "long_reclaim_lock_unobserved",
    ] {
        assert!(blockers.iter().any(|check| check["reason"] == reason));
    }
    fs::write(&candidate_receipt, output.stdout).unwrap();
    assert!(verify_receipt(&input, &candidate_receipt).status.success());
    assert_error(verify_receipt(&input, &receipt), "receipt_mismatch");

    config["policy"]["retained_long_original"]["entry_patch_snapshot"] =
        json!({"path":snapshot, "selection_digest":baseline_pin});
    write(&config);
    assert_error(verify_receipt(&input, &receipt), "receipt_mismatch");
    let output = make_receipt(&input);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    let report = &document["payload"]["report"]["retained_long_original"]["entry_patch_window"];
    assert_eq!(report["status"], "anchor_absent");
    assert_eq!(
        report["anchor_snapshot"],
        json!({
            "status":"absent",
            "anchor":{"height":10109301,"hash":view["signed_anchor"]["hash_hex"]},
            "sha256":"1327fe5c64f86eaf0745bbdac1cae4430ad36415c07bbe29e23f5d75d9787a93",
            "selection_digest":baseline_pin, "authority":"not_established", "completeness":"not_established",
        })
    );
    assert_eq!(
        report["reclaim_lock"],
        json!({
            "status":"absent", "source":"anchor_snapshot", "point_type":null,
            "momentum":{"height":10109301,"hash":view["signed_anchor"]["hash_hex"]},
        })
    );
    let handoff =
        &document["payload"]["report"]["retained_long_original"]["handoff_checks"]["entry"];
    assert_eq!(
        handoff["checkpoint"],
        json!({"height":entries[1]["height"],"hash":entries[1]["hash"]})
    );
    assert_eq!(handoff["current_entry"]["status"], "unknown");
    assert_eq!(handoff["current_entry"]["evidence"]["status"], "absent");
    assert_eq!(
        handoff["reclaim_policy"]["reason"],
        "long_reclaim_lock_snapshot_authority_unverified"
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains(root.to_str().unwrap()));
    fs::write(&receipt, output.stdout).unwrap();
    assert!(verify_receipt(&input, &receipt).status.success());

    let mut expired = config.clone();
    config_patch(&mut expired)["include_handoff_candidate"] = json!(true);
    expired["policy"]["reference_time"] = json!(2000);
    expired["policy"]["maximum_age_seconds"] = json!(1500);
    write(&expired);
    let output = review(&input);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let expired: Value = serde_json::from_slice(&output.stdout).unwrap();
    let checks = &expired["retained_long_original"]["handoff_checks"];
    let deadline = "long_entry_expired_at_reference_time";
    assert_eq!(checks["entry"]["deadline"]["reason"], deadline);
    let selected = &checks["selected_view_candidate"];
    assert_eq!(selected["status"], "conflict");
    assert!(
        selected["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| check["reason"] == deadline)
    );

    let window = config_patch(&mut config)["entry_patch_window"].take();
    write(&config);
    assert_error(review(&input), "entry_patch_window_required");
    config_patch(&mut config)["entry_patch_window"] = window;
    write(&config);
    fs::write(&snapshot, dump(&entries[0]["hash"])).unwrap();
    assert_error(verify_receipt(&input, &receipt), "entry_snapshot_digest");
    config_patch(&mut config)["entry_patch_snapshot"]["selection_digest"] =
        json!("79edf73731106bccdb78f8d7a303c6513e5d79a5c202d7bc7640b88888774002");
    write(&config);
    assert_error(review(&input), "entry_snapshot_frontier");
    config_patch(&mut config)
        .as_object_mut()
        .unwrap()
        .remove("entry_patch_snapshot")
        .unwrap();
    write(&config);

    let path = root.join("patch 1.bin");
    fs::write(&path, b"changed").unwrap();
    assert_error(verify_receipt(&input, &receipt), "entry_patch_digest");
    config["policy"]["retained_long_original"]["entry_patch_window"][1]["sha256"] =
        json!(hex(&Sha256::digest(b"changed")));
    write(&config);
    assert_error(review(&input), "entry_patch_commitment");
    config["policy"]["retained_long_original"]["entry_patch_window"]
        .as_array_mut()
        .unwrap()
        .pop()
        .unwrap();
    write(&config);
    assert_error(review(&input), "entry_patch_window");
    assert_eq!(retained_files(&root), archives);
}

#[test]
fn compare_checks_exact_entry_storage_at_the_shared_checkpoint() {
    let view: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_momentum_view_v1.json")).unwrap();
    let patches: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_momentum_patch_v1.json")).unwrap();
    let dumps: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_momentum_snapshot_v1.json"))
            .unwrap();
    let entries = signed_entries(&view);
    let decode = |value: &Value| {
        let text = value.as_str().unwrap();
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect::<Vec<_>>()
    };
    let original_dump = decode(&dumps[view["signed_anchor"]["hash_hex"].as_str().unwrap()]);
    let contract = ptlc_crypto_core::nom_unlock::PTLC_CONTRACT;
    let vector: Value =
        serde_json::from_slice(include_bytes!("../fixtures/nom_exchange_v1.json")).unwrap();
    let entry_id: [u8; 32] = bytes(&vector["long"]["entry_id"]);
    let entry_value: [u8; 288] = bytes(&Value::from(concat!(
        "0000000000000000000000000019e9425dcb7b0d14099922e4909cb12afb0500",
        "0000000000000000000000000000000000000000000001010101010101010101",
        "0000000000000000000000000000000000000000000000000000000000000064",
        "00000000000000000000000000000000000000000000000000000000000007d0",
        "0000000000000000000000000000000000000000000000000000000000000001",
        "00000000000000000000000000000000000000000000000000000000000000e0",
        "00000000000000000000000000a307fb31c7585b6ccb5dc3ddc844e22b14b7aa",
        "0000000000000000000000000000000000000000000000000000000000000020",
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    )));
    let snapshot = |key: &str| {
        let mut lock = [0; 128];
        lock[31] = 1;
        lock[63] = 64;
        lock[95] = 32;
        lock[96..].copy_from_slice(&bytes::<32>(&Value::from(key)));
        // Insert two synthetic storage records at their sorted positions in the frozen dump.
        [
            &original_dump[..3967],
            &[1, 55, 3],
            &contract,
            &[4, 1],
            &entry_id,
            &[0xa0, 2],
            &entry_value,
            &original_dump[3967..4661],
            &[1, 55, 3],
            &contract,
            &[4, 2],
            &entry_id,
            &[0x80, 1],
            &lock,
            &original_dump[4661..],
        ]
        .concat()
    };
    let first_key = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    let other_key = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
    let configure_proof = |root: &Path, source: u8, prefix: bool, pin: &str, dump: &[u8]| {
        let (mut config, _) = configure_archives(
            root,
            ArchiveSetup::CompareRetainedOriginal {
                source: [source; 32],
                prefix,
            },
        );
        let input = root.join("compare entry.json");
        fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
        let inputs =
            cli_config::read::<Value, cli_config::Hex<32>>(&input, "ptlc-nom-resolution-review-v1")
                .unwrap();
        let terms = PreparedTerms::new(&inputs.terms).unwrap();
        let journal = inputs.open_journal(&terms).unwrap();
        let original = journal.review_long_original().unwrap().unwrap();
        let snapshot = root.join("anchor dump.bin");
        fs::write(&snapshot, dump).unwrap();
        let count = if prefix { 1 } else { entries.len() };
        let pins: Vec<_> = entries[..count].iter().enumerate().map(|(index, row)| {
            let path = root.join(format!("patch {index}.bin"));
            let raw = decode(&patches[row["hash"].as_str().unwrap()]);
            fs::write(&path, &raw).unwrap();
            json!({"path":path, "height":row["height"], "hash":row["hash"], "sha256":hex(&Sha256::digest(&raw))})
        }).collect();
        config["policy"]["retained_long_original"] = json!({
            "journal_checkpoint":hex(&original.checkpoint), "original_sha256":hex(&original.original_digest),
            "block_hash":hex(&original.block_hash), "entry_patch_window":pins, "include_reclaim_lock":true,
            "entry_patch_snapshot":{"path":snapshot,"selection_digest":pin},
        });
        config["policy"]["long_confirmation_after_short_seconds"] = json!(5);
        fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
        (input, config)
    };

    let left = directory();
    let right = directory();
    let (left_input, _) = configure_proof(
        &left,
        1,
        false,
        "f9574f16ab74449f8e63190d7c62a19bc801d1893c07783cedf02e57974cd570",
        &snapshot(first_key),
    );
    let (right_input, mut right_config) = configure_proof(
        &right,
        2,
        true,
        "449cfe3bd50f64f5edd1d7cf7797eba974441723a41918a555b29dc20de05361",
        &snapshot(other_key),
    );
    let left_archives = retained_files(&left);
    let right_archives = retained_files(&right);
    let _left_read_only = ReadOnlyStores::protect(&left);
    let _right_read_only = ReadOnlyStores::protect(&right);

    let run = || {
        let output = compare(&left_input, &right_input);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["left_relation_to_right"], "extension");
        assert_eq!(
            report["entry_storage"]["checkpoint"],
            json!({"height":entries[0]["height"],"hash":entries[0]["hash"]})
        );
        assert_eq!(report["entry_storage"]["action_permission"], "none");
        assert_eq!(
            report["entry_storage"]["snapshot_authority"],
            "not_established"
        );
        report
    };
    let mismatch = run();
    assert_eq!(mismatch["entry_storage"]["entry"]["status"], "match");
    let lock = &mismatch["entry_storage"]["reclaim_lock"];
    assert_eq!(lock["status"], "mismatch");
    assert_eq!(
        (
            lock["left"]["status"].as_str(),
            lock["right"]["status"].as_str()
        ),
        (Some("present"), Some("present"))
    );
    assert!(!mismatch.to_string().contains(other_key));
    assert_eq!(
        mismatch["left"]["review"]["retained_long_original"]["entry_patch_window"]["reclaim_lock"]
            ["point_type"],
        "bip340"
    );
    assert_eq!(
        mismatch["right"]["review"]["retained_long_original"]["entry_patch_window"]["reclaim_lock"]
            ["point_type"],
        "bip340"
    );

    fs::write(right.join("anchor dump.bin"), snapshot(first_key)).unwrap();
    right_config["policy"]["retained_long_original"]["entry_patch_snapshot"]["selection_digest"] =
        json!("8111ca26c9e7145023bd55e3c6ccdc340b1a40e0a9991549318552ddf9e71863");
    fs::write(&right_input, serde_json::to_vec(&right_config).unwrap()).unwrap();
    assert_eq!(run()["entry_storage"]["reclaim_lock"]["status"], "match");

    right_config["policy"]["retained_long_original"]["entry_patch_snapshot"] = Value::Null;
    fs::write(&right_input, serde_json::to_vec(&right_config).unwrap()).unwrap();
    let unobserved = run();
    assert_eq!(unobserved["entry_storage"]["entry"]["status"], "unobserved");
    assert_eq!(
        unobserved["entry_storage"]["reclaim_lock"]["status"],
        "unobserved"
    );
    assert_eq!(retained_files(&left), left_archives);
    assert_eq!(retained_files(&right), right_archives);
}

#[test]
fn bitcoin_funding_cli_matches_an_exact_txout_and_refuses_a_different_amount() {
    let root = directory();
    let input = root.join("bitcoin funding.json");
    let vector: Value =
        serde_json::from_slice(include_bytes!("../fixtures/bitcoin_v1b_funding_v1.json")).unwrap();
    let row = &vector["cases"][4];
    let mut config = json!({
        "schema":"ptlc-bitcoin-funding-review-v1", "alice_xonly":vector["alice_xonly"], "bob_xonly":vector["bob_xonly"],
        "amount_sat":vector["amount_sat"], "refund_locktime":row["refund_locktime"], "output_hex":row["output_hex"],
    });
    let run = |config: &Value| {
        fs::write(&input, serde_json::to_vec(config).unwrap()).unwrap();
        Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
            .arg("--bitcoin-funding")
            .arg(&input)
            .output()
            .unwrap()
    };
    let output = run(&config);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains(root.to_str().unwrap()));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report,
        json!({
            "schema":"ptlc-bitcoin-funding-report-v1", "status":"matched_output",
            "output_sha256":hex(&Sha256::digest(bytes::<43>(&row["output_hex"]))),
            "amount_sat":vector["amount_sat"], "refund_locktime":{"kind":"unix_time","value":row["refund_locktime"]},
            "script_pubkey":row["script_pubkey"], "claim_leaf":row["leaf_hashes"][0], "refund_leaf":row["leaf_hashes"][1],
            "transaction_inclusion":"not_established", "unspent_status":"not_established", "action_permission":"none",
        })
    );

    config["amount_sat"] = json!(vector["amount_sat"].as_u64().unwrap() + 1);
    let output = run(&config);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(
        error,
        json!({"schema":"ptlc-bitcoin-funding-error-v1", "code":"bitcoin_output_amount"})
    );
}

#[test]
fn bitcoin_funding_proof_cli_separates_selected_header_membership_from_chain_status() {
    use bitcoin::hex::FromHex;

    let root = directory();
    let input = root.join("bitcoin proof.json");
    let transaction = root.join("transaction.bin");
    let merkle_block = root.join("proof.bin");
    let profile: Value =
        serde_json::from_slice(include_bytes!("../fixtures/bitcoin_v1b_funding_v1.json")).unwrap();
    let vector: Value =
        serde_json::from_slice(include_bytes!("../fixtures/bitcoin_funding_proof_v1.json"))
            .unwrap();
    fs::write(
        &transaction,
        Vec::from_hex(vector["transaction_hex"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    fs::write(
        &merkle_block,
        Vec::from_hex(vector["merkle_block_hex"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let mut config = json!({
        "schema":"ptlc-bitcoin-funding-proof-v1",
        "alice_xonly":profile["alice_xonly"], "bob_xonly":profile["bob_xonly"],
        "refund_locktime":vector["refund_locktime"], "amount_sat":profile["amount_sat"],
        "txid":vector["txid"], "vout":vector["vout"], "raw_transaction":transaction,
        "inclusion":{"block_hash":vector["block_hash"], "merkle_block":merkle_block},
    });
    let run = |config: &Value| {
        fs::write(&input, serde_json::to_vec(config).unwrap()).unwrap();
        Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
            .arg("--bitcoin-funding-proof")
            .arg(&input)
            .output()
            .unwrap()
    };
    let output = run(&config);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains(root.to_str().unwrap()));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema"], "ptlc-bitcoin-funding-proof-report-v1");
    assert_eq!(report["txid"], vector["txid"]);
    assert_eq!(report["vout"], vector["vout"]);
    assert_eq!(
        report["raw_transaction_sha256"],
        vector["raw_transaction_sha256"]
    );
    assert_eq!(report["output_sha256"], vector["output_sha256"]);
    assert_eq!(report["transaction_inclusion"], "matched_selected_header");
    assert_eq!(
        report["inclusion"],
        json!({
            "block_hash":vector["block_hash"], "proof_index":vector["proof_index"], "proof_sha256":vector["merkle_block_sha256"],
        })
    );
    for field in [
        "canonicality",
        "finality",
        "unspent_status",
        "witness_validity",
    ] {
        assert_eq!(report[field], "not_established");
    }
    assert_eq!(report["action_permission"], "none");

    config["inclusion"] = Value::Null;
    let output = run(&config);
    assert!(output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["transaction_inclusion"], "not_established");
    assert_eq!(report["inclusion"], Value::Null);

    config["inclusion"] = json!({"merkle_block":merkle_block});
    assert_proof_error(run(&config), "bitcoin_config_format");

    let window: Value =
        serde_json::from_slice(include_bytes!("../fixtures/bitcoin_refund_context_v1.json"))
            .unwrap();
    let headers = root.join("headers.bin");
    let retained_headers: Vec<u8> = window["headers_hex"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|row| Vec::from_hex(row.as_str().unwrap()).unwrap())
        .collect();
    fs::write(&headers, retained_headers).unwrap();
    config["inclusion"] = json!({"block_hash":vector["block_hash"], "merkle_block":merkle_block});
    config["timing"] = json!({
        "nom_disclosure_time":100, "nom_earliest_expiry":110, "nom_latest_expiry":120,
        "bitcoin_earliest_refund":140, "nom_resolution_seconds":2, "bitcoin_resolution_seconds":10,
        "safety_margin_seconds":2,
    });
    assert_proof_error(run(&config), "bitcoin_timing_requires_header_window");
    config["header_window"] = json!({
        "anchor_hash":window["anchor_hash"], "anchor_height":window["anchor_height"],
        "tip_hash":window["tip_hash"], "headers":headers,
    });
    let output = run(&config);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains(root.to_str().unwrap()));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report["header_window"]["headers_sha256"],
        window["headers_sha256"]
    );
    assert_eq!(
        report["header_window"]["funding_successors"],
        window["funding_successors"]
    );
    assert_eq!(
        report["header_window"]["tip_median_time_past"],
        window["median_time_past"]
    );
    assert_eq!(
        report["header_window"]["refund_clock"],
        json!({
            "clock":"next_block_height", "value":window["next_block_height"],
            "locktime":vector["refund_locktime"], "passed":false,
        })
    );
    assert_eq!(report["timing"]["assumptions"], config["timing"]);
    assert_eq!(report["timing"]["status"], "conditional_fit");
    assert_eq!(
        report["timing"]["cross_chain_clock_binding"],
        "not_established"
    );
    assert_eq!(report["canonicality"], "not_established");
    assert_eq!(report["action_permission"], "none");

    config["timing"]["bitcoin_earliest_refund"] = json!(132);
    let output = run(&config);
    assert!(output.status.success());
    let conflict: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(conflict["timing"]["status"], "conflict");
    assert_eq!(conflict["timing"]["bitcoin_margin_fits"], false);

    let claim: Value =
        serde_json::from_slice(include_bytes!("../fixtures/bitcoin_claim_template_v1.json"))
            .unwrap();
    let row = &claim["cases"][0];
    let template = root.join("claim.bin");
    fs::write(
        &template,
        Vec::from_hex(row["transaction_hex"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    config["claim_template"] = json!({
        "raw_transaction":template, "recipient_output_key":row["recipient_output_key"], "fee_sat":row["fee_sat"],
    });
    let output = run(&config);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains(root.to_str().unwrap()));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report["claim_template"],
        json!({
            "status":"matched_unsigned_template", "txid":row["txid"],
            "raw_template_sha256":row["raw_template_sha256"],
            "recipient_output_key":row["recipient_output_key"],
            "recipient_amount_sat":row["recipient_amount_sat"], "fee_sat":row["fee_sat"],
            "claim_leaf":claim["claim_leaf"], "sighash_type":"default", "sighash":row["sighash"],
            "signature_validity":"not_established", "relay_policy":"not_established", "action_permission":"none",
        })
    );
    assert_eq!(report["timing"]["status"], "conflict");
    config["claim_template"]["fee_sat"] = json!(row["fee_sat"].as_u64().unwrap() + 1);
    assert_proof_error(run(&config), "bitcoin_claim_fee");
    config["claim_template"]["fee_sat"] = row["fee_sat"].clone();

    let presignatures: Value = serde_json::from_slice(include_bytes!(
        "../fixtures/bitcoin_claim_presignature_v1.json"
    ))
    .unwrap();
    let pre = &presignatures["cases"][0];
    config["claim_template"]["alice_pre_signature"] = json!({
        "expected_adaptor_point":pre["expected_adaptor_point"], "wire_hex":pre["wire_hex"],
    });
    let output = run(&config);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let reported = String::from_utf8(output.stdout).unwrap();
    assert!(!reported.contains(pre["wire_hex"].as_str().unwrap()));
    let report: Value = serde_json::from_str(&reported).unwrap();
    assert_eq!(
        report["claim_template"]["alice_pre_signature"],
        json!({
            "status":"verified_for_template",
            "alice_xonly":presignatures["alice_xonly"],
            "adaptor_point":pre["expected_adaptor_point"],
            "wire_sha256":pre["wire_sha256"],
        })
    );
    assert_eq!(
        report["claim_template"]["signature_validity"],
        "not_established"
    );
    assert_eq!(report["claim_template"]["action_permission"], "none");

    let point_locks: Value =
        serde_json::from_slice(include_bytes!("../fixtures/bitcoin_nom_point_lock_v1.json"))
            .unwrap();
    let selected_lock = &point_locks["cases"][0];
    let create_block = root.join("nom-create.json");
    fs::write(
        &create_block,
        selected_lock["create_block_json"].as_str().unwrap(),
    )
    .unwrap();
    config["claim_template"]["alice_pre_signature"]["nom_point_lock"] = json!({
        "chain_id":point_locks["chain_id"], "entry_id":selected_lock["entry_id"],
        "funder":point_locks["funder"], "recipient":point_locks["recipient"],
        "expires_at":point_locks["expires_at"], "token":point_locks["token"], "amount":point_locks["amount"],
        "create_block":create_block, "create_sha256":selected_lock["create_sha256"],
    });
    let output = run(&config);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains(root.to_str().unwrap()));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let entry = &report["claim_template"]["alice_pre_signature"]["nom_point_lock"];
    assert_eq!(entry["status"], "matched_account_signed_create");
    assert_eq!(entry["capture_sha256"], selected_lock["create_sha256"]);
    assert_eq!(entry["entry_id"], selected_lock["entry_id"]);
    assert_eq!(entry["recipient"], point_locks["recipient"]);
    assert_eq!(entry["point_type"], 2);
    assert_eq!(entry["confirmation"], "not_established");
    assert_eq!(entry["receive_execution"], "not_established");
    assert_eq!(report["claim_template"]["action_permission"], "none");
    let mut unlock_check = config.clone();
    let lock = &mut unlock_check["claim_template"]["alice_pre_signature"]["nom_point_lock"];
    lock["observed_unlock"] = json!({"block":create_block,"block_hash":selected_lock["entry_id"],"sha256":"00".repeat(32)});
    assert_proof_error(run(&unlock_check), "bitcoin_nom_unlock_digest");
    let lock = &mut unlock_check["claim_template"]["alice_pre_signature"]["nom_point_lock"];
    lock["observed_unlock"]["sha256"] = selected_lock["create_sha256"].clone();
    assert_proof_error(run(&unlock_check), "bitcoin_nom_unlock_account_profile");

    let mut changed_send: Value =
        serde_json::from_str(selected_lock["create_block_json"].as_str().unwrap()).unwrap();
    changed_send["amount"] = json!("0");
    let changed_send = serde_json::to_vec(&changed_send).unwrap();
    let changed_path = root.join("changed-nom-send.json");
    fs::write(&changed_path, &changed_send).unwrap();
    let unlock = &mut unlock_check["claim_template"]["alice_pre_signature"]["nom_point_lock"]["observed_unlock"];
    unlock["block"] = json!(changed_path);
    unlock["sha256"] = json!(hex(&Sha256::digest(&changed_send)));
    assert_proof_error(
        run(&unlock_check),
        "bitcoin_nom_unlock_account_authorization",
    );
    unlock_check["claim_template"]["alice_pre_signature"]["nom_point_lock"]["observed_unlock"]["confirmation"] =
        json!({});
    assert_proof_error(
        run(&unlock_check),
        "bitcoin_nom_unlock_requires_pinned_view",
    );
    config["claim_template"]["alice_pre_signature"]["nom_point_lock"]["recipient"] =
        point_locks["funder"].clone();
    assert_proof_error(run(&config), "bitcoin_nom_create_arguments");

    let wrong = &presignatures["cases"][2];
    config["claim_template"]["alice_pre_signature"] = json!({
        "expected_adaptor_point":wrong["expected_adaptor_point"], "wire_hex":wrong["wire_hex"],
    });
    assert_proof_error(run(&config), "bitcoin_claim_presignature");

    let witness: Value =
        serde_json::from_slice(include_bytes!("../fixtures/bitcoin_claim_witness_v1.json"))
            .unwrap();
    let signed = root.join("signed-claim.bin");
    fs::write(
        &signed,
        Vec::from_hex(witness["transaction_hex"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let block = root.join("claim-block.bin");
    fs::write(
        &block,
        Vec::from_hex(witness["block_hex"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let verified_pre =
        &presignatures["cases"][witness["matching_pre_signature_case"].as_u64().unwrap() as usize];
    config["claim_template"]["alice_pre_signature"] = json!({
        "expected_adaptor_point":verified_pre["expected_adaptor_point"], "wire_hex":verified_pre["wire_hex"],
    });
    config["claim_template"]["observed_claim"] = json!({
        "raw_transaction":signed, "sha256":witness["transaction_sha256"],
    });
    let observed = |config: &Value| {
        let output = run(config);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let serialized = String::from_utf8(output.stdout).unwrap();
        assert!(!serialized.contains(root.to_str().unwrap()));
        assert!(!serialized.contains(witness["transaction_hex"].as_str().unwrap()));
        let report: Value = serde_json::from_str(&serialized).unwrap();
        report["claim_template"]["observed_claim"].clone()
    };
    let review = observed(&config);
    assert_eq!(review["status"], "verified_claim_signatures");
    assert_eq!(review["alice_pre_signature_nonce"], "matched");
    assert!(review.get("alice_adaptor_completion").is_none());
    assert_eq!(review["txid"], witness["txid"]);
    assert_eq!(review["wtxid"], witness["wtxid"]);
    assert_eq!(review["witness_inclusion"], "not_established");
    assert_eq!(review["action_permission"], "none");
    config["claim_template"]["observed_claim"]["verify_adaptor_completion"] = json!(true);
    let linked = observed(&config);
    assert_eq!(
        linked["alice_adaptor_completion"],
        "verified_for_selected_point"
    );
    assert_eq!(linked["witness_inclusion"], "not_established");
    assert_eq!(linked["action_permission"], "none");
    let receipt = Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
        .arg("--bitcoin-receipt")
        .arg(&input)
        .output()
        .unwrap();
    assert!(receipt.status.success());
    let receipt: Value = serde_json::from_slice(&receipt.stdout).unwrap();
    assert_eq!(
        receipt["payload"]["report"]["claim_template"]["observed_claim"],
        linked
    );
    let mut unpinned = config.clone();
    unpinned["claim_template"]["alice_pre_signature"] = Value::Null;
    assert_proof_error(
        run(&unpinned),
        "bitcoin_claim_adaptor_completion_requires_pre_signature",
    );
    config["claim_template"]["observed_claim"]["inclusion"] = json!({
        "block_hash":witness["block_hash"], "raw_block":block, "sha256":witness["block_sha256"],
    });
    let review = observed(&config);
    assert_eq!(review["witness_inclusion"], "matched_selected_header");
    assert_eq!(review["canonicality"], "not_established");
    assert_eq!(review["finality"], "not_established");
    assert_eq!(
        review["inclusion"],
        json!({
            "block_hash":witness["block_hash"], "transaction_index":witness["block_index"],
            "raw_block_sha256":witness["block_sha256"],
        })
    );
    assert_eq!(
        review["selected_window"]["status"],
        "claim_outside_selected_window"
    );
    fs::write(
        &signed,
        Vec::from_hex(witness["alternate_transaction_hex"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    assert_proof_error(run(&config), "bitcoin_claim_capture_digest");
    config["claim_template"]["observed_claim"]["sha256"] =
        witness["alternate_transaction_sha256"].clone();
    assert_proof_error(run(&config), "bitcoin_claim_block_witness_mismatch");
    config["claim_template"]["observed_claim"]["inclusion"] = Value::Null;
    let review = observed(&config);
    assert_eq!(review["alice_pre_signature_nonce"], "different");
    assert_eq!(review["alice_adaptor_completion"], "different_nonce");
    assert_eq!(review["wtxid"], witness["alternate_wtxid"]);
    assert!(review.get("selected_window").is_none());

    let order: Value =
        serde_json::from_slice(include_bytes!("../fixtures/bitcoin_claim_order_v1.json")).unwrap();
    let write_hex = |path: &Path, field: &Value| {
        fs::write(path, Vec::from_hex(field.as_str().unwrap()).unwrap()).unwrap();
    };
    write_hex(&signed, &witness["transaction_hex"]);
    config["claim_template"]["observed_claim"]["sha256"] = witness["transaction_sha256"].clone();
    for (name, funding_index_in_claim_block) in [
        ("later", None),
        ("before", None),
        ("same", Some(1)),
        ("reversed", Some(2)),
        ("conflict", Some(1)),
    ] {
        let case = &order["cases"][name];
        let fund = &order["funding"][case["funding"].as_str().unwrap()];
        let claim = &order["claim"][case["claim"].as_str().unwrap()];
        write_hex(&merkle_block, &fund["hex"]);
        write_hex(&block, &claim["hex"]);
        write_hex(&headers, &case["headers_hex"]);
        config["inclusion"]["block_hash"] = fund["block_hash"].clone();
        config["header_window"]["anchor_hash"] = case["anchor_hash"].clone();
        config["header_window"]["anchor_height"] = case["anchor_height"].clone();
        config["header_window"]["tip_hash"] = case["tip_hash"].clone();
        config["claim_template"]["observed_claim"]["inclusion"] = json!({
            "block_hash":claim["block_hash"], "raw_block":block, "sha256":claim["sha256"],
        });
        let report = observed(&config);
        let (status, order) = match case["expected_order"].as_str().unwrap() {
            order @ ("later_block" | "same_block") => ("ordered", Some(order)),
            "before_funding" => ("claim_before_funding", None),
            "conflicting_funding_position" => ("conflicting_funding_position", None),
            other => panic!("unexpected test order {other}"),
        };
        assert_eq!(
            report["selected_window"],
            json!({
                "scope":"selected_linked_window", "headers_sha256":case["headers_sha256"],
                "funding_height":case["funding_height"], "claim_height":case["claim_height"],
                "claim_successors":case["claim_successors"], "funding_index_in_claim_block":funding_index_in_claim_block,
                "status":status, "order":order,
            }),
            "{name}"
        );
        assert_eq!(report["finality"], "not_established");
        assert_eq!(report["action_permission"], "none");
    }

    config["inclusion"] = Value::Null;
    assert_proof_error(run(&config), "bitcoin_header_window_requires_inclusion");
}

#[test]
fn bitcoin_full_block_archive_requires_complete_coverage_and_reports_exact_spend_references() {
    use bitcoin::{
        Block, Witness,
        consensus::{deserialize, serialize},
        hex::FromHex,
    };

    let root = directory();
    let input = root.join("funding-archive.json");
    let vector: Value = serde_json::from_slice(include_bytes!(
        "../fixtures/bitcoin_funding_spend_archive_v1.json"
    ))
    .unwrap();
    let refunds: Value =
        serde_json::from_slice(include_bytes!("../fixtures/bitcoin_refund_witness_v1.json"))
            .unwrap();
    let claim_funding: Value =
        serde_json::from_slice(include_bytes!("../fixtures/bitcoin_funding_proof_v1.json"))
            .unwrap();
    let claims: Value =
        serde_json::from_slice(include_bytes!("../fixtures/bitcoin_claim_template_v1.json"))
            .unwrap();
    let claim: Value =
        serde_json::from_slice(include_bytes!("../fixtures/bitcoin_claim_witness_v1.json"))
            .unwrap();
    let write = |name: &str, field: &Value| {
        let path = root.join(name);
        fs::write(&path, Vec::from_hex(field.as_str().unwrap()).unwrap()).unwrap();
        path
    };
    let run = |config: &Value| {
        fs::write(&input, serde_json::to_vec(config).unwrap()).unwrap();
        Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
            .arg("--bitcoin-funding-proof")
            .arg(&input)
            .output()
            .unwrap()
    };
    let report = |config: &Value| {
        let output = run(config);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let serialized = String::from_utf8(output.stdout).unwrap();
        assert!(!serialized.contains(root.to_str().unwrap()));
        assert!(!serialized.contains(refunds["profiles"]["time"]["refund_hex"].as_str().unwrap()));
        assert!(!serialized.contains(claim["transaction_hex"].as_str().unwrap()));
        serde_json::from_str::<Value>(&serialized).unwrap()
    };
    for (name, case) in vector["cases"].as_object().unwrap() {
        let archive = case["archive"].as_array().unwrap();
        let pins: Vec<_> = archive.iter().map(|block| json!({
            "height":block["height"],"block_hash":block["hash"],"sha256":block["sha256"],
            "raw_block":write(&format!("block-{}.bin",block["height"].as_u64().unwrap()), &block["hex"]),
        })).collect();
        let profile = case["profile"].as_str().unwrap_or("time");
        let (funding_hex, locktime, txid, vout) = if profile == "claim" {
            (
                &claim_funding["transaction_hex"],
                &claim_funding["refund_locktime"],
                &claim_funding["txid"],
                &claim_funding["vout"],
            )
        } else {
            let refund = &refunds["profiles"][profile];
            (
                &refund["funding_hex"],
                &refund["locktime"],
                &refund["txid"],
                &refund["vout"],
            )
        };
        let funding = write("funding.bin", funding_hex);
        let mut config = json!({
            "schema":"ptlc-bitcoin-funding-proof-v1",
            "alice_xonly":refunds["alice_xonly"],"bob_xonly":refunds["bob_xonly"],"amount_sat":refunds["amount_sat"],
            "refund_locktime":locktime,"txid":txid,"vout":vout,"raw_transaction":funding,
            "inclusion":{
                "block_hash":archive[0]["hash"],"merkle_block":write("funding-proof.bin", &case["funding_merkle_hex"]),
            },
            "header_window":{
                "headers":write("headers.bin", &case["headers_hex"]),"anchor_hash":vector["genesis_hash"],
                "anchor_height":0,"tip_hash":case["tip_hash"],"validation":case["validation"].as_str().unwrap_or("bitcoin_core_regtest"),
                "block_archive":pins,
            },
        });
        if profile == "claim" {
            let template = &claims["cases"][0];
            config["claim_template"] = json!({
                "raw_transaction":write("claim-template.bin", &template["transaction_hex"]),
                "recipient_output_key":template["recipient_output_key"], "fee_sat":template["fee_sat"],
                "observed_claim":{
                    "raw_transaction":write("claim.bin", &claim["transaction_hex"]), "sha256":claim["transaction_sha256"],
                },
            });
        } else {
            let refund = &refunds["profiles"][profile];
            config["observed_refund"] = json!({
                "recipient_output_key":refund["recipient_output_key"],"fee_sat":refund["fee_sat"],
                "raw_transaction":write("refund.bin", &refund["refund_hex"]),"sha256":refund["refund_sha256"],
            });
        }
        let reviewed = report(&config);
        assert_eq!(
            reviewed["funding_spend_scan"],
            json!({
                "status":case["status"],"scope":"funding_to_selected_tip","funding_height":1,
                "tip":{"hash":case["tip_hash"],"height":archive.len()},"header_window_sha256":case["headers_sha256"],
                "archive_sha256":case["archive_sha256"],"block_count":archive.len(),"spends":case["spends"],
                "canonicality":"not_established","finality":"not_established","utxo_status":"not_established",
                "action_permission":"none",
            }),
            "{name}"
        );
        assert_eq!(reviewed["unspent_status"], "not_established");
        let expected = match name.as_str() {
            "no_spend" => "no_spend_observed_in_complete_archive",
            "known_claim" => "claim_observed_in_complete_archive",
            "known_refund" => "refund_observed_in_complete_archive",
            "reincluded" => "refund_observed_in_complete_archive",
            "locked_refund" => "refund_locked_at_inclusion",
            "missing_clock" => "refund_clock_not_established",
            "different_witness" => "different_witness_for_known_transaction",
            "competing" => "conflicting_spends_in_selected_window",
            "before_funding" => "spend_before_funding",
            _ => panic!("unexpected archive test {name}"),
        };
        let resolution = &reviewed["spend_resolution"];
        assert_eq!(resolution["status"], expected, "{name}");
        assert_eq!(resolution["source"], "complete_funding_block_archive");
        assert_eq!(resolution["archive_sha256"], case["archive_sha256"]);
        assert_eq!(resolution["selected_window"]["tip_hash"], case["tip_hash"]);
        assert_eq!(resolution["outpoint"], json!({"txid":txid,"vout":vout}));
        assert_eq!(resolution["canonicality"], "not_established");
        assert_eq!(resolution["finality"], "not_established");
        assert_eq!(resolution["action_permission"], "none");
        match name.as_str() {
            "known_refund" | "reincluded" => assert_eq!(
                resolution["refund_inclusion_clock"],
                json!({
                    "kind":"previous_median_time_past","value":1_296_689_202u64,"locktime":locktime,
                })
            ),
            "locked_refund" => assert_eq!(
                resolution["refund_inclusion_clock"],
                json!({
                    "kind":"including_block_height","value":2,"locktime":locktime,
                })
            ),
            _ => assert!(resolution.get("refund_inclusion_clock").is_none()),
        }
        if name == "known_claim" {
            assert!(
                reviewed["claim_template"]["observed_claim"]
                    .get("adaptor_completion_placement")
                    .is_none()
            );
            assert!(reviewed.get("cross_chain_settlement").is_none());
            let presignatures: Value = serde_json::from_slice(include_bytes!(
                "../fixtures/bitcoin_claim_presignature_v1.json"
            ))
            .unwrap();
            let pre = &presignatures["cases"]
                [claim["matching_pre_signature_case"].as_u64().unwrap() as usize];
            config["claim_template"]["alice_pre_signature"] = json!({
                "expected_adaptor_point":pre["expected_adaptor_point"],"wire_hex":pre["wire_hex"],
            });
            config["claim_template"]["observed_claim"]["verify_completion_placement"] = json!(true);
            assert_proof_error(
                run(&config),
                "bitcoin_claim_placement_requires_adaptor_completion",
            );
            config["claim_template"]["observed_claim"]["verify_adaptor_completion"] = json!(true);
            let mut missing_nom = config.clone();
            missing_nom["cross_chain_settlement"] =
                json!({"minimum_bitcoin_successors":1,"minimum_nom_successors":1});
            assert_proof_error(
                run(&missing_nom),
                "bitcoin_cross_chain_settlement_nom_required",
            );
            let checked = report(&config);
            let placement =
                &checked["claim_template"]["observed_claim"]["adaptor_completion_placement"];
            assert_eq!(placement["status"], "verified_in_selected_archive");
            assert_eq!(placement["archive_sha256"], case["archive_sha256"]);
            assert_eq!(placement["headers_sha256"], case["headers_sha256"]);
            assert_eq!(
                placement["position"],
                json!({
                    "block_hash":case["spends"][0]["block_hash"],"height":2,"transaction_index":1,"input_index":0,
                    "txid":claim["txid"],"wtxid":claim["wtxid"],"funding_order":"later_block","successors":1,
                })
            );
            assert_eq!(
                placement["refund_lock_at_inclusion"],
                json!({
                    "status":"locked","clock":{"kind":"including_block_height","value":2,"locktime":locktime},
                })
            );
            assert_eq!(placement["canonicality"], "not_established");
            assert_eq!(placement["finality"], "not_established");
            assert_eq!(placement["action_permission"], "none");
            let receipt = Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
                .arg("--bitcoin-receipt")
                .arg(&input)
                .output()
                .unwrap();
            assert!(receipt.status.success());
            let receipt: Value = serde_json::from_slice(&receipt.stdout).unwrap();
            assert_eq!(
                &receipt["payload"]["report"]["claim_template"]["observed_claim"]["adaptor_completion_placement"],
                placement
            );

            let mut missing_archive = config.clone();
            missing_archive["header_window"]["block_archive"] = Value::Null;
            assert_proof_error(
                run(&missing_archive),
                "bitcoin_claim_completion_requires_archive",
            );
            missing_archive["header_window"] = Value::Null;
            assert_proof_error(
                run(&missing_archive),
                "bitcoin_claim_completion_requires_archive",
            );

            let earlier_path = root.join("earlier-headers.bin");
            let header_bytes = Vec::from_hex(case["headers_hex"].as_str().unwrap()).unwrap();
            fs::write(&earlier_path, &header_bytes[..2 * 80]).unwrap();
            let mut earlier = config.clone();
            earlier["header_window"]["headers"] = json!(earlier_path);
            earlier["header_window"]["tip_hash"] = archive[0]["hash"].clone();
            earlier["header_window"]["block_archive"]
                .as_array_mut()
                .unwrap()
                .truncate(1);
            let earlier_review = report(&earlier);
            let absent =
                &earlier_review["claim_template"]["observed_claim"]["adaptor_completion_placement"];
            assert_eq!(absent["status"], "claim_not_observed_in_archive");
            assert_eq!(absent["position"], Value::Null);

            let store = root.join("claim-witness-history");
            private_directory(&store);
            let save = |name: &str, value: &Value| {
                let path = root.join(name);
                fs::write(&path, serde_json::to_vec(value).unwrap()).unwrap();
                path
            };
            let proof_paths = [
                save("placed-claim-proof.json", &config),
                save("displaced-claim-proof.json", &earlier),
                save("absent-claim-proof.json", &{
                    let mut without_capture = earlier.clone();
                    without_capture["claim_template"]
                        .as_object_mut()
                        .unwrap()
                        .remove("observed_claim");
                    without_capture
                }),
            ];
            let history = |command: &str, path: &Path| {
                let output = Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
                    .arg(command)
                    .arg(&store)
                    .arg(path)
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );
                let result = String::from_utf8(output.stdout).unwrap();
                assert!(!result.contains(root.to_str().unwrap()));
                assert!(!result.contains(claim["transaction_hex"].as_str().unwrap()));
                serde_json::from_str::<Value>(&result).unwrap()
            };
            let append = |head: &Value, previous: &Path, next: &Path| {
                let path = save(
                    "claim-witness-append.json",
                    &json!({
                        "schema":"ptlc-bitcoin-history-append-v1","expected_head":head["head"]["checkpoint"],
                        "previous_proof":previous,"next_proof":next,
                    }),
                );
                history("--bitcoin-history-append", &path)
            };
            let init = history("--bitcoin-history-init", &proof_paths[0]);
            let displaced = append(&init, &proof_paths[0], &proof_paths[1]);
            let binding = json!({
                "claim_template_sha256":checked["claim_template"]["raw_template_sha256"],
                "alice_pre_signature_sha256":pre["wire_sha256"],"adaptor_point":pre["expected_adaptor_point"],
            });
            let mut replay = json!({"schema":"ptlc-bitcoin-history-replay-v1","required_head":displaced["head"]["checkpoint"],
                "proofs":proof_paths[..2],"witness_binding":binding});
            let replay_path = "claim-witness-replay.json";
            let checked = history("--bitcoin-history-replay", &save(replay_path, &replay));
            let witness = &checked["witness_history"];
            assert_eq!(witness["matching_proofs"], 2);
            assert_eq!(
                witness["bitcoin"]["first_verified_input"]["proof_receipt_digest"],
                receipt["digest"]
            );
            assert_eq!(
                witness["bitcoin"]["first_verified_input"]["capture"]["wtxid"],
                claim["wtxid"]
            );
            assert_eq!(
                witness["bitcoin"]["first_verified_input"]["capture"]["archive_position"]["height"],
                2
            );
            assert_eq!(
                witness["bitcoin"]["head_verified_input"]["capture"]["archive_position"],
                Value::Null
            );

            let head = append(&displaced, &proof_paths[1], &proof_paths[2]);
            replay["required_head"] = head["head"]["checkpoint"].clone();
            replay["proofs"] = json!(proof_paths);
            let log = store.join("bitcoin-evidence-history-v1.log");
            let bytes_before = fs::read(&log).unwrap();
            let reviewed = history("--bitcoin-history-replay", &save(replay_path, &replay));
            let trace = &reviewed["witness_history"];
            assert_eq!(trace["status"], "witness_verified_in_replayed_inputs");
            assert_eq!(trace["matching_proofs"], 3);
            assert_eq!(trace["bitcoin"]["verified_input_count"], 2);
            assert_eq!(
                trace["bitcoin"]["first_verified_input"],
                witness["bitcoin"]["first_verified_input"]
            );
            assert_eq!(trace["bitcoin"]["head_verified_input"], Value::Null);
            assert_eq!(trace["public_dissemination"], "not_established");
            assert_eq!(trace["action_permission"], "none");
            let emitted = Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
                .arg("--bitcoin-history-replay-receipt")
                .arg(&store)
                .arg(root.join(replay_path))
                .output()
                .unwrap();
            assert!(
                emitted.status.success(),
                "{}",
                String::from_utf8_lossy(&emitted.stderr)
            );
            let serialized = String::from_utf8(emitted.stdout).unwrap();
            assert!(!serialized.contains(root.to_str().unwrap()));
            assert!(!serialized.contains(claim["transaction_hex"].as_str().unwrap()));
            let replay_receipt: Value = serde_json::from_str(&serialized).unwrap();
            assert_eq!(replay_receipt["payload"]["report"], reviewed);
            assert_eq!(
                replay_receipt["payload"]["log_sha256"],
                hex(&Sha256::digest(&bytes_before))
            );
            let receipt_path = root.join("claim-witness-replay-receipt.json");
            fs::write(&receipt_path, serialized.as_bytes()).unwrap();
            let verify_replay = || {
                Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
                    .arg("--verify-bitcoin-history-replay-receipt")
                    .arg(&store)
                    .arg(root.join(replay_path))
                    .arg(&receipt_path)
                    .output()
                    .unwrap()
            };
            let verification = verify_replay();
            assert!(
                verification.status.success(),
                "{}",
                String::from_utf8_lossy(&verification.stderr)
            );
            assert_eq!(
                serde_json::from_slice::<Value>(&verification.stdout).unwrap(),
                json!({
                    "schema":"ptlc-bitcoin-evidence-history-replay-receipt-check-v1",
                    "verified":true,"receipt_digest":replay_receipt["digest"],
                })
            );
            replay.as_object_mut().unwrap().remove("witness_binding");
            let legacy_replay = history("--bitcoin-history-replay", &save(replay_path, &replay));
            assert!(legacy_replay.get("witness_history").is_none());
            let omitted = verify_replay();
            assert_eq!(omitted.status.code(), Some(1));
            assert!(omitted.stdout.is_empty());
            assert_eq!(
                serde_json::from_slice::<Value>(&omitted.stderr).unwrap(),
                json!({"schema":"ptlc-bitcoin-evidence-history-error-v1","code":"receipt_mismatch"})
            );
            assert_eq!(fs::read(receipt_path).unwrap(), serialized.as_bytes());
            assert_eq!(fs::read(log).unwrap(), bytes_before);

            let compare_proofs = |flag: &str, left: &Value, right: &Value| {
                let left_path = root.join("completion-left.json");
                let right_path = root.join("completion-right.json");
                fs::write(&left_path, serde_json::to_vec(left).unwrap()).unwrap();
                fs::write(&right_path, serde_json::to_vec(right).unwrap()).unwrap();
                Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
                    .arg(flag)
                    .arg(left_path)
                    .arg(right_path)
                    .output()
                    .unwrap()
            };
            let compared = |flag: &str, left: &Value, right: &Value| {
                let output = compare_proofs(flag, left, right);
                assert!(
                    output.status.success(),
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );
                let result = String::from_utf8(output.stdout).unwrap();
                assert!(!result.contains(root.to_str().unwrap()));
                serde_json::from_str::<Value>(&result).unwrap()
            };
            let legacy = compared("--bitcoin-compare", &config, &earlier);
            assert!(legacy.get("adaptor_completion").is_none());
            assert!(legacy.get("cross_chain_settlement").is_none());
            let mut linked = config.clone();
            linked["claim_template"]["observed_claim"]["compare_completion_placement"] =
                json!(true);
            let partial = compared("--bitcoin-compare", &linked, &earlier);
            assert_eq!(
                partial["adaptor_completion"],
                json!({"status":"both_completion_observations_required"})
            );
            let same = compared("--bitcoin-compare", &linked, &linked);
            assert_eq!(
                same["adaptor_completion"]["placement_relation"],
                "same_position"
            );
            earlier["claim_template"]["observed_claim"]["compare_completion_placement"] =
                json!(true);
            let earlier_result = compared("--bitcoin-compare", &linked, &earlier);
            assert_eq!(earlier_result["relation"], "right_tip_is_ancestor");
            let evidence = &earlier_result["adaptor_completion"];
            assert_eq!(
                evidence["placement_relation"],
                "verified_position_only_in_left"
            );
            assert_eq!(evidence["linked_completion_verified_in_inputs"], true);
            assert_eq!(evidence["left"]["position"]["wtxid"], claim["wtxid"]);
            assert_eq!(evidence["right"]["position"], Value::Null);
            assert_eq!(evidence["right"]["linked_completion_verified"], true);
            assert_eq!(evidence["public_disclosure_time"], "not_established");
            assert_eq!(evidence["action_permission"], "none");
            let opposite = compared("--bitcoin-compare", &earlier, &linked);
            assert_eq!(
                opposite["adaptor_completion"]["placement_relation"],
                "verified_position_only_in_right"
            );
            let receipt = compared("--bitcoin-comparison-receipt", &linked, &earlier);
            assert_eq!(
                &receipt["payload"]["report"]["adaptor_completion"],
                evidence
            );

            let original_block = fs::read(root.join("block-2.bin")).unwrap();
            let mut reincluded: Block = deserialize(&original_block).unwrap();
            reincluded.header.time += 1;
            for nonce in 0..64 {
                reincluded.header.nonce = nonce;
                if reincluded
                    .header
                    .target()
                    .is_met_by(reincluded.block_hash())
                {
                    break;
                }
            }
            assert!(
                reincluded
                    .header
                    .target()
                    .is_met_by(reincluded.block_hash())
            );
            let reincluded_hash = reincluded.block_hash().to_string();
            let mut other_headers = header_bytes[..2 * 80].to_vec();
            other_headers.extend(serialize(&reincluded.header));
            let other_headers_path = root.join("reincluded-claim-headers.bin");
            fs::write(&other_headers_path, other_headers).unwrap();
            let other_block_path = root.join("reincluded-claim-block.bin");
            let other_block = serialize(&reincluded);
            fs::write(&other_block_path, &other_block).unwrap();
            let mut other = linked.clone();
            other["header_window"]["headers"] = json!(other_headers_path);
            other["header_window"]["tip_hash"] = json!(reincluded_hash);
            let blocks = other["header_window"]["block_archive"]
                .as_array_mut()
                .unwrap();
            blocks.truncate(2);
            blocks[1] = json!({"height":2,"block_hash":reincluded_hash,"raw_block":other_block_path,
                "sha256":hex(&Sha256::digest(&other_block))});
            let reinclusion = compared("--bitcoin-compare", &linked, &other);
            assert_eq!(reinclusion["relation"], "diverged");
            let evidence = &reinclusion["adaptor_completion"];
            assert_eq!(
                evidence["placement_relation"],
                "same_witness_different_position"
            );
            assert_eq!(evidence["right"]["position"]["block_hash"], reincluded_hash);
            assert_eq!(evidence["right"]["position"]["wtxid"], claim["wtxid"]);

            let other_pre = &presignatures["cases"][0];
            earlier["claim_template"]["alice_pre_signature"] = json!({
                "expected_adaptor_point":other_pre["expected_adaptor_point"],"wire_hex":other_pre["wire_hex"],
            });
            let mismatch = compare_proofs("--bitcoin-compare", &linked, &earlier);
            assert_eq!(mismatch.status.code(), Some(1));
            assert!(mismatch.stdout.is_empty());
            assert_eq!(
                serde_json::from_slice::<Value>(&mismatch.stderr).unwrap(),
                json!({"schema":"ptlc-bitcoin-view-comparison-error-v1","code":"bitcoin_compare_completion_binding"})
            );

            config["claim_template"]["observed_claim"]["raw_transaction"] = json!(write(
                "different-claim-witness.bin",
                &claim["alternate_transaction_hex"]
            ));
            config["claim_template"]["observed_claim"]["sha256"] =
                claim["alternate_transaction_sha256"].clone();
            let alternate = report(&config);
            let placement =
                &alternate["claim_template"]["observed_claim"]["adaptor_completion_placement"];
            assert_eq!(placement["status"], "different_nonce");
            assert_eq!(placement["position"], Value::Null);
            assert_eq!(
                alternate["spend_resolution"]["status"],
                "different_witness_for_known_transaction"
            );
        }
        if name == "known_refund" {
            let outside = &refunds["cases"]["time_passed"];
            config["observed_refund"]["inclusion"] = json!({
                "raw_block":write("off-window-refund.bin", &outside["refund_block_hex"]),
                "block_hash":outside["refund_block_hash"],"sha256":outside["refund_block_sha256"],
            });
            let alternate = report(&config);
            assert_eq!(
                alternate["observed_refund"]["selected_window"]["status"],
                "refund_outside_selected_window"
            );
            assert_eq!(alternate["spend_resolution"], *resolution);
            config["observed_refund"] = Value::Null;
            let unclassified = report(&config);
            assert_eq!(
                unclassified["funding_spend_scan"]["spends"][0]["classification"],
                "unclassified"
            );
            assert_eq!(
                unclassified["spend_resolution"]["status"],
                "unclassified_spend_observed"
            );
            let mut missing = config.clone();
            missing["header_window"]["block_archive"]
                .as_array_mut()
                .unwrap()
                .pop()
                .unwrap();
            assert_proof_error(run(&missing), "bitcoin_spend_archive_coverage");
            let mut reordered = config.clone();
            reordered["header_window"]["block_archive"]
                .as_array_mut()
                .unwrap()
                .swap(0, 1);
            assert_proof_error(run(&reordered), "bitcoin_spend_archive_position");
            let mut changed = config.clone();
            changed["header_window"]["block_archive"][1]["sha256"] = json!("00".repeat(32));
            assert_proof_error(run(&changed), "bitcoin_spend_archive_digest");
            let raw = Vec::from_hex(archive[1]["hex"].as_str().unwrap()).unwrap();
            let mut block: Block = deserialize(&raw).unwrap();
            block.txdata[0].input[0].witness = Witness::from_slice(&[[1; 32]]);
            let mutated = serialize(&block);
            fs::write(root.join("block-2.bin"), &mutated).unwrap();
            changed["header_window"]["block_archive"][1]["sha256"] =
                json!(hex(&Sha256::digest(&mutated)));
            assert_proof_error(run(&changed), "bitcoin_spend_archive_witness_commitment");
            fs::write(root.join("block-2.bin"), raw).unwrap();

            let mut altered_funding: bitcoin::Transaction =
                deserialize(&fs::read(&funding).unwrap()).unwrap();
            altered_funding.input[0].witness = Witness::from_slice(&[[1]]);
            fs::write(&funding, serialize(&altered_funding)).unwrap();
            assert_proof_error(run(&config), "bitcoin_spend_archive_funding_capture");
        }
    }
}

#[test]
fn bitcoin_view_comparison_reconciles_complete_archives_across_selected_branches() {
    use bitcoin::{
        Transaction, Witness,
        consensus::{deserialize, serialize},
        hex::FromHex,
    };

    let root = directory();
    let vector: Value = serde_json::from_slice(include_bytes!(
        "../fixtures/bitcoin_funding_spend_archive_v1.json"
    ))
    .unwrap();
    let refunds: Value =
        serde_json::from_slice(include_bytes!("../fixtures/bitcoin_refund_witness_v1.json"))
            .unwrap();
    let refund = &refunds["profiles"]["time"];
    let funding = root.join("funding.bin");
    let funding_raw = Vec::from_hex(refund["funding_hex"].as_str().unwrap()).unwrap();
    fs::write(&funding, &funding_raw).unwrap();
    let write = |name: &str, data: &[u8]| {
        let path = root.join(name);
        fs::write(&path, data).unwrap();
        path
    };
    let configure = |label: &str, name: &str, count: usize| {
        let case = &vector["cases"][name];
        let archive = &case["archive"].as_array().unwrap()[..count];
        let pins: Vec<_> = archive
            .iter()
            .map(|block| {
                json!({
                    "height":block["height"],"block_hash":block["hash"],"sha256":block["sha256"],
                    "raw_block":write(
                        &format!("{label}-block-{}.bin",block["height"].as_u64().unwrap()),
                        &Vec::from_hex(block["hex"].as_str().unwrap()).unwrap(),
                    ),
                })
            })
            .collect();
        let headers = Vec::from_hex(case["headers_hex"].as_str().unwrap()).unwrap();
        json!({
            "schema":"ptlc-bitcoin-funding-proof-v1",
            "alice_xonly":refunds["alice_xonly"],"bob_xonly":refunds["bob_xonly"],"amount_sat":refunds["amount_sat"],
            "refund_locktime":refund["locktime"],"txid":refund["txid"],"vout":refund["vout"],"raw_transaction":funding,
            "inclusion":{
                "block_hash":archive[0]["hash"],
                "merkle_block":write(&format!("{label}-proof.bin"), &Vec::from_hex(case["funding_merkle_hex"].as_str().unwrap()).unwrap()),
            },
            "header_window":{
                "headers":write(&format!("{label}-headers.bin"), &headers[..(count+1)*80]),
                "anchor_hash":vector["genesis_hash"],"anchor_height":0,"tip_hash":archive[count-1]["hash"],
                "validation":"bitcoin_core_regtest","block_archive":pins,
            },
        })
    };
    let run = |left: &Value, right: &Value| {
        let a = write("left.json", &serde_json::to_vec(left).unwrap());
        let b = write("right.json", &serde_json::to_vec(right).unwrap());
        Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
            .arg("--bitcoin-compare")
            .arg(a)
            .arg(b)
            .output()
            .unwrap()
    };
    let compare = |left: &Value, right: &Value| {
        let output = run(left, right);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(!text.contains(root.to_str().unwrap()));
        let report: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(report["schema"], "ptlc-bitcoin-view-comparison-v1");
        assert_eq!(report["scope"], "caller_selected_header_windows");
        assert_eq!(
            report["outpoint"],
            json!({"txid":refund["txid"],"vout":refund["vout"]})
        );
        assert_eq!(report["canonicality"], "not_established");
        assert_eq!(report["finality"], "not_established");
        assert_eq!(report["action_permission"], "none");
        report
    };
    let left = configure("left", "known_refund", 3);
    let prior = &vector["cases"]["known_refund"]["spends"][0];

    let identity = compare(&left, &left);
    assert_eq!(identity["relation"], "same_tip");
    assert_eq!(
        identity["spend_comparison"]["retained"][0]["wtxid"],
        prior["wtxid"]
    );
    let parent = configure("parent", "known_refund", 2);
    let grown = compare(&parent, &left);
    assert_eq!(grown["relation"], "left_tip_is_ancestor");
    assert_eq!(
        grown["last_common"],
        json!({"height":2,"hash":prior["block_hash"]})
    );
    assert_eq!(grown["header_work_order"], "right_more_observed_work");
    assert_eq!(
        grown["spend_comparison"]["retained"][0]["block_hash"],
        prior["block_hash"]
    );
    assert_eq!(compare(&left, &parent)["relation"], "right_tip_is_ancestor");

    let no_spend = configure("empty", "no_spend", 3);
    let changed = compare(&left, &no_spend);
    assert_eq!(changed["relation"], "diverged");
    assert_eq!(
        changed["last_common"],
        json!({"height":1,"hash":vector["cases"]["no_spend"]["archive"][0]["hash"]})
    );
    assert_eq!(changed["header_work_order"], "equal_observed_work");
    assert_eq!(
        changed["spend_comparison"]["left_only"][0]["wtxid"],
        prior["wtxid"]
    );
    assert_eq!(changed["spend_comparison"]["right_only"], json!([]));
    assert_eq!(
        compare(&no_spend, &left)["spend_comparison"]["right_only"][0]["wtxid"],
        prior["wtxid"]
    );

    let alternate = configure("alternate", "different_witness", 3);
    let report = compare(&left, &alternate);
    let pair = &report["spend_comparison"]["different_witness"][0];
    assert_eq!(pair["left"]["txid"], pair["right"]["txid"]);
    assert_ne!(pair["left"]["wtxid"], pair["right"]["wtxid"]);
    assert_eq!(report["spend_comparison"]["left_only"], json!([]));
    let moved = configure("moved", "reincluded", 3);
    let report = compare(&left, &moved);
    let pair = &report["spend_comparison"]["reincluded"][0];
    assert_eq!(pair["left"]["wtxid"], pair["right"]["wtxid"]);
    assert_eq!(pair["left"]["height"], 2);
    assert_eq!(pair["right"]["height"], 3);
    assert_ne!(pair["left"]["block_hash"], pair["right"]["block_hash"]);
    assert_eq!(report["spend_comparison"]["different_witness"], json!([]));

    let mut missing = no_spend;
    missing["header_window"]["block_archive"] = Value::Null;
    assert_eq!(
        compare(&left, &missing)["spend_comparison"],
        json!({"status":"complete_archives_required"})
    );
    let mut altered: Transaction = deserialize(&funding_raw).unwrap();
    altered.input[0].witness = Witness::from_slice(&[[1]]);
    missing["raw_transaction"] = json!(write("altered-funding.bin", &serialize(&altered)));
    let refused = run(&left, &missing);
    assert!(!refused.status.success() && refused.stdout.is_empty());
    let error: Value = serde_json::from_slice(&refused.stderr).unwrap();
    assert_eq!(
        error,
        json!({
            "schema":"ptlc-bitcoin-view-comparison-error-v1","code":"bitcoin_compare_funding_capture",
        })
    );

    let mut receipt_left = left;
    receipt_left["observed_refund"] = json!({
        "recipient_output_key":refund["recipient_output_key"],"fee_sat":refund["fee_sat"],
        "raw_transaction":write("receipt-refund.bin", &Vec::from_hex(refund["refund_hex"].as_str().unwrap()).unwrap()),
        "sha256":refund["refund_sha256"],
    });
    let receipt_right = configure("receipt-right", "no_spend", 3);
    let baseline = compare(&receipt_left, &receipt_right);
    let left_path = write(
        "receipt-left.json",
        &serde_json::to_vec(&receipt_left).unwrap(),
    );
    let right_path = write(
        "receipt-right.json",
        &serde_json::to_vec(&receipt_right).unwrap(),
    );
    let cli = |flag: &str, paths: &[&Path]| {
        Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
            .arg(flag)
            .args(paths)
            .output()
            .unwrap()
    };
    let issue = |flag: &str, paths: &[&Path], schema: &str, domain: &[u8]| {
        let output = cli(flag, paths);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let serialized = String::from_utf8(output.stdout.clone()).unwrap();
        assert!(!serialized.contains(root.to_str().unwrap()));
        assert!(!serialized.contains(refund["refund_hex"].as_str().unwrap()));
        let document: Value = serde_json::from_str(&serialized).unwrap();
        assert_eq!(document["schema"], schema);
        let mut digest = Sha256::new();
        digest.update(domain);
        digest.update(document["payload"].to_string().as_bytes());
        assert_eq!(document["digest"], hex(&digest.finalize()));
        assert_eq!(serialized, format!("{document}\n"));
        (document, output.stdout)
    };
    let check = |flag: &str, paths: &[&Path], schema: &str, digest: &Value| {
        let output = cli(flag, paths);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let checked: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            checked,
            json!({"schema":schema,"receipt_digest":digest,"verified":true})
        );
    };
    let refuse = |flag: &str, paths: &[&Path], schema: &str, code: &str| {
        let output = cli(flag, paths);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let error: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(error, json!({"schema":schema,"code":code}));
    };
    let proof_schema = "ptlc-bitcoin-funding-proof-receipt-v1";
    let proof_domain = b"Zenon/PTLC/Bitcoin/funding-proof-receipt/v1\0";
    let proof_error = "ptlc-bitcoin-funding-proof-receipt-error-v1";
    let comparison_schema = "ptlc-bitcoin-view-comparison-receipt-v1";
    let comparison_error = "ptlc-bitcoin-view-comparison-receipt-error-v1";
    let comparison_domain = b"Zenon/PTLC/Bitcoin/view-comparison-receipt/v1\0";
    let (left_receipt, left_bytes) = issue(
        "--bitcoin-receipt",
        &[&left_path],
        proof_schema,
        proof_domain,
    );
    let (right_receipt, _) = issue(
        "--bitcoin-receipt",
        &[&right_path],
        proof_schema,
        proof_domain,
    );
    let underlying = cli("--bitcoin-funding-proof", &[&left_path]);
    assert!(underlying.status.success());
    assert_eq!(
        left_receipt["payload"]["report"],
        serde_json::from_slice::<Value>(&underlying.stdout).unwrap()
    );
    let left_saved = write("bitcoin-proof-receipt.json", &left_bytes);
    let mut relocated = receipt_left.clone();
    let headers = fs::read(relocated["header_window"]["headers"].as_str().unwrap()).unwrap();
    relocated["header_window"]["headers"] = json!(write("relocated-headers.bin", &headers));
    let relocated_path = write(
        "relocated-proof.json",
        &serde_json::to_vec(&relocated).unwrap(),
    );
    assert_eq!(
        cli("--bitcoin-receipt", &[&relocated_path]).stdout,
        left_bytes
    );
    check(
        "--verify-bitcoin-receipt",
        &[&relocated_path, &left_saved],
        "ptlc-bitcoin-funding-proof-receipt-check-v1",
        &left_receipt["digest"],
    );
    refuse(
        "--verify-bitcoin-receipt",
        &[&right_path, &left_saved],
        proof_error,
        "receipt_mismatch",
    );

    let (compared, comparison_bytes) = issue(
        "--bitcoin-comparison-receipt",
        &[&left_path, &right_path],
        comparison_schema,
        comparison_domain,
    );
    assert_eq!(
        compared["payload"],
        json!({
            "report":baseline,"left_proof_receipt_digest":left_receipt["digest"],"right_proof_receipt_digest":right_receipt["digest"],
        })
    );
    let saved = write("bitcoin-comparison-receipt.json", &comparison_bytes);
    check(
        "--verify-bitcoin-comparison-receipt",
        &[&relocated_path, &right_path, &saved],
        "ptlc-bitcoin-view-comparison-receipt-check-v1",
        &compared["digest"],
    );
    refuse(
        "--verify-bitcoin-comparison-receipt",
        &[&right_path, &left_path, &saved],
        comparison_error,
        "receipt_mismatch",
    );
    refuse(
        "--verify-bitcoin-comparison-receipt",
        &[&left_path, &right_path, &left_saved],
        comparison_error,
        "receipt_mismatch",
    );

    let outside = &refunds["cases"]["time_passed"];
    receipt_left["observed_refund"]["inclusion"] = json!({
        "raw_block":write("off-window-receipt-block.bin", &Vec::from_hex(outside["refund_block_hex"].as_str().unwrap()).unwrap()),
        "block_hash":outside["refund_block_hash"],"sha256":outside["refund_block_sha256"],
    });
    assert_eq!(compare(&receipt_left, &receipt_right), baseline);
    let changed_left = write(
        "changed-receipt-proof.json",
        &serde_json::to_vec(&receipt_left).unwrap(),
    );
    refuse(
        "--verify-bitcoin-comparison-receipt",
        &[&changed_left, &right_path, &saved],
        comparison_error,
        "receipt_mismatch",
    );
    let mut appended = comparison_bytes;
    appended.push(b'\n');
    let changed = write("appended-receipt.json", &appended);
    refuse(
        "--verify-bitcoin-comparison-receipt",
        &[&left_path, &right_path, &changed],
        comparison_error,
        "receipt_mismatch",
    );
    let oversized = write(
        "oversized-bitcoin-receipt.json",
        &vec![b' '; 128 * 1024 + 1],
    );
    refuse(
        "--verify-bitcoin-receipt",
        &[&left_path, &oversized],
        proof_error,
        "receipt_size",
    );
}

fn bitcoin_history_proof_inputs(root: &Path) -> (PathBuf, PathBuf) {
    use bitcoin::hex::FromHex;

    let fixture: Value = serde_json::from_slice(include_bytes!(
        "../fixtures/bitcoin_funding_spend_archive_v1.json"
    ))
    .unwrap();
    let profiles: Value =
        serde_json::from_slice(include_bytes!("../fixtures/bitcoin_refund_witness_v1.json"))
            .unwrap();
    let profile = &profiles["profiles"]["time"];
    let write_hex = |name: &str, field: &Value| {
        let path = root.join(name);
        fs::write(&path, Vec::from_hex(field.as_str().unwrap()).unwrap()).unwrap();
        path
    };
    let funding = write_hex("initial-funding.bin", &profile["funding_hex"]);
    let configure = |name: &str| {
        let case = &fixture["cases"][name];
        let archived = case["archive"].as_array().unwrap();
        let pins: Vec<_> = archived.iter().map(|block| json!({
            "height":block["height"],"block_hash":block["hash"],"sha256":block["sha256"],
            "raw_block":write_hex(&format!("{name}-{}.bin",block["height"].as_u64().unwrap()), &block["hex"]),
        })).collect();
        let config = json!({
            "schema":"ptlc-bitcoin-funding-proof-v1",
            "alice_xonly":profiles["alice_xonly"],"bob_xonly":profiles["bob_xonly"],"amount_sat":profiles["amount_sat"],
            "refund_locktime":profile["locktime"],"txid":profile["txid"],"vout":profile["vout"],"raw_transaction":funding,
            "inclusion":{
                "block_hash":archived[0]["hash"],"merkle_block":write_hex(&format!("{name}-proof.bin"), &case["funding_merkle_hex"]),
            },
            "header_window":{
                "headers":write_hex(&format!("{name}-headers.bin"), &case["headers_hex"]),"anchor_hash":fixture["genesis_hash"],
                "anchor_height":0,"tip_hash":case["tip_hash"],"validation":"bitcoin_core_regtest","block_archive":pins,
            },
        });
        let path = root.join(format!("{name}.json"));
        fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
        path
    };
    (configure("known_refund"), configure("no_spend"))
}

#[test]
fn bitcoin_evidence_history_reopens_and_refuses_stale_rollback_or_torn_records() {
    let root = directory();
    let store = root.join("bitcoin-history");
    private_directory(&store);
    let (before, after) = bitcoin_history_proof_inputs(&root);
    let cli = |flag: &str, arguments: &[&std::ffi::OsStr]| {
        Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
            .arg(flag)
            .args(arguments)
            .output()
            .unwrap()
    };
    let checked = |output: Output| {
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let serialized = String::from_utf8(output.stdout).unwrap();
        assert!(!serialized.contains(root.to_str().unwrap()));
        serde_json::from_str::<Value>(&serialized).unwrap()
    };
    let refused = |output: Output, code: &str| {
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let failure: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(
            failure,
            json!({"schema":"ptlc-bitcoin-evidence-history-error-v1","code":code})
        );
    };
    let initialized = checked(cli(
        "--bitcoin-history-init",
        &[store.as_os_str(), before.as_os_str()],
    ));
    assert_eq!(initialized["status"], "initialized");
    assert_eq!(initialized["transitions"], 0);
    assert_eq!(initialized["initial"], initialized["head"]);
    let initial = initialized["head"]["checkpoint"].as_str().unwrap();
    let initial_proof = cli("--bitcoin-receipt", &[before.as_os_str()]);
    assert!(initial_proof.status.success());
    let initial_hash = hex(&Sha256::digest(&initial_proof.stdout));
    assert_eq!(initialized["head"]["proof_receipt_sha256"], initial_hash);
    assert_eq!(
        fs::read(store.join(format!("{initial_hash}.bproof"))).unwrap(),
        initial_proof.stdout
    );
    let log = store.join("bitcoin-evidence-history-v1.log");
    let original_log = fs::read(&log).unwrap();
    let inspect = |pin: &str| {
        cli(
            "--bitcoin-history-inspect",
            &[store.as_os_str(), std::ffi::OsStr::new(pin)],
        )
    };
    let append_path = root.join("append.json");
    let append = |prior: &Path, next: &Path, expected: &str| {
        fs::write(&append_path, serde_json::to_vec(&json!({
            "schema":"ptlc-bitcoin-history-append-v1","previous_proof":prior,"next_proof":next,"expected_head":expected,
        })).unwrap()).unwrap();
        cli(
            "--bitcoin-history-append",
            &[store.as_os_str(), append_path.as_os_str()],
        )
    };
    refused(
        append(&after, &before, initial),
        "bitcoin_history_prior_receipt_mismatch",
    );
    refused(
        append(&before, &after, &"00".repeat(32)),
        "bitcoin_history_head_mismatch",
    );
    assert_eq!(fs::read(&log).unwrap(), original_log);

    let locked = fs::File::options()
        .read(true)
        .write(true)
        .open(&log)
        .unwrap();
    locked.try_lock().unwrap();
    refused(inspect(initial), "bitcoin_history_busy");
    drop(locked);

    let appended = checked(append(&before, &after, initial));
    let current = appended["head"]["checkpoint"].as_str().unwrap();
    assert_eq!(appended["status"], "appended");
    assert_eq!(appended["transitions"], 1);
    assert_ne!(initial, current);
    let original_comparison = cli(
        "--bitcoin-comparison-receipt",
        &[before.as_os_str(), after.as_os_str()],
    );
    assert!(original_comparison.status.success());
    let comparison_hash = hex(&Sha256::digest(&original_comparison.stdout));
    let comparison_path = store.join(format!("{comparison_hash}.bcmp"));
    assert_eq!(
        appended["head"]["comparison_receipt_sha256"],
        comparison_hash
    );
    assert_eq!(
        fs::read(&comparison_path).unwrap(),
        original_comparison.stdout
    );
    let comparison: Value = serde_json::from_slice(&original_comparison.stdout).unwrap();
    assert_eq!(comparison["payload"]["report"]["relation"], "diverged");
    let complete_log = fs::read(&log).unwrap();

    let recovered = checked(inspect(initial));
    assert_eq!(recovered["head"], appended["head"]);
    assert_eq!(recovered["selected_checkpoint"], initialized["head"]);
    assert_eq!(recovered["selected_checkpoint_is_head"], false);
    assert_eq!(
        checked(inspect(current))["selected_checkpoint_is_head"],
        true
    );
    assert_eq!(
        checked(append(&before, &after, initial))["status"],
        "already_recorded"
    );
    refused(
        append(&after, &before, initial),
        "bitcoin_history_head_mismatch",
    );
    assert_eq!(fs::read(&log).unwrap(), complete_log);

    let mut tampered = original_comparison.stdout.clone();
    tampered[0] ^= 1;
    fs::write(&comparison_path, &tampered).unwrap();
    refused(inspect(current), "bitcoin_history_receipt_digest");
    assert_eq!(fs::read(&comparison_path).unwrap(), tampered);
    fs::write(&comparison_path, original_comparison.stdout).unwrap();
    fs::write(&log, &original_log).unwrap();
    refused(inspect(current), "bitcoin_history_checkpoint_missing");
    assert_eq!(fs::read(&log).unwrap(), original_log);
    let mut interrupted = complete_log;
    interrupted.extend([0x5a; 17]);
    fs::write(&log, &interrupted).unwrap();
    refused(inspect(initial), "bitcoin_history_invalid");
    assert_eq!(fs::read(&log).unwrap(), interrupted);
}

#[test]
fn bitcoin_evidence_history_replays_a_recovered_history_from_original_proofs() {
    use ptlc_swap_engine::bitcoin::evidence_history::{History, Transition};

    let root = directory();
    let source = root.join("source");
    let copy = root.join("copy");
    let inconsistent = root.join("inconsistent");
    private_directory(&source);
    private_directory(&inconsistent);
    let (before, after) = bitcoin_history_proof_inputs(&root);
    let replay_path = root.join("replay.json");
    let append_path = root.join("append.json");
    let log_name = "bitcoin-evidence-history-v1.log";
    let cli = |flag: &str, arguments: &[&std::ffi::OsStr]| {
        Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
            .arg(flag)
            .args(arguments)
            .output()
            .unwrap()
    };
    let checked = |output: Output| {
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stderr.is_empty());
        let output = String::from_utf8(output.stdout).unwrap();
        assert!(!output.contains(root.to_str().unwrap()));
        serde_json::from_str::<Value>(&output).unwrap()
    };
    let refused = |output: Output, code: &str| {
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stderr).unwrap(),
            json!({"schema":"ptlc-bitcoin-evidence-history-error-v1","code":code})
        );
    };
    let append = |expected: &str, previous_proof: &Path, next_proof: &Path| {
        fs::write(&append_path, serde_json::to_vec(&json!({
            "schema":"ptlc-bitcoin-history-append-v1","expected_head":expected,"previous_proof":previous_proof,"next_proof":next_proof,
        })).unwrap()).unwrap();
        checked(cli(
            "--bitcoin-history-append",
            &[source.as_os_str(), append_path.as_os_str()],
        ))
    };
    let replay =
        |history: &Path, required: &str, proofs: &[&Path]| {
            fs::write(&replay_path, serde_json::to_vec(&json!({
            "schema":"ptlc-bitcoin-history-replay-v1","required_head":required,"proofs":proofs,
        })).unwrap()).unwrap();
            cli(
                "--bitcoin-history-replay",
                &[history.as_os_str(), replay_path.as_os_str()],
            )
        };
    let initialized = checked(cli(
        "--bitcoin-history-init",
        &[source.as_os_str(), before.as_os_str()],
    ));
    let initial = initialized["head"]["checkpoint"].as_str().unwrap();
    let initial_check = checked(replay(&source, initial, &[&before]));
    assert_eq!(initial_check["replayed_proofs"], 1);
    assert_eq!(initial_check["replayed_comparisons"], 0);

    let first = append(initial, &before, &after);
    let latest = append(
        first["head"]["checkpoint"].as_str().unwrap(),
        &after,
        &before,
    );
    let pin = latest["head"]["checkpoint"].as_str().unwrap();
    let mut torn = fs::read(source.join(log_name)).unwrap();
    let expected_copy = torn.clone();
    let summary_at_source = checked(replay(&source, pin, &[&before, &after, &before]));
    let original = cli(
        "--bitcoin-history-replay-receipt",
        &[source.as_os_str(), replay_path.as_os_str()],
    );
    assert!(
        original.status.success(),
        "{}",
        String::from_utf8_lossy(&original.stderr)
    );
    let replay_receipt: Value = serde_json::from_slice(&original.stdout).unwrap();
    assert_eq!(replay_receipt["payload"]["report"], summary_at_source);
    assert_eq!(
        replay_receipt["payload"]["log_sha256"],
        hex(&Sha256::digest(&expected_copy))
    );
    let replay_receipt_path = root.join("retained-replay-receipt.json");
    fs::write(&replay_receipt_path, &original.stdout).unwrap();
    torn.push(0x5a);
    fs::write(source.join(log_name), &torn).unwrap();
    refused(
        replay(&source, pin, &[&before, &after, &before]),
        "bitcoin_history_invalid",
    );
    let torn_digest = hex(&Sha256::digest(&torn));
    checked(cli(
        "--bitcoin-history-recover-copy",
        &[
            source.as_os_str(),
            copy.as_os_str(),
            pin.as_ref(),
            torn_digest.as_ref(),
        ],
    ));

    let result = checked(replay(&copy, pin, &[&before, &after, &before]));
    assert_eq!(result["schema"], "ptlc-bitcoin-evidence-history-replay-v1");
    assert_eq!(result["status"], "replayed");
    assert_eq!(result["head"], latest["head"]);
    assert_eq!(result["replayed_proofs"], 3);
    assert_eq!(result["replayed_comparisons"], 2);
    assert_eq!(result["receipt_integrity"], "replayed_exact_stored_bytes");
    assert_eq!(result["canonicality"], "not_established");
    assert_eq!(result["finality"], "not_established");
    assert_eq!(result["action_permission"], "none");
    let restored = cli(
        "--bitcoin-history-replay-receipt",
        &[copy.as_os_str(), replay_path.as_os_str()],
    );
    assert!(
        restored.status.success(),
        "{}",
        String::from_utf8_lossy(&restored.stderr)
    );
    assert_eq!(restored.stdout, original.stdout);
    let verify = || {
        cli(
            "--verify-bitcoin-history-replay-receipt",
            &[
                copy.as_os_str(),
                replay_path.as_os_str(),
                replay_receipt_path.as_os_str(),
            ],
        )
    };
    assert_eq!(checked(verify())["verified"], true);
    let mut altered = original.stdout.clone();
    altered.push(b'\n');
    fs::write(&replay_receipt_path, &altered).unwrap();
    refused(verify(), "receipt_mismatch");
    assert_eq!(fs::read(&replay_receipt_path).unwrap(), altered);
    fs::write(&replay_receipt_path, &original.stdout).unwrap();
    refused(
        replay(&copy, initial, &[&before]),
        "bitcoin_history_head_mismatch",
    );
    refused(verify(), "bitcoin_history_head_mismatch");
    refused(
        replay(&copy, pin, &[&before, &after]),
        "bitcoin_history_replay_count",
    );
    refused(
        replay(&copy, pin, &[&before, &before, &after]),
        "bitcoin_history_replay_mismatch",
    );
    let held = History::open(&copy).unwrap();
    refused(
        replay(&copy, pin, &[&before, &after, &before]),
        "bitcoin_history_busy",
    );
    drop(held);
    assert_eq!(fs::read(copy.join(log_name)).unwrap(), expected_copy);
    assert_eq!(fs::read(source.join(log_name)).unwrap(), torn);

    let initial_receipt = cli("--bitcoin-receipt", &[before.as_os_str()]);
    let next_receipt = cli("--bitcoin-receipt", &[after.as_os_str()]);
    assert!(initial_receipt.status.success() && next_receipt.status.success());
    let mut journal = History::create(&inconsistent, &initial_receipt.stdout).unwrap();
    let head = journal.summary().unwrap().head.digest;
    let fabricated = journal
        .append(
            head,
            Transition {
                previous_proof: &initial_receipt.stdout,
                next_proof: &next_receipt.stdout,
                comparison: b"synthetic mismatched comparison\n",
            },
        )
        .unwrap()
        .checkpoint
        .digest;
    drop(journal);
    assert!(History::inspect(&inconsistent, fabricated).is_ok());
    refused(
        replay(&inconsistent, &hex(&fabricated), &[&before, &after]),
        "bitcoin_history_replay_mismatch",
    );
}

#[test]
fn bitcoin_evidence_history_compares_restored_copies_at_external_checkpoint() {
    use ptlc_swap_engine::bitcoin::evidence_history::{Checkpoint, History, Transition};
    use std::collections::BTreeMap;

    let primary = directory();
    let old_backup = directory();
    let restored = directory();
    let fork = directory();
    let log_name = "bitcoin-evidence-history-v1.log";
    let initial_bytes = b"synthetic initial proof receipt\n";
    let saved_bytes = b"synthetic proof receipt at the saved checkpoint\n";
    let initial = History::create(&primary, initial_bytes)
        .unwrap()
        .summary()
        .unwrap()
        .head;

    let snapshot = |path: &Path| -> BTreeMap<_, _> {
        fs::read_dir(path)
            .unwrap()
            .map(|file| {
                let file = file.unwrap();
                (file.file_name(), fs::read(file.path()).unwrap())
            })
            .collect()
    };
    let copy = |source: &Path, target: &Path| {
        for entry in fs::read_dir(source).unwrap() {
            let entry = entry.unwrap();
            assert!(entry.file_type().unwrap().is_file());
            fs::copy(entry.path(), target.join(entry.file_name())).unwrap();
        }
        assert_eq!(snapshot(source), snapshot(target));
    };
    let append = |path: &Path,
                  parent: Checkpoint,
                  previous_proof: &[u8],
                  next_proof: &[u8],
                  comparison: &[u8]| {
        History::open(path)
            .unwrap()
            .append(
                parent.digest,
                Transition {
                    previous_proof,
                    next_proof,
                    comparison,
                },
            )
            .unwrap()
            .checkpoint
    };
    let compare = |left: &Path, right: &Path, checkpoint: &str| {
        Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
            .arg("--bitcoin-history-compare")
            .arg(left)
            .arg(right)
            .arg(checkpoint)
            .output()
            .unwrap()
    };
    let checked = |output: Output| {
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stderr.is_empty());
        let report = String::from_utf8(output.stdout).unwrap();
        assert!(!report.contains(env::temp_dir().to_str().unwrap()));
        serde_json::from_str::<Value>(&report).unwrap()
    };
    let refused = |output: Output, code: &str| {
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stderr).unwrap(),
            json!({"schema":"ptlc-bitcoin-evidence-history-error-v1","code":code})
        );
    };

    copy(&primary, &old_backup);
    let saved = append(
        &primary,
        initial,
        initial_bytes,
        saved_bytes,
        b"synthetic saved comparison\n",
    );
    let initial_pin = hex(&initial.digest);
    let saved_pin = hex(&saved.digest);
    copy(&primary, &restored);
    copy(&primary, &fork);

    let unchanged = [&primary, &old_backup, &restored, &fork].map(|path| snapshot(path));
    let identical = checked(compare(&primary, &restored, &saved_pin));
    assert_eq!(
        identical["schema"],
        "ptlc-bitcoin-evidence-history-comparison-v1"
    );
    assert_eq!(identical["relation"], "same");
    assert_eq!(identical["required_checkpoint"]["checkpoint"], saved_pin);
    assert_eq!(
        identical["common_checkpoint"],
        identical["required_checkpoint"]
    );
    assert_eq!(identical["left"], identical["right"]);
    let prefix = checked(compare(&old_backup, &primary, &initial_pin));
    assert_eq!(prefix["relation"], "left_is_prefix");
    assert_eq!(prefix["common_checkpoint"]["checkpoint"], initial_pin);
    assert_eq!(prefix["left"]["transitions"], 0);
    assert_eq!(prefix["right"]["transitions"], 1);
    assert_eq!(
        checked(compare(&primary, &old_backup, &initial_pin))["relation"],
        "right_is_prefix"
    );
    refused(
        compare(&primary, &old_backup, &saved_pin),
        "bitcoin_history_checkpoint_missing",
    );
    refused(
        compare(&primary, &restored, "invalid"),
        "bitcoin_history_checkpoint_format",
    );
    let held = History::open(&restored).unwrap();
    refused(
        compare(&primary, &restored, &saved_pin),
        "bitcoin_history_busy",
    );
    drop(held);
    assert_eq!(
        [&primary, &old_backup, &restored, &fork].map(|path| snapshot(path)),
        unchanged
    );

    let left = append(
        &primary,
        saved,
        saved_bytes,
        b"synthetic left proof\n",
        b"synthetic left comparison\n",
    );
    let right = append(
        &fork,
        saved,
        saved_bytes,
        b"synthetic right proof\n",
        b"synthetic right comparison\n",
    );
    let left_snapshot = snapshot(&primary);
    let right_snapshot = snapshot(&fork);
    let diverged = checked(compare(&primary, &fork, &initial_pin));
    assert_eq!(diverged["relation"], "diverged");
    assert_eq!(diverged["required_checkpoint"]["checkpoint"], initial_pin);
    assert_eq!(diverged["common_checkpoint"]["checkpoint"], saved_pin);
    assert_eq!(diverged["left"]["head"]["checkpoint"], hex(&left.digest));
    assert_eq!(diverged["right"]["head"]["checkpoint"], hex(&right.digest));
    assert_eq!(diverged["receipt_integrity"], "matched_stored_bytes");
    assert_eq!(diverged["canonicality"], "not_established");
    assert_eq!(diverged["finality"], "not_established");
    assert_eq!(diverged["action_permission"], "none");
    refused(
        compare(&primary, &fork, &hex(&right.digest)),
        "bitcoin_history_checkpoint_missing",
    );
    assert_eq!(snapshot(&primary), left_snapshot);
    assert_eq!(snapshot(&fork), right_snapshot);

    let receipt = fork.join(format!("{}.bcmp", hex(&right.comparison_sha256.unwrap())));
    let mut damaged = fs::read(&receipt).unwrap();
    damaged[0] ^= 1;
    fs::write(&receipt, &damaged).unwrap();
    refused(
        compare(&primary, &fork, &saved_pin),
        "bitcoin_history_receipt_digest",
    );
    assert_eq!(fs::read(receipt).unwrap(), damaged);
    let log = restored.join(log_name);
    let mut torn = fs::read(&log).unwrap();
    torn.extend([0x5a; 17]);
    fs::write(&log, &torn).unwrap();
    refused(
        compare(&primary, &restored, &saved_pin),
        "bitcoin_history_invalid",
    );
    assert_eq!(fs::read(log).unwrap(), torn);
    assert_eq!(snapshot(&primary), left_snapshot);
}

#[test]
fn bitcoin_evidence_history_inspects_only_the_verified_prefix_of_a_torn_copy() {
    use ptlc_swap_engine::bitcoin::evidence_history::{History, Transition};

    let root = directory();
    let log = root.join("bitcoin-evidence-history-v1.log");
    let initial_proof = b"synthetic initial proof receipt\n";
    let first_proof = b"synthetic first proof receipt\n";
    let first_comparison = b"synthetic first comparison receipt\n";
    let mut history = History::create(&root, initial_proof).unwrap();
    let initial = history.summary().unwrap().head;
    let first = history
        .append(
            initial.digest,
            Transition {
                previous_proof: initial_proof,
                next_proof: first_proof,
                comparison: first_comparison,
            },
        )
        .unwrap()
        .checkpoint;
    let first_bytes = fs::read(&log).unwrap();
    let second = history
        .append(
            first.digest,
            Transition {
                previous_proof: first_proof,
                next_proof: b"synthetic second proof receipt\n",
                comparison: b"synthetic second comparison receipt\n",
            },
        )
        .unwrap()
        .checkpoint;
    let complete_bytes = fs::read(&log).unwrap();
    let first_pin = hex(&first.digest);
    let second_pin = hex(&second.digest);

    let inspect = |pin: &str, expected: Option<&str>| {
        Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
            .arg("--bitcoin-history-inspect-tail")
            .arg(&root)
            .arg(pin)
            .args(expected)
            .output()
            .unwrap()
    };
    let checked = |output: Output| {
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stderr.is_empty());
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(!text.contains(root.to_str().unwrap()));
        serde_json::from_str::<Value>(&text).unwrap()
    };
    let refused = |output: Output, code: &str| {
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stderr).unwrap(),
            json!({"schema":"ptlc-bitcoin-evidence-history-error-v1","code":code})
        );
    };

    refused(inspect(&first_pin, None), "bitcoin_history_busy");
    drop(history);
    let complete = checked(inspect(&first_pin, None));
    assert_eq!(
        complete["schema"],
        "ptlc-bitcoin-evidence-history-tail-inspection-v1"
    );
    assert_eq!(complete["status"], "complete");
    assert_eq!(
        complete["log_sha256"],
        hex(&Sha256::digest(&complete_bytes))
    );
    assert_eq!(
        complete["verified_prefix"]["head"]["checkpoint"],
        second_pin
    );
    assert_eq!(complete["verified_prefix"]["bytes"], complete_bytes.len());
    assert_eq!(complete["verified_prefix"]["transitions"], 2);
    assert_eq!(complete["trailing_bytes"], 0);

    let mut torn = complete_bytes[..complete_bytes.len() - 1].to_vec();
    fs::write(&log, &torn).unwrap();
    let torn_sha = hex(&Sha256::digest(&torn));
    let incomplete = checked(inspect(&first_pin, Some(&torn_sha)));
    assert_eq!(incomplete["status"], "incomplete_tail");
    assert_eq!(incomplete["log_sha256"], torn_sha);
    assert_eq!(
        incomplete["required_checkpoint"],
        incomplete["verified_prefix"]["head"]
    );
    assert_eq!(incomplete["required_checkpoint"]["checkpoint"], first_pin);
    assert_eq!(incomplete["verified_prefix"]["bytes"], first_bytes.len());
    assert_eq!(incomplete["verified_prefix"]["transitions"], 1);
    assert_eq!(incomplete["trailing_bytes"], 95);
    assert_eq!(incomplete["canonicality"], "not_established");
    assert_eq!(incomplete["finality"], "not_established");
    assert_eq!(incomplete["action_permission"], "none");
    assert_eq!(fs::read(&log).unwrap(), torn);

    refused(
        inspect(&second_pin, None),
        "bitcoin_history_checkpoint_missing",
    );
    refused(
        inspect(&first_pin, Some("invalid")),
        "bitcoin_history_log_digest_format",
    );
    *torn.last_mut().unwrap() ^= 1;
    fs::write(&log, &torn).unwrap();
    refused(
        inspect(&first_pin, Some(&torn_sha)),
        "bitcoin_history_log_digest_mismatch",
    );
    assert_eq!(fs::read(&log).unwrap(), torn);

    let receipt = root.join(format!("{}.bcmp", hex(&first.comparison_sha256.unwrap())));
    let mut damaged = first_comparison.to_vec();
    damaged[0] ^= 1;
    fs::write(&receipt, &damaged).unwrap();
    refused(inspect(&first_pin, None), "bitcoin_history_receipt_digest");
    assert_eq!(fs::read(&receipt).unwrap(), damaged);
    fs::write(&receipt, first_comparison).unwrap();

    let mut corrupted = complete_bytes;
    *corrupted.last_mut().unwrap() ^= 1;
    corrupted.push(0);
    fs::write(&log, &corrupted).unwrap();
    refused(inspect(&first_pin, None), "bitcoin_history_invalid");
    assert_eq!(fs::read(&log).unwrap(), corrupted);
    fs::write(&log, &first_bytes[..10]).unwrap();
    refused(inspect(&first_pin, None), "bitcoin_history_invalid");
    assert_eq!(fs::read(log).unwrap(), first_bytes[..10]);
}

#[test]
fn bitcoin_evidence_history_recovers_only_the_pinned_prefix_into_a_new_copy() {
    use ptlc_swap_engine::bitcoin::evidence_history::{History, Transition};
    use std::{collections::BTreeMap, os::unix::fs::MetadataExt};

    let root = directory();
    let source = root.join("source");
    let copy = root.join("copy");
    let log_name = "bitcoin-evidence-history-v1.log";
    let source_log = source.join(log_name);
    private_directory(&source);
    let snapshot = |directory: &Path| -> BTreeMap<_, _> {
        fs::read_dir(directory)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (entry.file_name(), fs::read(entry.path()).unwrap())
            })
            .collect()
    };
    let initial_proof = b"synthetic initial proof for a recovery copy\n";
    let first_proof = b"synthetic first proof for a recovery copy\n";
    let mut owner = History::create(&source, initial_proof).unwrap();
    let initial = owner.summary().unwrap().head;
    let first = owner
        .append(
            initial.digest,
            Transition {
                previous_proof: initial_proof,
                next_proof: first_proof,
                comparison: b"synthetic first comparison\n",
            },
        )
        .unwrap()
        .checkpoint;
    let prefix = fs::read(&source_log).unwrap();
    let expected_files = snapshot(&source);
    let second_transition = || Transition {
        previous_proof: first_proof,
        next_proof: b"synthetic second proof for a recovery copy\n",
        comparison: b"synthetic second comparison\n",
    };
    let second = owner
        .append(first.digest, second_transition())
        .unwrap()
        .checkpoint;
    drop(owner);
    let complete = fs::read(&source_log).unwrap();
    let full_digest = hex(&Sha256::digest(&complete));
    let first_pin = hex(&first.digest);

    let recover = |destination: &Path, pin: &str, digest: &str| {
        Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
            .arg("--bitcoin-history-recover-copy")
            .arg(&source)
            .arg(destination)
            .arg(pin)
            .arg(digest)
            .output()
            .unwrap()
    };
    let refused = |output: Output, code: &str| {
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stderr).unwrap(),
            json!({"schema":"ptlc-bitcoin-evidence-history-error-v1","code":code})
        );
    };
    refused(
        recover(&copy, &first_pin, &full_digest),
        "bitcoin_history_no_incomplete_tail",
    );

    let mut corrupt = complete.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    corrupt.push(0);
    fs::write(&source_log, &corrupt).unwrap();
    refused(
        recover(&copy, &first_pin, &hex(&Sha256::digest(&corrupt))),
        "bitcoin_history_invalid",
    );
    assert_eq!(fs::read(&source_log).unwrap(), corrupt);
    let torn = &complete[..prefix.len() + 31];
    fs::write(&source_log, torn).unwrap();
    let torn_digest = hex(&Sha256::digest(torn));
    let originals = snapshot(&source);
    refused(
        recover(&copy, &first_pin, &full_digest),
        "bitcoin_history_log_digest_mismatch",
    );
    refused(
        recover(&copy, &hex(&initial.digest), &torn_digest),
        "bitcoin_history_head_mismatch",
    );
    refused(
        recover(&copy, &hex(&second.digest), &torn_digest),
        "bitcoin_history_head_mismatch",
    );
    refused(
        recover(&source.join("nested"), &first_pin, &torn_digest),
        "bitcoin_history_recovery_destination",
    );
    assert!(!copy.exists());
    assert_eq!(snapshot(&source), originals);

    let recovered = recover(&copy, &first_pin, &torn_digest);
    assert!(
        recovered.status.success(),
        "{}",
        String::from_utf8_lossy(&recovered.stderr)
    );
    assert!(recovered.stderr.is_empty());
    let report = String::from_utf8(recovered.stdout).unwrap();
    assert!(!report.contains(root.to_str().unwrap()));
    let report: Value = serde_json::from_str(&report).unwrap();
    assert_eq!(
        report["schema"],
        "ptlc-bitcoin-evidence-history-recovered-copy-v1"
    );
    assert_eq!(report["status"], "copied");
    assert_eq!(report["head"]["checkpoint"], first_pin);
    assert_eq!(report["source_log_sha256"], torn_digest);
    assert_eq!(report["copy_log_sha256"], hex(&Sha256::digest(&prefix)));
    assert_eq!(report["copied_bytes"], prefix.len());
    assert_eq!(report["source_trailing_bytes"], 31);
    assert_eq!(report["transitions"], 1);
    assert_eq!(report["canonicality"], "not_established");
    assert_eq!(report["finality"], "not_established");
    assert_eq!(report["action_permission"], "none");
    assert_eq!(snapshot(&copy), expected_files);
    assert_eq!(fs::metadata(&copy).unwrap().mode() & 0o077, 0);
    for name in expected_files.keys() {
        let original = fs::metadata(source.join(name)).unwrap();
        let restored = fs::metadata(copy.join(name)).unwrap();
        assert_eq!(restored.nlink(), 1);
        assert_ne!(
            (original.dev(), original.ino()),
            (restored.dev(), restored.ino())
        );
    }
    refused(
        recover(&copy, &first_pin, &torn_digest),
        "bitcoin_history_recovery_destination_exists",
    );
    assert_eq!(snapshot(&copy), expected_files);

    let mut recovered = History::open(&copy).unwrap();
    assert_eq!(recovered.summary().unwrap().head, first);
    let continued = recovered.append(first.digest, second_transition()).unwrap();
    assert_eq!(continued.checkpoint, second);
    assert!(!continued.already_recorded);
    assert_eq!(fs::read(copy.join(log_name)).unwrap(), complete);
    assert_eq!(snapshot(&source), originals);
}

#[test]
fn bitcoin_regtest_header_window_requires_genesis_work_and_contextual_median_time() {
    use bitcoin::hex::FromHex;

    let root = directory();
    let input = root.join("regtest-window.json");
    let vector: Value = serde_json::from_slice(include_bytes!(
        "../fixtures/bitcoin_regtest_header_window_v1.json"
    ))
    .unwrap();
    let refunds: Value =
        serde_json::from_slice(include_bytes!("../fixtures/bitcoin_refund_witness_v1.json"))
            .unwrap();
    let refund = &refunds["profiles"]["time"];
    let write = |name: &str, field: &Value| {
        let path = root.join(name);
        fs::write(&path, Vec::from_hex(field.as_str().unwrap()).unwrap()).unwrap();
        path
    };
    let funding = write("funding.bin", &refund["funding_hex"]);
    let refund_transaction = write("refund.bin", &refund["refund_hex"]);
    let run = |config: &Value| {
        fs::write(&input, serde_json::to_vec(config).unwrap()).unwrap();
        Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
            .arg("--bitcoin-funding-proof")
            .arg(&input)
            .output()
            .unwrap()
    };
    let review = |config: &Value| {
        let output = run(config);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let serialized = String::from_utf8(output.stdout).unwrap();
        assert!(!serialized.contains(root.to_str().unwrap()));
        serde_json::from_str::<Value>(&serialized).unwrap()
    };
    for (name, case) in vector["cases"].as_object().unwrap() {
        let mut config = json!({
            "schema":"ptlc-bitcoin-funding-proof-v1",
            "alice_xonly":refunds["alice_xonly"],"bob_xonly":refunds["bob_xonly"],"amount_sat":refunds["amount_sat"],
            "refund_locktime":refund["locktime"],"txid":refund["txid"],"vout":refund["vout"],"raw_transaction":funding,
            "inclusion":{
                "block_hash":case["funding_block_hash"],"merkle_block":write("funding-proof.bin", &case["funding_merkle_hex"]),
            },
            "header_window":{
                "headers":write("headers.bin", &case["headers_hex"]),"anchor_hash":vector["genesis_hash"],
                "anchor_height":0,"tip_hash":case["tip_hash"],"validation":"bitcoin_core_regtest",
            },
            "observed_refund":{
                "recipient_output_key":refund["recipient_output_key"],"fee_sat":refund["fee_sat"],
                "raw_transaction":refund_transaction,"sha256":refund["refund_sha256"],
                "inclusion":{
                    "raw_block":write("refund-block.bin", &case["refund_block_hex"]),
                    "block_hash":case["refund_block_hash"],"sha256":case["refund_block_sha256"],
                },
            },
        });
        if let Some(error) = case["expected_error"].as_str() {
            assert_proof_error(run(&config), error);
            if name == "insufficient_work" {
                config["header_window"]
                    .as_object_mut()
                    .unwrap()
                    .remove("validation");
                let legacy = review(&config);
                assert!(legacy["header_window"].get("proof_of_work").is_none());
                assert_eq!(
                    legacy["observed_refund"]["locktime_at_inclusion"],
                    "not_established"
                );
            }
            continue;
        }
        let report = review(&config);
        let window = &report["header_window"];
        let count = case["headers_checked"].as_u64().unwrap();
        assert_eq!(window["headers_sha256"], case["headers_sha256"]);
        assert_eq!(
            window["proof_of_work"],
            json!({
                "status":"verified","policy":"bitcoin_core_regtest","chainwork_hex":case["chainwork_hex"],
                "headers_checked":count,"median_time_checks":count-1,"future_time":"not_established",
            })
        );
        assert_eq!(report["canonicality"], "not_established");
        assert_eq!(report["finality"], "not_established");
        assert_eq!(report["action_permission"], "none");
        let placed = &report["observed_refund"];
        assert_eq!(
            placed["selected_window"]["refund_height"],
            vector["refund_height"]
        );
        assert_eq!(placed["selected_window"]["status"], "ordered");
        assert_eq!(placed["locktime_at_inclusion"], "satisfied");
        assert_eq!(
            placed["inclusion_clock"],
            json!({
                "kind":"previous_median_time_past","value":vector["refund_prior_median"],"locktime":refund["locktime"],
            })
        );
        config["header_window"]["anchor_height"] = json!(1);
        assert_proof_error(run(&config), "bitcoin_regtest_genesis");
        config["header_window"]["anchor_height"] = json!(0);
        config["header_window"]["anchor_hash"] = case["funding_block_hash"].clone();
        assert_proof_error(run(&config), "bitcoin_regtest_genesis");
    }
}

#[test]
fn bitcoin_competing_spends_are_resolved_only_within_the_selected_window() {
    use bitcoin::hex::FromHex;

    let root = directory();
    let input = root.join("competing-spends.json");
    let read = |raw: &[u8]| -> Value { serde_json::from_slice(raw).unwrap() };
    let profile = read(include_bytes!("../fixtures/bitcoin_v1b_funding_v1.json"));
    let funding = read(include_bytes!("../fixtures/bitcoin_funding_proof_v1.json"));
    let templates = read(include_bytes!("../fixtures/bitcoin_claim_template_v1.json"));
    let template = &templates["cases"][0];
    let claim = read(include_bytes!("../fixtures/bitcoin_claim_witness_v1.json"));
    let vector = read(include_bytes!(
        "../fixtures/bitcoin_competing_spends_v1.json"
    ));
    let refund = &vector["refund"];
    assert_eq!(refund["txid"], funding["txid"]);
    assert_eq!(refund["vout"], funding["vout"]);
    let write = |name: &str, raw: &Value| {
        let path = root.join(name);
        fs::write(&path, Vec::from_hex(raw.as_str().unwrap()).unwrap()).unwrap();
        path
    };
    let config = json!({
        "schema":"ptlc-bitcoin-funding-proof-v1",
        "alice_xonly":profile["alice_xonly"], "bob_xonly":profile["bob_xonly"], "amount_sat":profile["amount_sat"],
        "refund_locktime":funding["refund_locktime"],"txid":funding["txid"],"vout":funding["vout"],
        "raw_transaction":write("funding.bin", &funding["transaction_hex"]),
        "claim_template":{
            "raw_transaction":write("template.bin", &template["transaction_hex"]),
            "recipient_output_key":template["recipient_output_key"],"fee_sat":template["fee_sat"],
            "observed_claim":{
                "raw_transaction":write("claim.bin", &claim["transaction_hex"]),"sha256":claim["transaction_sha256"],
                "inclusion":{
                    "raw_block":write("claim-block.bin", &claim["block_hex"]),
                    "block_hash":claim["block_hash"],"sha256":claim["block_sha256"],
                },
            },
        },
        "observed_refund":{
            "recipient_output_key":refund["recipient_output_key"],"fee_sat":refund["fee_sat"],
            "raw_transaction":write("refund.bin", &refund["refund_hex"]),"sha256":refund["refund_sha256"],
        },
    });
    let run = |config: &Value| {
        fs::write(&input, serde_json::to_vec(config).unwrap()).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
            .arg("--bitcoin-funding-proof")
            .arg(&input)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let serialized = String::from_utf8(output.stdout).unwrap();
        assert!(!serialized.contains(root.to_str().unwrap()));
        assert!(!serialized.contains(refund["refund_hex"].as_str().unwrap()));
        serde_json::from_str::<Value>(&serialized).unwrap()
    };
    let review = run(&config);
    assert_eq!(
        review["spend_resolution"]["status"],
        "selected_window_required"
    );
    assert!(review["spend_resolution"]["selected_window"].is_null());

    let with_case = |case: &Value| {
        let mut selected = config.clone();
        let block = &vector["refund_blocks"][case["refund_block"].as_str().unwrap()];
        selected["observed_refund"]["inclusion"] = json!({
            "raw_block":write("refund-block.bin", &block["hex"]), "block_hash":block["hash"], "sha256":block["sha256"],
        });
        selected["inclusion"] = json!({
            "block_hash":case["funding_block_hash"], "merkle_block":write("funding-proof.bin", &case["funding_proof_hex"]),
        });
        selected["header_window"] = json!({
            "headers":write("headers.bin", &case["headers_hex"]), "anchor_hash":case["anchor_hash"],
            "anchor_height":case["anchor_height"],"tip_hash":case["tip_hash"],
        });
        selected
    };
    for (name, case) in vector["cases"].as_object().unwrap() {
        let selected = with_case(case);
        let review = run(&selected);
        assert_eq!(
            review["spend_resolution"],
            json!({
                "status":case["expected"], "outpoint":{"txid":funding["txid"],"vout":funding["vout"]},
                "selected_window":{"tip_hash":case["tip_hash"],"tip_height":case["tip_height"],"headers_sha256":case["headers_sha256"]},
                "canonicality":"not_established","finality":"not_established","action_permission":"none",
            }),
            "{name}"
        );
        let checked_claim = &review["claim_template"]["observed_claim"];
        let checked_refund = &review["observed_refund"];
        assert_eq!(checked_claim["wtxid"], claim["wtxid"]);
        assert_eq!(checked_refund["wtxid"], refund["refund_wtxid"]);
        assert_eq!(
            checked_claim["witness_inclusion"],
            "matched_selected_header"
        );
        assert_eq!(
            checked_refund["witness_inclusion"],
            "matched_selected_header"
        );
        assert_eq!(
            checked_claim["selected_window"]
                .get("claim_height")
                .is_some(),
            case["claim_located"].as_bool().unwrap()
        );
        assert_eq!(
            checked_refund["selected_window"]
                .get("refund_height")
                .is_some(),
            case["refund_located"].as_bool().unwrap()
        );
        assert_eq!(
            checked_refund["locktime_at_inclusion"],
            case["locktime_at_inclusion"]
        );
    }

    let mut selected = with_case(&vector["cases"]["claim"]);
    selected["claim_template"]["observed_claim"]["inclusion"] = Value::Null;
    selected["observed_refund"]["inclusion"] = Value::Null;
    let review = run(&selected);
    assert_eq!(
        review["spend_resolution"]["status"],
        "spend_not_established_in_selected_window"
    );
    selected["observed_refund"] = Value::Null;
    assert!(run(&selected).get("spend_resolution").is_none());
}

#[test]
fn bitcoin_refund_cli_uses_the_inclusion_height_or_preceding_median_time() {
    use bitcoin::hex::FromHex;

    let root = directory();
    let input = root.join("refund.json");
    let vector: Value =
        serde_json::from_slice(include_bytes!("../fixtures/bitcoin_refund_witness_v1.json"))
            .unwrap();
    let write = |name: &str, raw: &Value| {
        let path = root.join(name);
        fs::write(&path, Vec::from_hex(raw.as_str().unwrap()).unwrap()).unwrap();
        path
    };
    let run = |config: &Value| {
        fs::write(&input, serde_json::to_vec(config).unwrap()).unwrap();
        Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
            .arg("--bitcoin-funding-proof")
            .arg(&input)
            .output()
            .unwrap()
    };
    for (name, case) in vector["cases"].as_object().unwrap() {
        let profile = &vector["profiles"][case["profile"].as_str().unwrap()];
        let mut config = json!({
            "schema":"ptlc-bitcoin-funding-proof-v1",
            "alice_xonly":vector["alice_xonly"], "bob_xonly":vector["bob_xonly"], "amount_sat":vector["amount_sat"],
            "refund_locktime":profile["locktime"], "txid":profile["txid"], "vout":profile["vout"],
            "raw_transaction":write("funding.bin", &profile["funding_hex"]),
            "inclusion":{"block_hash":case["anchor_hash"], "merkle_block":write("funding-proof.bin", &case["funding_merkle_hex"])},
            "header_window":{
                "anchor_height":case["anchor_height"], "anchor_hash":case["anchor_hash"], "tip_hash":case["tip_hash"],
                "headers":write("headers.bin", &case["headers_hex"]),
            },
            "observed_refund":{
                "recipient_output_key":profile["recipient_output_key"], "fee_sat":profile["fee_sat"],
                "raw_transaction":write("refund.bin", &profile["refund_hex"]), "sha256":profile["refund_sha256"],
                "inclusion":{
                    "block_hash":case["refund_block_hash"], "raw_block":write("refund-block.bin", &case["refund_block_hex"]),
                    "sha256":case["refund_block_sha256"],
                },
            },
        });
        let output = run(&config);
        assert!(
            output.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let serialized = String::from_utf8(output.stdout).unwrap();
        assert!(!serialized.contains(root.to_str().unwrap()));
        assert!(!serialized.contains(profile["refund_hex"].as_str().unwrap()));
        let report: Value = serde_json::from_str(&serialized).unwrap();
        let reviewed = &report["observed_refund"];
        assert_eq!(reviewed["status"], "verified_refund_signature", "{name}");
        assert_eq!(reviewed["txid"], profile["refund_txid"]);
        assert_eq!(reviewed["wtxid"], profile["refund_wtxid"]);
        assert_eq!(reviewed["sighash"], profile["refund_sighash"]);
        assert_eq!(
            reviewed["recipient_amount_sat"],
            profile["refund_amount_sat"]
        );
        assert_eq!(reviewed["witness_inclusion"], "matched_selected_header");
        assert_eq!(reviewed["locktime_at_inclusion"], case["status"]);
        assert_eq!(
            reviewed["selected_window"],
            json!({
                "scope":"selected_linked_window","headers_sha256":case["headers_sha256"],
                "funding_height":case["anchor_height"],"refund_height":case["refund_height"],
                "refund_successors":1,"funding_index_in_refund_block":null,
                "status":"ordered","order":"later_block",
            })
        );
        if case["clock"].is_null() {
            assert!(reviewed.get("inclusion_clock").is_none());
        } else {
            let kind = if profile["kind"] == "block_height" {
                "including_block_height"
            } else {
                "previous_median_time_past"
            };
            assert_eq!(
                reviewed["inclusion_clock"],
                json!({"kind":kind,"value":case["clock"],"locktime":profile["locktime"]})
            );
        }
        assert_eq!(reviewed["canonicality"], "not_established");
        assert_eq!(reviewed["finality"], "not_established");
        assert_eq!(reviewed["action_permission"], "none");

        if name == "height_passed" {
            config["observed_refund"]["inclusion"]["sha256"] = json!("00".repeat(32));
            assert_proof_error(run(&config), "bitcoin_refund_block_digest");
            config["observed_refund"]["inclusion"] = Value::Null;
            let output = run(&config);
            assert!(output.status.success());
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            let reviewed = &report["observed_refund"];
            assert_eq!(reviewed["witness_inclusion"], "not_established");
            assert_eq!(reviewed["locktime_at_inclusion"], "not_established");
            assert!(reviewed.get("selected_window").is_none());
        }
    }
}

#[test]
fn bitcoin_nom_create_confirmation_follows_the_pinned_history_head() {
    use bitcoin::hex::FromHex;

    let root = directory();
    let view_dir = root.join("views");
    private_directory(&view_dir);
    let vector: Value = serde_json::from_slice(include_bytes!(
        "../fixtures/bitcoin_nom_confirmation_v1.json"
    ))
    .unwrap();
    let chain_id = vector["chain_id"].as_u64().unwrap();
    let id = |row: &Value| MomentumId {
        height: row["height"].as_u64().unwrap(),
        hash: bytes(&row["hash"]),
    };
    let anchor = AnchorPin {
        source_id: bytes(&vector["source_id"]),
        chain_id,
        anchor: id(&vector["anchor"]),
    };
    let pins: Vec<_> = vector["records"]
        .as_object()
        .unwrap()
        .values()
        .map(|row| ProducerPin {
            momentum: id(row),
            public_key: STANDARD
                .decode(row["publicKey"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        })
        .collect();
    let selection = Selection {
        source_id: anchor.source_id,
        chain_id,
        anchor: anchor.anchor,
        first_request_id: 1,
    };
    let producers = ProducerPins::new(selection, &pins).unwrap();
    let producer_digest = hex(&producers.digest());
    drop(ViewHistory::create_pinned(&view_dir, anchor, producers.clone()).unwrap());
    let append_to = |name: &str, directory: &Path, producers: &ProducerPins| {
        let rows: Vec<_> = vector["views"][name]
            .as_array()
            .unwrap()
            .iter()
            .map(|key| vector["records"][key.as_str().unwrap()].clone())
            .collect();
        let tip = rows.last().unwrap().clone();
        let transcript = Transcript {
            frontier_before: reply(1, tip.clone()),
            momentums: Some(reply(2, json!({"count":tip["height"],"list":rows}))),
            frontier_after: reply(3, tip),
        };
        let mut history =
            ViewHistory::open_pinned(directory, anchor, producers.clone(), None).unwrap();
        let checkpoint = history.append(1, &transcript).unwrap();
        hex(&checkpoint.digest)
    };
    let append = |name: &str| append_to(name, &view_dir, &producers);
    let config_producers = |pins: &[ProducerPin]| -> Vec<Value> {
        pins.iter()
            .map(|pin| {
                json!({
                    "momentum":{"height":pin.momentum.height,"hash":hex(&pin.momentum.hash)},
                    "public_key":hex(&pin.public_key),
                })
            })
            .collect()
    };
    let config_pins = config_producers(&pins);
    let copy_view = |name: &str| {
        let retained = root.join(name);
        private_directory(&retained);
        for file in fs::read_dir(&view_dir).unwrap() {
            let file = file.unwrap();
            assert!(file.file_type().unwrap().is_file());
            fs::copy(file.path(), retained.join(file.file_name())).unwrap();
        }
        retained
    };
    let profile: Value =
        serde_json::from_slice(include_bytes!("../fixtures/bitcoin_v1b_funding_v1.json")).unwrap();
    let proof: Value =
        serde_json::from_slice(include_bytes!("../fixtures/bitcoin_funding_proof_v1.json"))
            .unwrap();
    let claims: Value =
        serde_json::from_slice(include_bytes!("../fixtures/bitcoin_claim_template_v1.json"))
            .unwrap();
    let signatures: Value = serde_json::from_slice(include_bytes!(
        "../fixtures/bitcoin_claim_presignature_v1.json"
    ))
    .unwrap();
    let locks: Value =
        serde_json::from_slice(include_bytes!("../fixtures/bitcoin_nom_point_lock_v1.json"))
            .unwrap();
    let binary = |name: &str, field: &Value| {
        let path = root.join(name);
        fs::write(&path, Vec::from_hex(field.as_str().unwrap()).unwrap()).unwrap();
        path
    };
    let selected = &locks["cases"][0];
    let create = root.join("create.json");
    fs::write(&create, selected["create_block_json"].as_str().unwrap()).unwrap();
    assert_eq!(selected["entry_id"], vector["create_hash"]);
    let claim = &claims["cases"][0];
    let pre = &signatures["cases"][0];
    let config = json!({
        "schema":"ptlc-bitcoin-funding-proof-v1",
        "alice_xonly":profile["alice_xonly"], "bob_xonly":profile["bob_xonly"],
        "refund_locktime":proof["refund_locktime"], "amount_sat":profile["amount_sat"],
        "txid":proof["txid"], "vout":proof["vout"],
        "raw_transaction":binary("funding.bin", &proof["transaction_hex"]),
        "claim_template":{
            "raw_transaction":binary("claim.bin", &claim["transaction_hex"]),
            "recipient_output_key":claim["recipient_output_key"], "fee_sat":claim["fee_sat"],
            "alice_pre_signature":{
                "expected_adaptor_point":pre["expected_adaptor_point"], "wire_hex":pre["wire_hex"],
                "nom_point_lock":{
                    "chain_id":chain_id, "entry_id":selected["entry_id"], "recipient":locks["recipient"],
                    "funder":locks["funder"], "expires_at":locks["expires_at"], "token":locks["token"],
                    "amount":locks["amount"], "create_block":create, "create_sha256":selected["create_sha256"],
                },
            },
        },
    });
    let input = root.join("confirmation.json");
    let run_proof = |config: &Value| {
        fs::write(&input, serde_json::to_vec(config).unwrap()).unwrap();
        Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
            .arg("--bitcoin-funding-proof")
            .arg(&input)
            .output()
            .unwrap()
    };
    let run = |confirmation: &Value| {
        let mut config = config.clone();
        config["claim_template"]["alice_pre_signature"]["nom_point_lock"]["confirmation"] =
            confirmation.clone();
        run_proof(&config)
    };
    let observe = |confirmation: &Value| {
        let output = run(confirmation);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let serialized = String::from_utf8(output.stdout).unwrap();
        assert!(!serialized.contains(root.to_str().unwrap()));
        let report: Value = serde_json::from_str(&serialized).unwrap();
        assert_eq!(report["action_permission"], "none");
        report["claim_template"]["alice_pre_signature"]["nom_point_lock"].clone()
    };
    let receive = |name: &str| {
        let row = &vector["receives"][name];
        let path = root.join(format!("{name}.json"));
        fs::write(&path, row["block_json"].as_str().unwrap()).unwrap();
        json!({"block":path, "sha256":row["capture_sha256"]})
    };
    let patch_window = |name: &str| {
        let pins: Vec<_> = vector["views"][name].as_array().unwrap().iter().map(|key| {
            let key = key.as_str().unwrap();
            let row = &vector["records"][key];
            let patch = &vector["patches"][key];
            let path = binary(&format!("{key}.patch"), &patch["hex"]);
            json!({"height":row["height"], "hash":row["hash"], "path":path, "sha256":patch["sha256"]})
        }).collect();
        json!(pins)
    };

    let awaiting = append("awaiting");
    let awaiting_view = copy_view("retained-awaiting-view");
    let mut confirmation = json!({
        "view_history":view_dir,
        "history":{"source_id":vector["source_id"],"anchor":vector["anchor"],"producers":config_pins},
        "producer_selection":producer_digest, "expected_head":awaiting,
    });
    let report = observe(&confirmation);
    assert_eq!(report["selected_view"]["status"], "awaiting_receive");
    assert_eq!(report["receive_execution"], "not_established");
    confirmation["receive"] = receive("success");
    assert_eq!(
        observe(&confirmation)["selected_view"]["status"],
        "receive_outside_view"
    );

    let accepted = append("accepted");
    assert_proof_error(run(&confirmation), "bitcoin_nom_view_head");
    confirmation["expected_head"] = json!(accepted);
    let log = view_dir.join("views-v1.log");
    let before = fs::read(&log).unwrap();
    let report = observe(&confirmation);
    assert_eq!(fs::read(&log).unwrap(), before);
    assert_eq!(report["receive_execution"], "success_in_selected_view");
    let selected_view = &report["selected_view"];
    assert_eq!(selected_view["status"], "accepted_in_view");
    assert_eq!(selected_view["checkpoint"], accepted);
    assert_eq!(
        selected_view["send_included_at"]["hash"],
        vector["records"]["sent"]["hash"]
    );
    assert_eq!(
        selected_view["receive"]["hash"],
        vector["receives"]["success"]["hash"]
    );
    assert_eq!(
        selected_view["receive"]["included_at"]["hash"],
        vector["records"]["received"]["hash"]
    );
    assert_eq!(
        selected_view["receive_capture_sha256"],
        vector["receives"]["success"]["capture_sha256"]
    );
    assert!(selected_view.get("entry_state").is_none());
    assert!(report.get("observed_reclaim").is_none());

    let mut reclaim_proof = config.clone();
    let lock = reclaim_proof
        .pointer_mut("/claim_template/alice_pre_signature/nom_point_lock")
        .unwrap();
    lock["observed_reclaim"] = json!({"block":create,"block_hash":selected["entry_id"],"sha256":selected["create_sha256"]});
    assert_proof_error(
        run_proof(&reclaim_proof),
        "bitcoin_nom_reclaim_requires_pinned_view",
    );
    let lock = reclaim_proof
        .pointer_mut("/claim_template/alice_pre_signature/nom_point_lock")
        .unwrap();
    lock["confirmation"] = confirmation.clone();
    lock["observed_reclaim"]["funder_receive"] = receive("success");
    assert_proof_error(
        run_proof(&reclaim_proof),
        "bitcoin_nom_reclaim_contract_receive_required",
    );
    let lock = reclaim_proof
        .pointer_mut("/claim_template/alice_pre_signature/nom_point_lock")
        .unwrap();
    lock["observed_reclaim"]
        .as_object_mut()
        .unwrap()
        .remove("funder_receive");
    assert_proof_error(run_proof(&reclaim_proof), "bitcoin_nom_reclaim_profile");
    let lock = reclaim_proof
        .pointer_mut("/claim_template/alice_pre_signature/nom_point_lock")
        .unwrap();
    lock["observed_reclaim"]["sha256"] = json!("00".repeat(32));
    assert_proof_error(
        run_proof(&reclaim_proof),
        "bitcoin_nom_reclaim_capture_digest_or_size",
    );
    assert_eq!(fs::read(&log).unwrap(), before);

    let current = patch_window("accepted");
    confirmation["entry_patch_window"] = current.clone();
    let entry_state = |value: &Value| observe(value)["selected_view"]["entry_state"].clone();
    let checked = entry_state(&confirmation);
    let mut digest = Sha256::new();
    digest.update(b"Zenon/PTLC/NoM/entry-patch-window/v1\0");
    digest.update(3u64.to_be_bytes());
    for row in current.as_array().unwrap() {
        digest.update(row["height"].as_u64().unwrap().to_be_bytes());
        digest.update(bytes::<32>(&row["hash"]));
        digest.update(bytes::<32>(&row["sha256"]));
    }
    let at_receive = json!({
        "status":"matched_terms",
        "momentum":{"height":vector["records"]["received"]["height"],"hash":vector["records"]["received"]["hash"]},
    });
    assert_eq!(
        checked,
        json!({
            "scope":"producer_pinned_selected_view", "funding_write":at_receive, "at_tip":at_receive,
            "reclaim_lock_at_tip":{"status":"unobserved"},
            "patch_count":3, "window_sha256":hex(&digest.finalize()),
            "canonicality":"not_established", "finality":"not_established", "action_permission":"none",
        })
    );

    let archives: Value = serde_json::from_slice(include_bytes!(
        "../fixtures/bitcoin_funding_spend_archive_v1.json"
    ))
    .unwrap();
    let bitcoin = &archives["cases"]["known_claim"];
    let blocks = bitcoin["archive"].as_array().unwrap();
    let block_pins: Vec<_> = blocks.iter().map(|block| json!({
        "height":block["height"],"block_hash":block["hash"],"sha256":block["sha256"],
        "raw_block":binary(&format!("funding-archive-{}.bin",block["height"].as_u64().unwrap()), &block["hex"]),
    })).collect();
    let short_headers = root.join("funding-and-genesis-headers.bin");
    let headers = bitcoin["headers_hex"].as_str().unwrap();
    fs::write(
        &short_headers,
        Vec::from_hex(&headers[..2 * 80 * 2]).unwrap(),
    )
    .unwrap();
    let mut joint = config.clone();
    let confirmation_path = "/claim_template/alice_pre_signature/nom_point_lock/confirmation";
    joint["claim_template"]["alice_pre_signature"]["nom_point_lock"]["confirmation"] =
        confirmation.clone();
    joint["inclusion"] = json!({
        "block_hash":blocks[0]["hash"],"merkle_block":binary("joint-funding-proof.bin", &bitcoin["funding_merkle_hex"]),
    });
    joint["header_window"] = json!({
        "anchor_height":0,"anchor_hash":archives["genesis_hash"],"tip_hash":blocks[0]["hash"],"headers":short_headers,
        "validation":"bitcoin_core_regtest","block_archive":[block_pins[0]],
    });
    joint["timing"] = json!({
        "nom_disclosure_time":1_999_999_990u64,"nom_earliest_expiry":2_000_000_005u64,"nom_latest_expiry":2_000_000_015u64,
        "bitcoin_earliest_refund":2_000_000_050u64,"nom_resolution_seconds":3,"bitcoin_resolution_seconds":5,"safety_margin_seconds":1,
    });
    joint["cross_chain_funding"] =
        json!({"minimum_bitcoin_successors":0,"minimum_nom_successors":1});
    let review_joint = |config: &Value| {
        let output = run_proof(config);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let serialized = String::from_utf8(output.stdout).unwrap();
        assert!(!serialized.contains(root.to_str().unwrap()));
        serde_json::from_str::<Value>(&serialized).unwrap()["cross_chain_funding"].clone()
    };
    let matched = review_joint(&joint);
    assert_eq!(matched["status"], "conditions_met_in_selected_views");
    assert_eq!(matched["bitcoin"]["successors"], 0);
    assert_eq!(matched["nom"]["successors_after_receive"], 1);
    assert_eq!(matched["nom"]["checkpoint"], accepted);
    assert_eq!(
        matched["nom"]["tip_timestamp"],
        vector["records"]["next"]["timestamp"]
    );
    assert_eq!(matched["nom"]["expires_at"], locks["expires_at"]);
    assert_eq!(matched["nom"]["receive_write_remains_current"], true);
    assert_eq!(matched["caller_timing_model_fits"], true);
    assert_eq!(matched["cross_chain_clock_binding"], "not_established");
    assert_eq!(matched["canonicality"], "not_established");
    assert_eq!(matched["finality"], "not_established");
    assert_eq!(matched["action_permission"], "none");
    let receipt = Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
        .arg("--bitcoin-receipt")
        .arg(&input)
        .output()
        .unwrap();
    assert!(receipt.status.success());
    let receipt: Value = serde_json::from_slice(&receipt.stdout).unwrap();
    assert_eq!(receipt["payload"]["report"]["cross_chain_funding"], matched);
    assert!(
        receipt["payload"]["report"]
            .get("cross_chain_refund")
            .is_none()
    );

    let capture_dir = root.join("checked-bitcoin-regtest-capture");
    private_directory(&capture_dir);
    let observer_input = root.join("bitcoin-observation.json");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut observation_config = json!({
        "schema":"ptlc-bitcoin-regtest-observation-v1","curl":test_curl(),
        "endpoint":listener.local_addr().unwrap().to_string(),"operator_source":hex(&[27; 32]),
        "capture_directory":capture_dir,
        "tip":{"height":1,"hash":blocks[0]["hash"]},"funding_block":{"height":1,"hash":blocks[0]["hash"]},
        "alice_xonly":joint["alice_xonly"],"bob_xonly":joint["bob_xonly"],
        "amount_sat":joint["amount_sat"],"refund_locktime":joint["refund_locktime"],
        "txid":joint["txid"],"vout":joint["vout"],"raw_transaction":joint["raw_transaction"],
    });
    let frontier = json!({"chain":"regtest","blocks":1,"bestblockhash":blocks[0]["hash"]});
    let exchanges = [
        ("getblockchaininfo", json!([]), frontier.clone()),
        (
            "getblockheader",
            json!([blocks[0]["hash"], false]),
            json!(&headers[160..320]),
        ),
        (
            "getblockheader",
            json!([archives["genesis_hash"], false]),
            json!(&headers[..160]),
        ),
        (
            "gettxoutproof",
            json!([[joint["txid"]], blocks[0]["hash"]]),
            bitcoin["funding_merkle_hex"].clone(),
        ),
        (
            "getblock",
            json!([blocks[0]["hash"], 0]),
            blocks[0]["hex"].clone(),
        ),
        ("getblockchaininfo", json!([]), frontier),
    ]
    .into_iter()
    .enumerate()
    .map(|(index, (method, params, result))| {
        let id = index + 1;
        (
            json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}),
            serde_json::to_vec(&json!({"jsonrpc":"2.0","id":id,"result":result})).unwrap(),
        )
    });
    fs::write(
        &observer_input,
        serde_json::to_vec(&observation_config).unwrap(),
    )
    .unwrap();
    let server = thread::spawn(move || serve_observation(listener, exchanges));
    let output = Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
        .arg("--bitcoin-regtest-observe")
        .arg(&observer_input)
        .output()
        .unwrap();
    server.join().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let capture: Value = serde_json::from_slice(&output.stdout).unwrap();
    observation_config["curl"] = json!("unused-curl");
    let original = serde_json::to_vec(&observation_config).unwrap();
    fs::write(&observer_input, &original).unwrap();
    let mut pinned = joint.clone();
    for key in ["raw_transaction", "inclusion", "header_window"] {
        pinned.as_object_mut().unwrap().remove(key);
    }
    pinned["retained_regtest"] = json!({
        "observation_config":observer_input,"selection_id":capture["selection_id"],"manifest_sha256":capture["manifest_sha256"],
    });
    assert_eq!(review_joint(&pinned), matched);
    let issued = Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
        .arg("--bitcoin-receipt")
        .arg(&input)
        .output()
        .unwrap();
    assert!(issued.status.success());
    let receipt_file = root.join("retained-regtest-receipt.json");
    fs::write(&receipt_file, &issued.stdout).unwrap();
    assert!(!String::from_utf8_lossy(&issued.stdout).contains(root.to_str().unwrap()));
    let issued: Value = serde_json::from_slice(&issued.stdout).unwrap();
    let binding = json!({"source_id":capture["source_id"],"selection_id":capture["selection_id"],
        "manifest_sha256":capture["manifest_sha256"],"source_authentication":"not_established"});
    assert_eq!(issued["payload"]["report"]["retained_regtest"], binding);
    assert_eq!(issued["payload"]["report"]["cross_chain_funding"], matched);
    let checked = Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
        .arg("--verify-bitcoin-receipt")
        .arg(&input)
        .arg(&receipt_file)
        .output()
        .unwrap();
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stderr)
    );
    let manual = root.join("manual-joint-proof.json");
    fs::write(&manual, serde_json::to_vec(&joint).unwrap()).unwrap();
    let paired = Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
        .arg("--bitcoin-comparison-receipt")
        .arg(&manual)
        .arg(&input)
        .output()
        .unwrap();
    assert!(
        paired.status.success(),
        "{}",
        String::from_utf8_lossy(&paired.stderr)
    );
    let paired: Value = serde_json::from_slice(&paired.stdout).unwrap();
    let compared = &paired["payload"]["report"];
    assert_eq!(compared["relation"], "same_tip");
    assert!(compared["left"].get("retained_regtest").is_none());
    assert_eq!(compared["right"]["retained_regtest"], binding);
    assert_eq!(
        paired["payload"]["right_proof_receipt_digest"],
        issued["digest"]
    );

    let history_dir = root.join("retained-regtest-history");
    private_directory(&history_dir);
    let history_config = root.join("retained-regtest-history.json");
    let run_history = |flag: &str, config: &Path| {
        let output = Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
            .arg(flag)
            .arg(&history_dir)
            .arg(config)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let initialized = run_history("--bitcoin-history-init", &manual);
    fs::write(&history_config, serde_json::to_vec(&json!({
        "schema":"ptlc-bitcoin-history-append-v1","expected_head":initialized["head"]["checkpoint"],
        "previous_proof":manual,"next_proof":input,
    })).unwrap()).unwrap();
    let appended = run_history("--bitcoin-history-append", &history_config);
    assert_eq!(appended["status"], "appended");
    fs::write(&history_config, serde_json::to_vec(&json!({
        "schema":"ptlc-bitcoin-history-replay-v1","required_head":appended["head"]["checkpoint"],
        "proofs":[manual,input],
    })).unwrap()).unwrap();
    let replayed = run_history("--bitcoin-history-replay", &history_config);
    assert_eq!(replayed["head"], appended["head"]);
    assert_eq!(replayed["replayed_comparisons"], 1);

    let mut rejected = pinned.clone();
    rejected["header_window"] = joint["header_window"].clone();
    assert_proof_error(
        run_proof(&rejected),
        "bitcoin_retained_regtest_conflicting_inputs",
    );
    let mut rejected = pinned.clone();
    rejected["vout"] = json!(joint["vout"].as_u64().unwrap() + 1);
    assert_proof_error(run_proof(&rejected), "bitcoin_observation_contract_binding");
    let mut rejected = pinned.clone();
    rejected["retained_regtest"]["manifest_sha256"] = json!(hex(&[0; 32]));
    assert_proof_error(run_proof(&rejected), "bitcoin_observation_manifest_pin");
    observation_config["operator_source"] = json!(hex(&[28; 32]));
    fs::write(
        &observer_input,
        serde_json::to_vec(&observation_config).unwrap(),
    )
    .unwrap();
    assert_proof_error(run_proof(&pinned), "bitcoin_observation_manifest_pin");
    fs::write(&observer_input, original).unwrap();
    let retained_block = capture_dir.join(
        capture["proof_config"]["header_window"]["block_archive"][0]["raw_block"]
            .as_str()
            .unwrap(),
    );
    let bytes = fs::read(&retained_block).unwrap();
    fs::write(&retained_block, &bytes[..bytes.len() - 1]).unwrap();
    assert_proof_error(run_proof(&pinned), "bitcoin_observation_retained_object");
    assert_eq!(fs::read(&retained_block).unwrap(), bytes[..bytes.len() - 1]);

    let mut paired_refund = joint.clone();
    paired_refund["cross_chain_funding"] = Value::Null;
    paired_refund["cross_chain_refund"] =
        json!({"minimum_bitcoin_successors":0,"minimum_nom_successors":0});
    let output = run_proof(&paired_refund);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let refund = &report["cross_chain_refund"];
    assert_eq!(refund["status"], "refund_conditions_not_met");
    assert_eq!(refund["binding"]["nom_entry_id"], selected["entry_id"]);
    assert_eq!(
        refund["bitcoin"]["status"],
        "no_spend_observed_in_complete_archive"
    );
    assert_eq!(refund["bitcoin"]["successors"], Value::Null);
    assert_eq!(refund["nom"]["status"], "reclaim_evidence_not_supplied");
    assert_eq!(refund["nom"]["checkpoint"], accepted);
    assert_eq!(refund["nom"]["successors"], Value::Null);
    assert_eq!(refund["action_permission"], "none");
    let receipt = Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
        .arg("--bitcoin-receipt")
        .arg(&input)
        .output()
        .unwrap();
    assert!(receipt.status.success());
    let refund_receipt: Value = serde_json::from_slice(&receipt.stdout).unwrap();
    assert_eq!(
        &refund_receipt["payload"]["report"]["cross_chain_refund"],
        refund
    );

    let mut missing_archive = paired_refund.clone();
    missing_archive["header_window"]["block_archive"] = Value::Null;
    assert_proof_error(
        run_proof(&missing_archive),
        "bitcoin_cross_chain_refund_archive_required",
    );
    let mut missing_nom = paired_refund.clone();
    missing_nom
        .pointer_mut(confirmation_path)
        .map(|value| *value = Value::Null)
        .unwrap();
    assert_proof_error(
        run_proof(&missing_nom),
        "bitcoin_cross_chain_refund_nom_required",
    );
    paired_refund["header_window"]["validation"] = json!("linked");
    assert_proof_error(
        run_proof(&paired_refund),
        "bitcoin_cross_chain_refund_regtest_required",
    );

    let compare_joint = |flag: &str, left: &Value, right: &Value| {
        let left_path = root.join("joint-compare-left.json");
        let right_path = root.join("joint-compare-right.json");
        fs::write(&left_path, serde_json::to_vec(left).unwrap()).unwrap();
        fs::write(&right_path, serde_json::to_vec(right).unwrap()).unwrap();
        Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
            .arg(flag)
            .arg(left_path)
            .arg(right_path)
            .output()
            .unwrap()
    };
    let compare_checked = |flag: &str, left: &Value, right: &Value| {
        let output = compare_joint(flag, left, right);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let serialized = String::from_utf8(output.stdout).unwrap();
        assert!(!serialized.contains(root.to_str().unwrap()));
        serde_json::from_str::<Value>(&serialized).unwrap()
    };
    let retained = copy_view("retained-accepted-view");
    let mut pinned = joint.clone();
    pinned.pointer_mut(confirmation_path).unwrap()["view_history"] = json!(retained);
    let legacy_comparison = compare_checked("--bitcoin-compare", &pinned, &pinned);
    assert!(
        legacy_comparison["cross_chain_funding"]
            .get("nom_branch")
            .is_none()
    );
    let mut ancestry = pinned.clone();
    ancestry["cross_chain_funding"]["compare_nom_branch"] = json!(true);
    let same = compare_checked("--bitcoin-compare", &ancestry, &ancestry);
    assert_eq!(
        same["cross_chain_funding"]["nom_branch"],
        json!({
            "status":"compared","scope":"producer_pinned_selected_momentum_sequences","relation":"same_tip",
            "last_common":{"height":vector["records"]["next"]["height"],"hash":vector["records"]["next"]["hash"]},
        })
    );
    let one_sided = compare_checked("--bitcoin-compare", &pinned, &ancestry);
    assert_eq!(
        one_sided["cross_chain_funding"]["status"],
        "compared_same_policy"
    );
    assert_eq!(
        one_sided["cross_chain_funding"]["nom_branch"],
        json!({"status":"both_branch_selections_required"})
    );

    let mut earlier = ancestry.clone();
    let early_confirmation = earlier.pointer_mut(confirmation_path).unwrap();
    early_confirmation["expected_head"] = json!(awaiting);
    early_confirmation["view_history"] = json!(awaiting_view);
    early_confirmation["entry_patch_window"] = patch_window("awaiting");
    let extension = compare_checked("--bitcoin-compare", &earlier, &ancestry);
    let branch = &extension["cross_chain_funding"]["nom_branch"];
    assert_eq!(branch["relation"], "left_tip_is_ancestor");
    assert_eq!(
        branch["last_common"]["hash"],
        vector["records"]["sent"]["hash"]
    );
    let reverse = compare_checked("--bitcoin-compare", &ancestry, &earlier);
    assert_eq!(
        reverse["cross_chain_funding"]["nom_branch"]["relation"],
        "right_tip_is_ancestor"
    );

    let alternate = root.join("alternate-producer-selection");
    private_directory(&alternate);
    let accepted_momentums: Vec<_> = vector["views"]["accepted"]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| id(&vector["records"][name.as_str().unwrap()]))
        .collect();
    let alternate_pins: Vec<_> = pins
        .iter()
        .filter(|pin| accepted_momentums.contains(&pin.momentum))
        .copied()
        .collect();
    let alternate_producers = ProducerPins::new(selection, &alternate_pins).unwrap();
    drop(ViewHistory::create_pinned(&alternate, anchor, alternate_producers.clone()).unwrap());
    let mut changed_selection = ancestry.clone();
    let alternate_confirmation = changed_selection.pointer_mut(confirmation_path).unwrap();
    alternate_confirmation["view_history"] = json!(alternate);
    alternate_confirmation["expected_head"] =
        json!(append_to("accepted", &alternate, &alternate_producers));
    alternate_confirmation["producer_selection"] = json!(hex(&alternate_producers.digest()));
    alternate_confirmation["history"]["producers"] = json!(config_producers(&alternate_pins));
    let compared_selection = compare_checked("--bitcoin-compare", &ancestry, &changed_selection);
    assert_eq!(
        compared_selection["cross_chain_funding"]["nom_branch"],
        json!({"status":"different_producer_selection"})
    );

    let mut shallow = joint.clone();
    shallow["cross_chain_funding"] =
        json!({"minimum_bitcoin_successors":1,"minimum_nom_successors":2});
    let minima = compare_checked("--bitcoin-compare", &joint, &shallow);
    assert_eq!(minima["cross_chain_funding"]["status"], "policy_changed");
    assert_eq!(
        minima["cross_chain_funding"]["successor_minima_match"],
        false
    );
    assert_eq!(
        minima["cross_chain_funding"]["clock_assumptions_match"],
        true
    );
    assert_eq!(
        minima["cross_chain_funding"]["condition_differences"],
        Value::Null
    );
    let shallow = review_joint(&shallow);
    assert_eq!(shallow["status"], "conditions_not_met");
    assert_eq!(shallow["bitcoin"]["minimum_met"], false);
    assert_eq!(shallow["nom"]["minimum_met"], false);
    let mut inconsistent_clock = joint.clone();
    inconsistent_clock["timing"]["nom_disclosure_time"] = json!(2_000_000_001u64);
    let clock = compare_checked("--bitcoin-compare", &joint, &inconsistent_clock);
    assert_eq!(clock["cross_chain_funding"]["status"], "policy_changed");
    assert_eq!(clock["cross_chain_funding"]["successor_minima_match"], true);
    assert_eq!(
        clock["cross_chain_funding"]["clock_assumptions_match"],
        false
    );
    assert_eq!(
        clock["cross_chain_funding"]["condition_differences"],
        Value::Null
    );
    let inconsistent_clock = review_joint(&inconsistent_clock);
    assert_eq!(inconsistent_clock["status"], "conditions_not_met");
    assert_eq!(inconsistent_clock["caller_timing_model_fits"], false);
    let mut spent = joint.clone();
    spent["header_window"]["headers"] =
        json!(binary("joint-spent-headers.bin", &bitcoin["headers_hex"]));
    spent["header_window"]["tip_hash"] = bitcoin["tip_hash"].clone();
    spent["header_window"]["block_archive"] = json!(block_pins);
    let mut outcome = spent.clone();
    outcome["cross_chain_funding"] = Value::Null;
    outcome["cross_chain_outcome"] =
        json!({"minimum_bitcoin_successors":0,"minimum_nom_successors":0});
    let observed: Value =
        serde_json::from_slice(include_bytes!("../fixtures/bitcoin_claim_witness_v1.json"))
            .unwrap();
    let observed_pre =
        &signatures["cases"][observed["matching_pre_signature_case"].as_u64().unwrap() as usize];
    assert_ne!(
        &pre["wire_hex"].as_str().unwrap()[2..66],
        &observed_pre["wire_hex"].as_str().unwrap()[2..66]
    );
    outcome["claim_template"]["observed_claim"] = json!({
        "raw_transaction":binary("outcome-claim.bin",&observed["transaction_hex"]),"sha256":observed["transaction_sha256"],
        "verify_adaptor_completion":true,"verify_completion_placement":true,
    });
    let output = run_proof(&outcome);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let selected_outcome = &report["cross_chain_outcome"];
    assert_eq!(
        selected_outcome["observed_pattern"],
        "neither_placement_established"
    );
    assert_eq!(selected_outcome["paired_depth_met"], false);
    assert_eq!(
        selected_outcome["bitcoin"]["archive_status"],
        "claim_observed_in_complete_archive"
    );
    assert_eq!(
        selected_outcome["bitcoin"]["claim_completion_status"],
        "different_nonce"
    );
    assert_eq!(selected_outcome["bitcoin"]["outcome"], Value::Null);
    assert_eq!(selected_outcome["nom"]["checkpoint"], accepted);
    assert_eq!(selected_outcome["nom"]["unlock_reviewed"], false);
    assert_eq!(selected_outcome["nom"]["reclaim_reviewed"], false);
    let receipt = Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
        .arg("--bitcoin-receipt")
        .arg(&input)
        .output()
        .unwrap();
    assert!(receipt.status.success());
    let record: Value = serde_json::from_slice(&receipt.stdout).unwrap();
    assert_eq!(
        &record["payload"]["report"]["cross_chain_outcome"],
        selected_outcome
    );
    assert!(selected_outcome.get("comparison_requested").is_none());
    let mut left = outcome.clone();
    left["header_window"] = joint["header_window"].clone();
    let prior_comparison = compare_checked("--bitcoin-comparison-receipt", &left, &outcome);
    assert!(
        prior_comparison["payload"]["report"]
            .get("cross_chain_outcome")
            .is_none()
    );
    left["cross_chain_outcome"]["compare_outcomes"] = json!(true);
    let partial = compare_checked("--bitcoin-compare", &left, &outcome);
    assert_eq!(
        partial["cross_chain_outcome"],
        json!({
            "status":"both_outcome_comparisons_required","left_requested":true,"right_requested":false,"action_permission":"none",
        })
    );
    let mut right = outcome.clone();
    right["cross_chain_outcome"]["compare_outcomes"] = json!(true);
    let compared_outcome = compare_checked("--bitcoin-compare", &left, &right);
    assert_eq!(compared_outcome["relation"], "left_tip_is_ancestor");
    let mixed = &compared_outcome["cross_chain_outcome"];
    assert_eq!(mixed["status"], "compared");
    assert_eq!(mixed["bitcoin_placement_relation"], "no_verified_position");
    assert_eq!(mixed["nom_checkpoint_relation"], "same_checkpoint");
    assert_eq!(mixed["paired_depth_relation"], "met_in_neither");
    let scoped_receipt = compare_checked("--bitcoin-comparison-receipt", &left, &right);
    assert_eq!(
        &scoped_receipt["payload"]["report"]["cross_chain_outcome"],
        mixed
    );
    assert_ne!(
        scoped_receipt["payload"]["left_proof_receipt_digest"],
        prior_comparison["payload"]["left_proof_receipt_digest"]
    );
    assert_ne!(
        scoped_receipt["payload"]["right_proof_receipt_digest"],
        prior_comparison["payload"]["right_proof_receipt_digest"]
    );

    let source = root.join("outcome-history");
    private_directory(&source);
    let left_path = root.join("joint-compare-left.json");
    let right_path = root.join("joint-compare-right.json");
    let input_path = root.join("outcome-history-input.json");
    let history = |command: &str, config: &Path| {
        let output = Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
            .arg(command)
            .arg(&source)
            .arg(config)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let initial = history("--bitcoin-history-init", &left_path);
    fs::write(
        &input_path,
        serde_json::to_vec(&json!({
            "schema":"ptlc-bitcoin-history-append-v1","expected_head":initial["head"]["checkpoint"],
            "previous_proof":left_path,"next_proof":right_path,
        }))
        .unwrap(),
    )
    .unwrap();
    let appended = history("--bitcoin-history-append", &input_path);
    let digest = appended["head"]["comparison_receipt_sha256"]
        .as_str()
        .unwrap();
    let stored: Value =
        serde_json::from_slice(&fs::read(source.join(format!("{digest}.bcmp"))).unwrap()).unwrap();
    assert_eq!(stored, scoped_receipt);
    fs::write(&input_path, serde_json::to_vec(&json!({
        "schema":"ptlc-bitcoin-history-replay-v1","required_head":appended["head"]["checkpoint"],
        "proofs":[left_path,right_path],
    })).unwrap()).unwrap();
    let replayed = history("--bitcoin-history-replay", &input_path);
    assert_eq!(replayed["replayed_comparisons"], 1);
    assert_eq!(replayed["receipt_integrity"], "replayed_exact_stored_bytes");

    let mut no_history = outcome.clone();
    *no_history.pointer_mut(confirmation_path).unwrap() = Value::Null;
    assert_proof_error(
        run_proof(&no_history),
        "bitcoin_cross_chain_outcome_nom_required",
    );
    outcome["header_window"]["block_archive"] = Value::Null;
    assert_proof_error(
        run_proof(&outcome),
        "bitcoin_cross_chain_outcome_archive_required",
    );
    let compared = compare_checked("--bitcoin-compare", &joint, &spent);
    assert_eq!(compared["relation"], "left_tip_is_ancestor");
    let combined = &compared["cross_chain_funding"];
    assert_eq!(combined["status"], "compared_same_policy");
    assert_eq!(combined["nom_checkpoint_relation"], "same_checkpoint");
    assert_eq!(combined["terms"]["nom_entry_id"], vector["create_hash"]);
    assert_eq!(combined["left"]["conditions_met"], true);
    assert_eq!(combined["right"]["conditions_met"], false);
    assert_eq!(
        combined["condition_differences"],
        json!({
            "met_only_in_left":["no_bitcoin_spend_in_selected_view"],"met_only_in_right":[],
        })
    );
    assert_eq!(combined["action_permission"], "none");
    let reversed = compare_checked("--bitcoin-compare", &spent, &joint);
    assert_eq!(
        reversed["cross_chain_funding"]["condition_differences"]["met_only_in_right"],
        json!(["no_bitcoin_spend_in_selected_view"])
    );
    let paired_receipt = compare_checked("--bitcoin-comparison-receipt", &joint, &spent);
    assert_eq!(
        &paired_receipt["payload"]["report"]["cross_chain_funding"],
        combined
    );
    let spent = review_joint(&spent);
    assert_eq!(spent["status"], "conditions_not_met");
    assert_eq!(
        spent["bitcoin"]["no_spend_observed_in_selected_view"],
        false
    );
    let mut missing_archive = joint.clone();
    missing_archive["header_window"]["block_archive"] = Value::Null;
    assert_proof_error(
        run_proof(&missing_archive),
        "bitcoin_cross_chain_funding_bitcoin",
    );
    let mut missing_patches = joint.clone();
    missing_patches.pointer_mut(confirmation_path).unwrap()["entry_patch_window"] = Value::Null;
    assert_proof_error(
        run_proof(&missing_patches),
        "bitcoin_cross_chain_funding_nom",
    );

    let mut legacy = joint.clone();
    legacy["cross_chain_funding"] = Value::Null;
    let partial = compare_checked("--bitcoin-compare", &joint, &legacy);
    assert_eq!(
        partial["cross_chain_funding"],
        json!({
            "status":"both_funding_reviews_required","left_reviewed":true,"right_reviewed":false,"action_permission":"none",
        })
    );
    let reformatted_path = root.join("reformatted-create.json");
    let mut reformatted = selected["create_block_json"]
        .as_str()
        .unwrap()
        .as_bytes()
        .to_vec();
    reformatted.push(b'\n');
    fs::write(&reformatted_path, &reformatted).unwrap();
    let mut different_capture = joint.clone();
    let point_lock =
        &mut different_capture["claim_template"]["alice_pre_signature"]["nom_point_lock"];
    point_lock["create_block"] = json!(reformatted_path);
    point_lock["create_sha256"] = json!(hex(&Sha256::digest(&reformatted)));
    assert_eq!(
        review_joint(&different_capture)["status"],
        "conditions_met_in_selected_views"
    );
    let mismatch = compare_joint("--bitcoin-compare", &joint, &different_capture);
    assert_eq!(mismatch.status.code(), Some(1));
    assert!(mismatch.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&mismatch.stderr).unwrap(),
        json!({"schema":"ptlc-bitcoin-view-comparison-error-v1","code":"bitcoin_compare_cross_chain_terms"})
    );

    confirmation["entry_patch_window"][1]["sha256"] = json!("00".repeat(32));
    assert_proof_error(run(&confirmation), "entry_patch_digest");
    confirmation["entry_patch_window"] = current.clone();
    let wrong = patch_window("wrong_point");
    confirmation["entry_patch_window"][1]["path"] = wrong[1]["path"].clone();
    confirmation["entry_patch_window"][1]["sha256"] = wrong[1]["sha256"].clone();
    assert_proof_error(run(&confirmation), "entry_patch_commitment");
    confirmation["entry_patch_window"] = current;
    confirmation["entry_patch_window"]
        .as_array_mut()
        .unwrap()
        .pop()
        .unwrap();
    assert_proof_error(run(&confirmation), "entry_patch_window");
    confirmation["entry_patch_window"] = Value::Null;

    confirmation["producer_selection"] = json!("00".repeat(32));
    assert_proof_error(run(&confirmation), "bitcoin_nom_producer_selection");
    confirmation["producer_selection"] = json!(producer_digest);
    confirmation["receive"]["sha256"] = json!("00".repeat(32));
    assert_proof_error(run(&confirmation), "bitcoin_nom_receive_digest");
    confirmation["receive"] = receive("success");
    for branch in ["receive_outside", "send_outside"] {
        confirmation["expected_head"] = json!(append(branch));
        confirmation["entry_patch_window"] = patch_window(branch);
        let report = observe(&confirmation);
        assert_eq!(report["selected_view"]["status"], format!("{branch}_view"));
        assert_eq!(report["receive_execution"], "not_established");
        let entry = &report["selected_view"]["entry_state"];
        assert_eq!(entry["funding_write"]["status"], "receive_not_established");
        assert_eq!(entry["at_tip"]["status"], "unobserved");
    }
    for (branch, capture, write, tip) in [
        ("deleted", "success", "matched_terms", "deleted"),
        ("later", "success", "unobserved", "matched_terms"),
        (
            "wrong_point",
            "success",
            "conflicting_terms",
            "conflicting_terms",
        ),
        ("prior", "prior", "unobserved", "matched_terms"),
    ] {
        confirmation["expected_head"] = json!(append(branch));
        confirmation["receive"] = receive(capture);
        confirmation["entry_patch_window"] = patch_window(branch);
        let entry = entry_state(&confirmation);
        assert_eq!(entry["funding_write"]["status"], write, "{branch}");
        assert_eq!(entry["at_tip"]["status"], tip, "{branch}");
        if branch == "deleted" {
            assert_eq!(entry["funding_write"], at_receive);
            assert_eq!(
                entry["at_tip"]["momentum"]["hash"],
                vector["records"]["deleted"]["hash"]
            );
            assert_eq!(
                entry["reclaim_lock_at_tip"],
                json!({
                    "status":"present", "source":"signed_patch", "point_type":"ed25519",
                    "momentum":{"height":vector["records"]["deleted"]["height"],"hash":vector["records"]["deleted"]["hash"]},
                })
            );
            let mut deleted = joint.clone();
            *deleted.pointer_mut(confirmation_path).unwrap() = confirmation.clone();
            let compared = compare_checked("--bitcoin-compare", &pinned, &deleted);
            let combined = &compared["cross_chain_funding"];
            assert_eq!(compared["relation"], "same_tip");
            assert_eq!(combined["nom_checkpoint_relation"], "different_checkpoints");
            assert_eq!(combined["left"]["nom_checkpoint"], accepted);
            assert_eq!(
                combined["right"]["nom_checkpoint"],
                confirmation["expected_head"]
            );
            assert_eq!(
                combined["condition_differences"]["met_only_in_left"],
                json!([
                    "nom_receive_write_remains_current",
                    "no_nom_companion_reclaim_conflict_at_tip"
                ])
            );
            deleted["cross_chain_funding"]["compare_nom_branch"] = json!(true);
            let diverged = compare_checked("--bitcoin-compare", &ancestry, &deleted);
            let branch = &diverged["cross_chain_funding"]["nom_branch"];
            assert_eq!(branch["relation"], "diverged");
            assert_eq!(
                branch["last_common"]["hash"],
                vector["records"]["received"]["hash"]
            );
            let receipt = compare_checked("--bitcoin-comparison-receipt", &ancestry, &deleted);
            assert_eq!(
                &receipt["payload"]["report"]["cross_chain_funding"]["nom_branch"],
                branch
            );
            let deleted = review_joint(&deleted);
            assert_eq!(deleted["status"], "conditions_not_met");
            assert_eq!(deleted["nom"]["receive_momentum_write_matches"], true);
            assert_eq!(deleted["nom"]["receive_write_remains_current"], false);
            assert_eq!(
                deleted["nom"]["no_companion_reclaim_conflict_at_tip"],
                false
            );
        } else {
            assert_eq!(entry["reclaim_lock_at_tip"]["status"], "unobserved");
        }
    }
    confirmation["entry_patch_window"] = Value::Null;
    for (branch, code) in [
        ("expired", "bitcoin_nom_receive_expiry"),
        ("failed", "bitcoin_nom_receive_status"),
        ("wrong_context", "bitcoin_nom_receive_context"),
    ] {
        confirmation["expected_head"] = json!(append(branch));
        confirmation["receive"] = receive(branch);
        assert_proof_error(run(&confirmation), code);
    }
}

#[test]
fn local_review_rejects_oversized_and_ambiguous_config_without_opening_stores() {
    let root = directory();
    let input = root.join("review input.json");
    for (bytes, code) in [
        (vec![b' '; 32 * 1024 + 1], "config_size"),
        (
            br#"{"schema":"ptlc-nom-resolution-review-v1","schema":"duplicate"}"#.to_vec(),
            "config_format",
        ),
    ] {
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
    assert_eq!(
        original["payload"]["capture_manifest"],
        config["capture_manifest"]
    );
    assert_eq!(
        original["payload"]["chain_id"],
        config["agreement"]["chain_id"]
    );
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
    assert_eq!(
        verification,
        json!({"schema":"ptlc-nom-resolution-receipt-check-v1", "receipt_digest":original["digest"], "verified":true})
    );
    assert_eq!(retained_files(&root), original_archives);
}

#[test]
fn review_receipts_bind_both_the_required_journal_checkpoint_and_the_reviewed_tail() {
    let root = directory();
    let input = root.join("review.json");
    let receipt_path = root.join("review receipt.json");
    let (mut config, _) = configure_archives(&root, ArchiveSetup::RetainedLongOriginal);
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    let inputs =
        cli_config::read::<Value, cli_config::Hex<32>>(&input, "ptlc-nom-resolution-review-v1")
            .unwrap();
    let terms = PreparedTerms::new(&inputs.terms).unwrap();
    let journal_path = &inputs.directories.journal;
    let initial = RecoveryJournal::open_for_review(journal_path, &terms)
        .unwrap()
        .checkpoint()
        .unwrap();
    let before = retained_files(&root);
    let original = {
        let _review_only = ReadOnlyStores::protect(&root);
        let unpinned = make_receipt(&input);
        assert!(unpinned.status.success());
        let legacy: Value = serde_json::from_slice(&unpinned.stdout).unwrap();
        assert!(
            legacy["payload"]["report"]
                .get("journal_checkpoints")
                .is_none()
        );

        config["required_journal_checkpoint"] = json!(hex(&initial));
        fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
        let saved = make_receipt(&input);
        assert!(saved.status.success());
        fs::write(&receipt_path, &saved.stdout).unwrap();
        assert!(verify_receipt(&input, &receipt_path).status.success());
        let receipt: Value = serde_json::from_slice(&saved.stdout).unwrap();
        assert_eq!(receipt["digest"], receipt_digest(&receipt["payload"]));
        assert_eq!(
            receipt["payload"]["report"]["journal_checkpoints"],
            json!({"required":hex(&initial),"reviewed":hex(&initial)})
        );

        config
            .as_object_mut()
            .unwrap()
            .remove("required_journal_checkpoint");
        fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
        assert_eq!(make_receipt(&input).stdout, unpinned.stdout);
        assert_error(verify_receipt(&input, &receipt_path), "receipt_mismatch");
        assert_eq!(retained_files(&root), before);
        receipt
    };

    let mut writer =
        RecoveryJournal::open_with_checkpoint(journal_path, &terms, Some(initial)).unwrap();
    assert_eq!(
        writer.status().unwrap(),
        ptlc_swap_engine::Status::LongOriginalRetained
    );
    writer.prepare_handoff().unwrap();
    assert_eq!(
        writer.status().unwrap(),
        ptlc_swap_engine::Status::HandoffOutcomeUnknown
    );
    let advanced = writer.checkpoint().unwrap();
    assert_ne!(advanced, initial);
    drop(writer);

    let current_archives = retained_files(&root);
    let _review_only = ReadOnlyStores::protect(&root);
    config["required_journal_checkpoint"] = json!(hex(&initial));
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    assert_error(verify_receipt(&input, &receipt_path), "receipt_mismatch");
    let newer = make_receipt(&input);
    assert!(newer.status.success());
    let receipt: Value = serde_json::from_slice(&newer.stdout).unwrap();
    assert_eq!(
        receipt["payload"]["report"]["journal_checkpoints"],
        json!({"required":hex(&initial),"reviewed":hex(&advanced)})
    );
    assert_ne!(receipt["digest"], original["digest"]);
    let without_checkpoints = |receipt: &Value| {
        let mut report = receipt["payload"]["report"].clone();
        report
            .as_object_mut()
            .unwrap()
            .remove("journal_checkpoints");
        report
    };
    assert_eq!(
        without_checkpoints(&receipt),
        without_checkpoints(&original)
    );
    fs::write(&receipt_path, &newer.stdout).unwrap();
    assert!(verify_receipt(&input, &receipt_path).status.success());

    config["required_journal_checkpoint"] = json!(hex(&advanced));
    fs::write(&input, serde_json::to_vec(&config).unwrap()).unwrap();
    assert!(review(&input).status.success());
    assert_error(verify_receipt(&input, &receipt_path), "receipt_mismatch");
    assert_eq!(retained_files(&root), current_archives);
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
    let object = fs::read_dir(root.join("rpc"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut changed = fs::read(&object).unwrap();
    *changed.last_mut().unwrap() ^= 1;
    fs::write(&object, &changed).unwrap();
    assert_error(verify_receipt(&input, &receipt_path), "rpc_archive");
    assert_eq!(fs::read(object).unwrap(), changed);
}
