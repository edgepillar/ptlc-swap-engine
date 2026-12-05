use std::{fs, path::Path, process::{Command, Output}};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use bitcoin::secp256k1::{Keypair, Message, PublicKey, Scalar, Secp256k1, SecretKey};
use ed25519_dalek::{Signer, SigningKey};
use ptlc_crypto_core::{PreSignature, nom_send::AccountBlock, nom_unlock::FixedUnlock};
use ptlc_swap_engine::{PreparedTerms, RecoveryJournal, RpcObservation,
    view::{AccountHeader, MomentumId, ProducerPin, ProducerPins, Selection}};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sha3::Sha3_256;

use super::{ArchiveSetup, bytes, cli_config, configure_archives, directory, hex, retained_files};

#[path = "fixed_recipient_proxy.rs"]
mod fixed_recipient_proxy;
use fixed_recipient_proxy::fixed_recipient_proxy_data;

fn point(value: &Value) -> MomentumId {
    MomentumId { height: value["height"].as_u64().unwrap(), hash: bytes(&value["hash"]) }
}

fn position(id: MomentumId) -> Value {
    json!({"height":id.height, "hash":hex(&id.hash)})
}

fn address(bytes: &[u8; 20]) -> String {
    bech32::encode::<bech32::Bech32>(bech32::Hrp::parse("z").unwrap(), bytes).unwrap()
}

fn bech<const N: usize>(value: &Value) -> [u8; N] {
    bech32::decode(value.as_str().unwrap()).unwrap().1.try_into().unwrap()
}

fn header(block: &Value) -> AccountHeader {
    AccountHeader { address: bech(&block["address"]), height: block["height"].as_u64().unwrap(), hash: bytes(&block["hash"]) }
}

fn place(block: &mut Value, previous: AccountHeader, acknowledged: MomentumId, children: &[[u8; 32]]) -> AccountHeader {
    let number = |field| block[field].as_u64().unwrap();
    let mut amount = [0; 32];
    amount[16..].copy_from_slice(&block["amount"].as_str().unwrap().parse::<u128>().unwrap().to_be_bytes());
    let data = STANDARD.decode(block["data"].as_str().unwrap_or_default()).unwrap();
    let body = AccountBlock {
        version: number("version"), chain_id: number("chainIdentifier"), block_type: number("blockType"),
        previous_hash: previous.hash, height: previous.height + 1,
        momentum_hash: acknowledged.hash, momentum_height: acknowledged.height,
        sender: bech(&block["address"]), destination: bech(&block["toAddress"]), amount,
        token: bech(&block["tokenStandard"]), from_block_hash: bytes(&block["fromBlockHash"]),
        descendant_hashes: children, data: &data, fused_plasma: number("fusedPlasma"),
        difficulty: number("difficulty"), nonce: bytes(&block["nonce"]),
    };
    let placed = AccountHeader { address: body.sender, height: body.height, hash: body.computed_hash() };
    block["previousHash"] = json!(hex(&previous.hash));
    block["height"] = json!(placed.height);
    block["momentumAcknowledged"] = position(acknowledged);
    block["hash"] = json!(hex(&placed.hash));
    placed
}

fn account_address(key: &SigningKey) -> [u8; 20] {
    let mut address = [0; 20];
    address[1..].copy_from_slice(&Sha3_256::digest(key.verifying_key().as_bytes())[..19]);
    address
}

fn sign_first_send(block: &mut Value, acknowledged: MomentumId, key: &SigningKey) -> AccountHeader {
    let sender = account_address(key);
    block["address"] = json!(address(&sender));
    let header = place(block, AccountHeader { address: sender, height: 0, hash: [0; 32] }, acknowledged, &[]);
    block["publicKey"] = json!(STANDARD.encode(key.verifying_key().as_bytes()));
    block["signature"] = json!(STANDARD.encode(key.sign(&header.hash).to_bytes()));
    header
}

struct ShortSendFixture {
    create: Value,
    unlock_data: Vec<u8>,
    unlock_key: SigningKey,
    long_completion: [u8; 64],
}

fn proxy_fixture(fixture: &Value) -> ShortSendFixture {
    let leg = &fixture["short"];
    let original = STANDARD.decode(leg["unlock_original"].as_str().unwrap()).unwrap();
    ShortSendFixture {
        create: leg["create"].clone(),
        unlock_data: fixed_recipient_proxy_data(&original, &bytes(&leg["entry_id"]), &bytes(&leg["recipient"])),
        unlock_key: SigningKey::from_bytes(&[0x6b; 32]),
        long_completion: bytes(&fixture["expected_long_completion"]),
    }
}

fn direct_fixture(fixture: &Value, agreement: &mut Value) -> ShortSendFixture {
    // All keys are deterministic fixture inputs. The pre-signatures are made
    // by subtracting a known adaptor from ordinary fixture signatures.
    let funder = SigningKey::from_bytes(&[0x6c; 32]);
    let unlock_key = SigningKey::from_bytes(&[0x6d; 32]);
    let recipient = account_address(&unlock_key);
    let secp = Secp256k1::new();
    let witness = SecretKey::from_slice(&[0x73; 32]).unwrap();
    let adaptor = PublicKey::from_secret_key(&secp, &witness);
    let tweak = Scalar::from(witness.negate());
    let short_key = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[0x71; 32]).unwrap());
    let long_key = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[0x72; 32]).unwrap());
    let mut create = fixture["short"]["create"].clone();
    let mut create_data = STANDARD.decode(create["data"].as_str().unwrap()).unwrap();
    create_data[112..132].copy_from_slice(&recipient);
    create_data[164..196].copy_from_slice(&short_key.x_only_public_key().0.serialize());
    create["data"] = json!(STANDARD.encode(create_data));
    let anchor = point(&create["momentumAcknowledged"]);
    let entry = sign_first_send(&mut create, anchor, &funder).hash;
    let chain = agreement["chain_id"].as_u64().unwrap();
    agreement["adaptor"] = json!(hex(&adaptor.serialize()));
    agreement["short"]["entry_id"] = json!(hex(&entry));
    agreement["short"]["recipient"] = json!(hex(&recipient));
    agreement["short"]["funder"] = json!(hex(&account_address(&funder)));

    let build = |leg: &mut Value, key: &Keypair| -> [u8; 64] {
        let message = FixedUnlock::new(chain, bytes(&leg["entry_id"]), bytes(&leg["recipient"])).unwrap();
        let signed = secp.sign_schnorr_no_aux_rand(&Message::from_digest(*message.message()), key);
        let completion = signed.serialize();
        let scalar = SecretKey::from_slice(&completion[32..]).unwrap().add_tweak(&tweak).unwrap();
        let pre = PreSignature::from_parts(completion[..32].try_into().unwrap(), scalar.secret_bytes(), false).unwrap();
        leg["entry_key"] = json!(hex(&key.x_only_public_key().0.serialize()));
        leg["pre_signature"] = json!(hex(&pre.to_bytes()));
        completion
    };
    let short_completion = build(&mut agreement["short"], &short_key);
    let long_completion = build(&mut agreement["long"], &long_key);
    let mut unlock_data = vec![0; 164];
    unlock_data[..4].copy_from_slice(&[0xd3, 0x37, 0x91, 0xd3]);
    unlock_data[4..36].copy_from_slice(&entry);
    unlock_data[67] = 64;
    unlock_data[99] = 64;
    unlock_data[100..].copy_from_slice(&short_completion);
    ShortSendFixture { create, unlock_data, unlock_key, long_completion }
}

fn signed_momentum(chain: u64, previous: MomentumId, timestamp: u64, headers: &[AccountHeader], key: &SigningKey)
    -> Value
{
    let height = previous.height + 1;
    let mut contents = Sha3_256::new();
    let mut entries = Vec::new();
    for header in headers {
        contents.update(header.address);
        contents.update(header.height.to_be_bytes());
        contents.update(header.hash);
        entries.push(json!({"address":address(&header.address), "height":header.height, "hash":hex(&header.hash)}));
    }
    let mut digest = Sha3_256::new();
    digest.update(1u64.to_be_bytes());
    digest.update(chain.to_be_bytes());
    digest.update(previous.hash);
    digest.update(height.to_be_bytes());
    digest.update(timestamp.to_be_bytes());
    digest.update(Sha3_256::digest([]));
    digest.update(contents.finalize());
    digest.update([0; 32]);
    let hash: [u8; 32] = digest.finalize().into();
    json!({"version":1, "chainIdentifier":chain, "height":height, "hash":hex(&hash),
        "previousHash":hex(&previous.hash), "timestamp":timestamp, "data":"", "content":entries,
        "changesHash":hex(&[0; 32]), "publicKey":STANDARD.encode(key.verifying_key().to_bytes()),
        "signature":STANDARD.encode(key.sign(&hash).to_bytes())})
}

fn retain(root: &Path, name: &str, value: &Value) -> Value {
    let path = root.join(name);
    let bytes = serde_json::to_vec(value).unwrap();
    fs::write(&path, &bytes).unwrap();
    json!({"path":path,"sha256":hex(&Sha256::digest(bytes))})
}

fn account_rpc(root: &Path, name: &str, request_id: u64, account: &Value) -> Value {
    json!({"block_hash":account["hash"],
        "request":retain(root, &format!("{name}-request.json"), &json!({"jsonrpc":"2.0", "id":request_id,
            "method":"ledger.getAccountBlockByHash", "params":[account["hash"]]})),
        "reply":retain(root, &format!("{name}-reply.json"), &json!({"jsonrpc":"2.0", "id":request_id, "result":account})),
    })
}

fn capture_receipt(root: &Path, name: &str, rpc: &Value, plan: &Value, source: &[u8; 32], end: MomentumId) -> Value {
    retain(root, name, &json!({"schema":"ptlc-rc3-account-capture-receipt-v1", "action_permission":"none",
        "archive_plan_sha256":plan["sha256"], "source_id":hex(source), "archive_end":position(end),
        "exchange_sha256":{"request":rpc["request"]["sha256"], "reply":rpc["reply"]["sha256"]}}))
}

fn signed_account(rpc: &Value) -> Value {
    json!({"block_hash":rpc["block_hash"], "request":rpc["request"]["path"], "reply":rpc["reply"]["path"],
        "reply_sha256":rpc["reply"]["sha256"]})
}

fn completed(result: &Output) -> Value {
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    serde_json::from_slice(&result.stdout).unwrap()
}

#[test]
fn signed_short_handoff_cli_replays_late_success_and_rejection() {
    replay_short_handoff(|fixture, _| proxy_fixture(fixture));
}

#[test]
fn direct_unlock_cli_replays_late_success_and_rejection() {
    replay_short_handoff(direct_fixture);
}

fn replay_short_handoff(build: impl FnOnce(&Value, &mut Value) -> ShortSendFixture) {
    let root = directory();
    let selection_file = root.join("archive-review.json");
    let saved = root.join("archive-receipt.json");
    let executable = env!("CARGO_BIN_EXE_ptlc-review");
    let run = |flag| Command::new(executable).arg(flag).arg(&selection_file).output().unwrap();
    let fixture: Value = serde_json::from_slice(include_bytes!("../../fixtures/nom_exchange_v1.json")).unwrap();
    let leg = &fixture["short"];
    let short_expiry = leg["expires_at"].as_u64().unwrap();
    let long_expiry = fixture["long"]["expires_at"].as_u64().unwrap();
    let send_time = short_expiry - 1;
    let receive_time = long_expiry + 4;
    let chain = fixture["chain_id"].as_u64().unwrap();
    let source = [7; 32];
    let (mut reference, _) = configure_archives(&root, ArchiveSetup::Uninitialized(source));
    let selected = build(&fixture, &mut reference["agreement"]);
    let config = cli_config::parse::<Value, Value>(&serde_json::to_vec(&reference).unwrap(),
        "ptlc-nom-resolution-review-v1").unwrap();
    let terms = PreparedTerms::new(&config.terms).unwrap();

    // The producer exists only for this synthetic fixture.
    let producer = SigningKey::from_bytes(&[0x6a; 32]);
    let keys = producer.verifying_key().to_bytes();
    let create = &selected.create;
    let anchor = point(&create["momentumAcknowledged"]);
    let funded_send = signed_momentum(chain, anchor, send_time - 1, &[header(create)], &producer);
    let create_confirmed_at = point(&funded_send);
    let mut funding_receive = leg["create_receive"].clone();
    funding_receive["fromBlockHash"] = create["hash"].clone();
    let contract_zero = AccountHeader { address: header(&funding_receive).address, height: 0, hash: [0; 32] };
    let funded = place(&mut funding_receive, contract_zero, create_confirmed_at, &[]);

    let mut unlock = create.clone();
    unlock["amount"] = json!("0");
    unlock["tokenStandard"] = funding_receive["tokenStandard"].clone();
    unlock["data"] = json!(STANDARD.encode(&selected.unlock_data));
    let unlock_header = sign_first_send(&mut unlock, create_confirmed_at, &selected.unlock_key);
    let body = serde_json::to_vec(&unlock).unwrap();
    let mut journal = RecoveryJournal::create(&config.directories.journal, &terms).unwrap();
    let completion = journal.recover_from_rpc(RpcObservation { block_json: &body,
        capture_digest: Sha256::digest(body.as_slice()).into(), block_hash: unlock_header.hash, receipt_digest: [9; 32],
    }).unwrap();
    assert_eq!(completion, selected.long_completion);
    let checkpoint = journal.checkpoint().unwrap();
    drop(journal);
    let journal_before = retained_files(&root);

    let send_confirmation = signed_momentum(chain, create_confirmed_at, send_time, &[funded, unlock_header], &producer);
    let earlier = point(&send_confirmation);
    let create_rpc = account_rpc(&root, "create", 60, create);
    let funding_rpc = account_rpc(&root, "funding", 61, &funding_receive);
    let send_rpc = account_rpc(&root, "unlock", 62, &unlock);
    for (execution, late_reason) in [
        ("success", "long_confirmation_bound_at_or_after_expiry"),
        ("method_error", "short_receive_rejection_requires_separate_policy"),
    ] {
        let mut receive = leg["unlock_receive"].clone();
        receive["fromBlockHash"] = unlock["hash"].clone();
        let placed = if execution == "success" {
            receive["descendantBlocks"][0]["toAddress"] = json!(address(&bytes(&reference["agreement"]["short"]["recipient"])));
            let child = place(&mut receive["descendantBlocks"][0], funded, earlier, &[]);
            place(&mut receive, child, earlier, &[child.hash])
        } else {
            receive["data"] = json!(STANDARD.encode(2u64.to_be_bytes()));
            receive["descendantBlocks"] = json!([]);
            place(&mut receive, funded, earlier, &[])
        };
        let late = signed_momentum(chain, earlier, receive_time, &[placed], &producer);
        let end = point(&late);
        let rows = [&funded_send, &send_confirmation, &late];
        let selection = Selection { source_id: source, chain_id: chain, anchor, first_request_id: 17 };
        let pins = rows.map(|row| ProducerPin { momentum: point(row), public_key: keys });
        let momentum_request = retain(&root, "momentums-request.json", &json!({"jsonrpc":"2.0", "id":17,
            "method":"ledger.getMomentumsByHeight", "params":[anchor.height + 1, rows.len()]}));
        let momentum_reply = retain(&root, "momentums-reply.json",
            &json!({"jsonrpc":"2.0", "id":17, "result":{"count":end.height, "list":rows}}));
        let plan = retain(&root, "capture-plan.json", &json!({"schema":"ptlc-rc3-archive-capture-plan-v1",
            "scope":"local_candidate_boundary_samples", "action_permission":"none", "chain_id":chain,
            "source_id":hex(&source), "anchor":position(anchor), "end":position(end)}));
        let receive_rpc = account_rpc(&root, "receive", 63, &receive);
        let mut send = signed_account(&send_rpc);
        send["contract_receive"] = signed_account(&receive_rpc);
        let bound = json!({"plan":plan, "send":capture_receipt(&root, "send-capture.json", &send_rpc, &plan, &source, end),
            "contract_receive":capture_receipt(&root, "late-capture.json", &receive_rpc, &plan, &source, end),
            "short_funding":{
                "create":capture_receipt(&root, "create-capture.json", &create_rpc, &plan, &source, end),
                "receive":capture_receipt(&root, "funding-capture.json", &funding_rpc, &plan, &source, end),
        }});
        let review = json!({"schema":"ptlc-nom-momentum-archive-v1", "chain_id":chain, "history":{
            "source_id":hex(&source),"anchor":position(anchor), "producers":pins.map(|pin|
                json!({"momentum":position(pin.momentum), "public_key":hex(&pin.public_key)}))},
            "producer_selection":hex(&ProducerPins::new(selection, &pins).unwrap().digest()), "request_id":17,
            "request":momentum_request["path"], "reply":momentum_reply["path"], "headers":[],
            "earlier":position(earlier), "end":position(end), "signed_account_send":send, "account_capture_binding":bound,
            "short_handoff":{"agreement":reference["agreement"], "journal":config.directories.journal,
                "journal_checkpoint":hex(&checkpoint), "expected_short_block_hash":unlock["hash"],
                "timing_policy":{"reference_time":receive_time, "maximum_age_seconds":0, "long_confirmation_seconds":5},
                "earlier_reference_time":send_time, "create":create_rpc, "create_receive":funding_rpc,
                "unlock_receive":receive_rpc},
        });
        fs::write(&selection_file, serde_json::to_vec(&review).unwrap()).unwrap();
        let issued = run("--nom-momentum-archive-receipt");
        let receipt = completed(&issued);
        assert!(!std::str::from_utf8(&issued.stdout).unwrap().contains(root.to_str().unwrap()));
        let report = &receipt["payload"]["report"];
        let handoff = &report["short_handoff"];
        let early = &handoff["earlier_prefix"];
        assert_eq!(early["funding"], "accepted_in_view");
        assert!(early["short_receive"].is_null());
        assert_eq!(early["short_confirmation"]["short_send_timestamp"], send_time);
        assert_eq!(early["short_confirmation"]["short_included_at"], position(earlier));
        assert_eq!(early["long_confirmation_after_verified_send"]["observed_short_send"]["long"]["fits"], true);
        let transition = &handoff["short_receive_after_early_window"];
        assert_eq!(transition["short_confirmation"], early["short_confirmation"]);
        assert_eq!(transition["long_confirmation_bound"], send_time + 5);
        assert_eq!(transition["long_expires_at"], long_expiry);
        assert_eq!(transition["receive_after_long_expiry"], true);
        assert_eq!(transition["receive"]["timestamp"], receive_time);
        assert_eq!(transition["receive"]["execution_status"], execution);
        assert_eq!(handoff["long_confirmation_after_verified_send"]["timing_check"]["reason"], late_reason);
        assert_eq!(report["signed_account_send"]["contract_receive"]["execution_context"], position(earlier));
        assert_eq!(report["account_capture_binding"]["short_funding"]["receive_receipt_sha256"],
            bound["short_funding"]["receive"]["sha256"]);
        assert_eq!(report["action_permission"], "none");
        fs::write(&saved, issued.stdout).unwrap();
        let verified = completed(&Command::new(executable).arg("--verify-nom-momentum-archive-receipt")
            .arg(&selection_file).arg(&saved).output().unwrap());
        assert_eq!(verified["receipt_digest"], receipt["digest"]);
        assert_eq!(verified["verified"], true);
    }
    assert_eq!(retained_files(&root), journal_before);
    fs::remove_dir_all(root).unwrap();
}
