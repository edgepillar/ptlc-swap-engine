use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use bitcoin::secp256k1::{Keypair, Message, PublicKey, Scalar, Secp256k1, SecretKey};
use ed25519_dalek::{Signer, SigningKey};
use ptlc_crypto_core::{
    AdaptorPoint, CompletionSecret, PreSignature, nom_send::AccountBlock, nom_unlock::FixedUnlock,
    signing::SigningKey as PtlcSigningKey,
};
use ptlc_swap_engine::{
    PreparedTerms, RecoveryJournal, RpcObservation,
    view::{AccountHeader, MomentumId, ProducerPin, ProducerPins, Selection},
    view_history::ViewHistory,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sha3::Sha3_256;

use super::{ArchiveSetup, bytes, cli_config, configure_archives, directory, hex, retained_files};

#[path = "fixed_recipient_proxy.rs"]
mod fixed_recipient_proxy;
use fixed_recipient_proxy::fixed_recipient_proxy_data;

fn point(value: &Value) -> MomentumId {
    MomentumId {
        height: value["height"].as_u64().unwrap(),
        hash: bytes(&value["hash"]),
    }
}

fn position(id: MomentumId) -> Value {
    json!({"height":id.height, "hash":hex(&id.hash)})
}

fn address(bytes: &[u8; 20]) -> String {
    bech32::encode::<bech32::Bech32>(bech32::Hrp::parse("z").unwrap(), bytes).unwrap()
}

fn bech<const N: usize>(value: &Value) -> [u8; N] {
    bech32::decode(value.as_str().unwrap())
        .unwrap()
        .1
        .try_into()
        .unwrap()
}

fn header(block: &Value) -> AccountHeader {
    AccountHeader {
        address: bech(&block["address"]),
        height: block["height"].as_u64().unwrap(),
        hash: bytes(&block["hash"]),
    }
}

fn place(
    block: &mut Value,
    previous: AccountHeader,
    acknowledged: MomentumId,
    children: &[[u8; 32]],
) -> AccountHeader {
    let number = |field| block[field].as_u64().unwrap();
    let mut amount = [0; 32];
    amount[16..].copy_from_slice(
        &block["amount"]
            .as_str()
            .unwrap()
            .parse::<u128>()
            .unwrap()
            .to_be_bytes(),
    );
    let data = STANDARD
        .decode(block["data"].as_str().unwrap_or_default())
        .unwrap();
    let body = AccountBlock {
        version: number("version"),
        chain_id: number("chainIdentifier"),
        block_type: number("blockType"),
        previous_hash: previous.hash,
        height: previous.height + 1,
        momentum_hash: acknowledged.hash,
        momentum_height: acknowledged.height,
        sender: bech(&block["address"]),
        destination: bech(&block["toAddress"]),
        amount,
        token: bech(&block["tokenStandard"]),
        from_block_hash: bytes(&block["fromBlockHash"]),
        descendant_hashes: children,
        data: &data,
        fused_plasma: number("fusedPlasma"),
        difficulty: number("difficulty"),
        nonce: bytes(&block["nonce"]),
    };
    let placed = AccountHeader {
        address: body.sender,
        height: body.height,
        hash: body.computed_hash(),
    };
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
    let previous = AccountHeader {
        address: account_address(key),
        height: 0,
        hash: [0; 32],
    };
    sign_send_after(block, previous, acknowledged, key)
}

fn sign_send_after(
    block: &mut Value,
    previous: AccountHeader,
    acknowledged: MomentumId,
    key: &SigningKey,
) -> AccountHeader {
    assert_eq!(previous.address, account_address(key));
    block["address"] = json!(address(&previous.address));
    let header = place(block, previous, acknowledged, &[]);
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
    let original = STANDARD
        .decode(leg["unlock_original"].as_str().unwrap())
        .unwrap();
    ShortSendFixture {
        create: leg["create"].clone(),
        unlock_data: fixed_recipient_proxy_data(
            &original,
            &bytes(&leg["entry_id"]),
            &bytes(&leg["recipient"]),
        ),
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
        let message =
            FixedUnlock::new(chain, bytes(&leg["entry_id"]), bytes(&leg["recipient"])).unwrap();
        let signed = secp.sign_schnorr_no_aux_rand(&Message::from_digest(*message.message()), key);
        let completion = signed.serialize();
        let scalar = SecretKey::from_slice(&completion[32..])
            .unwrap()
            .add_tweak(&tweak)
            .unwrap();
        let pre = PreSignature::from_parts(
            completion[..32].try_into().unwrap(),
            scalar.secret_bytes(),
            false,
        )
        .unwrap();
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
    ShortSendFixture {
        create,
        unlock_data,
        unlock_key,
        long_completion,
    }
}

fn signed_momentum(
    chain: u64,
    previous: MomentumId,
    timestamp: u64,
    headers: &[AccountHeader],
    key: &SigningKey,
) -> Value {
    signed_momentum_with_changes(chain, previous, timestamp, headers, key, [0; 32])
}

fn signed_momentum_with_changes(
    chain: u64,
    previous: MomentumId,
    timestamp: u64,
    headers: &[AccountHeader],
    key: &SigningKey,
    changes_hash: [u8; 32],
) -> Value {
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
    digest.update(changes_hash);
    let hash: [u8; 32] = digest.finalize().into();
    json!({"version":1, "chainIdentifier":chain, "height":height, "hash":hex(&hash),
        "previousHash":hex(&previous.hash), "timestamp":timestamp, "data":"", "content":entries,
        "changesHash":hex(&changes_hash), "publicKey":STANDARD.encode(key.verifying_key().to_bytes()),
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

fn capture_receipt(
    root: &Path,
    name: &str,
    rpc: &Value,
    plan: &Value,
    source: &[u8; 32],
    end: MomentumId,
) -> Value {
    retain(
        root,
        name,
        &json!({"schema":"ptlc-rc3-account-capture-receipt-v1", "action_permission":"none",
        "archive_plan_sha256":plan["sha256"], "source_id":hex(source), "archive_end":position(end),
        "exchange_sha256":{"request":rpc["request"]["sha256"], "reply":rpc["reply"]["sha256"]}}),
    )
}

fn signed_account(rpc: &Value) -> Value {
    json!({"block_hash":rpc["block_hash"], "request":rpc["request"]["path"], "reply":rpc["reply"]["path"],
        "reply_sha256":rpc["reply"]["sha256"]})
}

fn completed(result: &Output) -> Value {
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    serde_json::from_slice(&result.stdout).unwrap()
}

#[allow(
    clippy::too_many_arguments,
    reason = "A test fixture builder that mirrors the handoff record fields"
)]
fn funded_leg(
    template: &Value,
    terms: &mut Value,
    chain: u64,
    anchor: MomentumId,
    funder: &SigningKey,
    recipient: [u8; 20],
    signing: &PtlcSigningKey,
    adaptor: &AdaptorPoint,
    secret: &CompletionSecret,
) -> (Value, [u8; 64]) {
    let key = signing.verification_key();
    let mut create = template["create"].clone();
    let mut data = STANDARD.decode(create["data"].as_str().unwrap()).unwrap();
    data[112..132].copy_from_slice(&recipient);
    data[164..196].copy_from_slice(&key.to_bytes());
    create["data"] = json!(STANDARD.encode(data));
    let entry = sign_first_send(&mut create, anchor, funder);
    let context = FixedUnlock::new(chain, entry.hash, recipient).unwrap();
    let pre = signing
        .pre_sign(adaptor, context.message(), &[0x32; 32])
        .unwrap();
    let completion = pre
        .verify(&key, adaptor, context.message())
        .unwrap()
        .complete(secret)
        .unwrap();
    terms["entry_id"] = json!(hex(&entry.hash));
    terms["entry_key"] = json!(hex(&key.to_bytes()));
    terms["recipient"] = json!(hex(&recipient));
    terms["funder"] = json!(hex(&entry.address));
    terms["pre_signature"] = json!(hex(&pre.to_bytes()));
    (create, completion)
}

fn varint(output: &mut Vec<u8>, mut value: u64) {
    while value >= 128 {
        output.push(value as u8 | 0x80);
        value >>= 7;
    }
    output.push(value as u8);
}

fn length_value(output: &mut Vec<u8>, value: &[u8]) {
    varint(output, value.len() as u64);
    output.extend_from_slice(value);
}

fn original_unlock(block: &Value) -> Vec<u8> {
    let field = |output: &mut Vec<u8>, tag: u64, data: &[u8]| {
        varint(output, tag << 3 | 2);
        length_value(output, data);
    };
    let wrapped = |data: &[u8]| {
        let mut output = Vec::new();
        field(&mut output, 1, data);
        output
    };
    let numeric = |output: &mut Vec<u8>, tag: u64, value| {
        varint(output, tag << 3);
        varint(output, value);
    };
    let mut output = Vec::new();
    for (tag, name) in [
        (1, "version"),
        (2, "chainIdentifier"),
        (3, "blockType"),
        (6, "height"),
        (15, "fusedPlasma"),
        (17, "difficulty"),
    ] {
        numeric(&mut output, tag, block[name].as_u64().unwrap());
    }
    for (tag, name) in [(4, "hash"), (5, "previousHash"), (12, "fromBlockHash")] {
        field(&mut output, tag, &wrapped(&bytes::<32>(&block[name])));
    }
    field(&mut output, 21, &wrapped(&[0; 32]));
    let acknowledged = point(&block["momentumAcknowledged"]);
    let mut momentum = Vec::new();
    field(&mut momentum, 1, &wrapped(&acknowledged.hash));
    numeric(&mut momentum, 2, acknowledged.height);
    field(&mut output, 7, &momentum);
    field(&mut output, 8, &wrapped(&bech::<20>(&block["address"])));
    field(&mut output, 9, &wrapped(&bech::<20>(&block["toAddress"])));
    assert_eq!(block["amount"], "0");
    field(&mut output, 11, &bech::<10>(&block["tokenStandard"]));
    field(&mut output, 18, &bytes::<8>(&block["nonce"]));
    for (tag, name) in [(14, "data"), (22, "publicKey"), (23, "signature")] {
        field(
            &mut output,
            tag,
            &STANDARD.decode(block[name].as_str().unwrap()).unwrap(),
        );
    }
    output
}

fn plain_entry_patch(create: &Value, amount: &[u8; 32]) -> Vec<u8> {
    let mut key = vec![3];
    key.extend_from_slice(&bech::<20>(&create["toAddress"]));
    key.extend_from_slice(&[4, 1]);
    key.extend_from_slice(&bytes::<32>(&create["hash"]));
    let create_data = STANDARD.decode(create["data"].as_str().unwrap()).unwrap();
    let mut value = vec![0; 64];
    value[12..32].copy_from_slice(&bech::<20>(&create["address"]));
    value[54..64].copy_from_slice(&bech::<10>(&create["tokenStandard"]));
    value.extend_from_slice(amount);
    value.extend_from_slice(&create_data[4..68]);
    let mut offset = [0; 32];
    offset[31] = 224;
    value.extend_from_slice(&offset);
    value.extend_from_slice(&create_data[100..196]);
    let mut patch = vec![1];
    length_value(&mut patch, &key);
    length_value(&mut patch, &value);
    patch
}

#[test]
fn rc3_plain_create_allows_offline_handoff_before_short_receive() {
    let root = directory();
    let input = root.join("review.json");
    let receipt_path = root.join("receipt.json");
    let pins_path = root.join("preflight-pins.json");
    let source = [7; 32];
    let (mut config, _) = configure_archives(&root, ArchiveSetup::Uninitialized(source));
    let fixture: Value =
        serde_json::from_slice(include_bytes!("../../fixtures/nom_exchange_v1.json")).unwrap();
    let chain = fixture["chain_id"].as_u64().unwrap();
    let anchor = point(&fixture["long"]["create"]["momentumAcknowledged"]);

    // These keys and momentums exist only in this offline fixture.
    let alice = SigningKey::from_bytes(&[0x6c; 32]);
    let bob = SigningKey::from_bytes(&[0x6d; 32]);
    let producer = SigningKey::from_bytes(&[0x6a; 32]);
    let mut scalar = [0x73; 32];
    let adaptor_bytes =
        PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&scalar).unwrap())
            .serialize();
    let adaptor = AdaptorPoint::from_bytes(adaptor_bytes).unwrap();
    let secret = CompletionSecret::from_mut_bytes(&mut scalar).unwrap();
    config["agreement"]["adaptor"] = json!(hex(&adaptor_bytes));
    let (long, long_completion) = funded_leg(
        &fixture["long"],
        &mut config["agreement"]["long"],
        chain,
        anchor,
        &alice,
        account_address(&bob),
        &PtlcSigningKey::from_mut_bytes(&mut [0x72; 32]).unwrap(),
        &adaptor,
        &secret,
    );
    let signed = |previous, timestamp, headers: &[AccountHeader], patch: &[u8]| {
        signed_momentum_with_changes(
            chain,
            previous,
            timestamp,
            headers,
            &producer,
            Sha3_256::digest(patch).into(),
        )
    };
    let long_send = signed(anchor, 970, &[header(&long)], &[]);
    let mut long_receive = fixture["long"]["create_receive"].clone();
    long_receive["fromBlockHash"] = long["hash"].clone();
    let contract_zero = AccountHeader {
        address: header(&long_receive).address,
        height: 0,
        hash: [0; 32],
    };
    let long_funded = place(&mut long_receive, contract_zero, point(&long_send), &[]);
    let patch = plain_entry_patch(&long, &bytes(&config["agreement"]["long"]["amount"]));
    let long_accepted = signed(point(&long_send), 972, &[long_funded], &patch);
    let (short, short_completion) = funded_leg(
        &fixture["short"],
        &mut config["agreement"]["short"],
        chain,
        point(&long_accepted),
        &bob,
        account_address(&alice),
        &PtlcSigningKey::from_mut_bytes(&mut [0x71; 32]).unwrap(),
        &adaptor,
        &secret,
    );
    let short_send = signed(point(&long_accepted), 974, &[header(&short)], &[]);
    let mut short_receive = fixture["short"]["create_receive"].clone();
    short_receive["fromBlockHash"] = short["hash"].clone();
    let short_funded = place(&mut short_receive, long_funded, point(&short_send), &[]);
    let short_accepted = signed(point(&short_send), 976, &[short_funded], &[]);

    let unlock =
        |create: &Value, previous, entry: &Value, key: &SigningKey, completion: [u8; 64]| {
            let mut data = vec![0; 164];
            data[..4].copy_from_slice(&[0xd3, 0x37, 0x91, 0xd3]);
            data[4..36].copy_from_slice(&bytes::<32>(&entry["hash"]));
            data[67] = 64;
            data[99] = 64;
            data[100..].copy_from_slice(&completion);
            let mut block = create.clone();
            block["amount"] = json!("0");
            block["tokenStandard"] = long_receive["tokenStandard"].clone();
            block["data"] = json!(STANDARD.encode(data));
            sign_send_after(&mut block, previous, point(&short_accepted), key);
            block
        };
    let short_unlock = unlock(&long, header(&long), &short, &alice, short_completion);
    let long_unlock = unlock(&short, header(&short), &long, &bob, long_completion);
    let short_confirmed = signed(point(&short_accepted), 978, &[header(&short_unlock)], &[]);
    let tip = signed(point(&short_confirmed), 980, &[], &[]);
    let confirmation = point(&short_confirmed);
    let rows = [
        long_send,
        long_accepted,
        short_send,
        short_accepted,
        short_confirmed,
        tip,
    ];
    let producer_pins: Vec<_> = rows
        .iter()
        .map(|row| {
            json!({"momentum":position(point(row)),
        "public_key":hex(&producer.verifying_key().to_bytes())})
        })
        .collect();
    config["history"] =
        json!({"source_id":hex(&source), "anchor":position(anchor), "producers":producer_pins});
    let inputs = cli_config::parse::<Value, Value>(
        &serde_json::to_vec(&config).unwrap(),
        "ptlc-nom-resolution-review-v1",
    )
    .unwrap();
    let terms = PreparedTerms::new(&inputs.terms).unwrap();
    let mut journal = RecoveryJournal::create(&inputs.directories.journal, &terms).unwrap();
    let short_json = serde_json::to_vec(&short_unlock).unwrap();
    let recovered = journal
        .recover_from_rpc(RpcObservation {
            block_json: &short_json,
            block_hash: header(&short_unlock).hash,
            capture_digest: Sha256::digest(&short_json).into(),
            receipt_digest: [9; 32],
        })
        .unwrap();
    assert_eq!(recovered, long_completion);
    let long_original = original_unlock(&long_unlock);
    journal
        .retain_long(ptlc_swap_engine::Selection {
            original: &long_original,
            original_digest: Sha256::digest(&long_original).into(),
            block_hash: header(&long_unlock).hash,
        })
        .unwrap();
    let producers = inputs.computed_producer_pins().unwrap();
    let selection = producers.digest();
    drop(
        ViewHistory::create_pinned(&inputs.directories.view_history, inputs.anchor, producers)
            .unwrap(),
    );
    drop(journal);
    let original = inputs
        .open_journal(&terms)
        .unwrap()
        .review_long_original()
        .unwrap()
        .unwrap();

    let tip = rows.last().unwrap();
    let rpc = |id, method, params, result| {
        json!({
            "request":retain(&root, &format!("read-{id}-request.json"),
                &json!({"jsonrpc":"2.0", "id":id, "method":method, "params":params})),
            "reply":retain(&root, &format!("read-{id}-reply.json"), &json!({"jsonrpc":"2.0", "id":id, "result":result})),
        })
    };
    let account = |id, block: &Value| {
        rpc(
            id,
            "ledger.getAccountBlockByHash",
            json!([block["hash"]]),
            block.clone(),
        )
    };
    let reads = vec![
        rpc(91, "ledger.getFrontierMomentum", json!([]), tip.clone()),
        rpc(
            92,
            "ledger.getMomentumsByHeight",
            json!([anchor.height + 1, rows.len()]),
            json!({"count":tip["height"], "list":rows}),
        ),
        account(94, &short),
        account(95, &short_receive),
        account(96, &long),
        account(97, &long_receive),
        rpc(93, "ledger.getFrontierMomentum", json!([]), tip.clone()),
    ];
    let mut observation = config.clone();
    observation
        .as_object_mut()
        .unwrap()
        .remove("capture_manifest");
    observation["schema"] = json!("ptlc-nom-collection-observation-v1");
    observation["policy"] = json!({
        "producer_selection":hex(&selection), "expected_tip":position(point(tip)), "first_request_id":91,
        "short":{"create":short["hash"], "create_receive":short_receive["hash"]},
        "long":{"create":long["hash"], "create_receive":long_receive["hash"]},
        "transport":{"source_id":hex(&source)},
    });
    let observation_input = root.join("observation.json");
    let archive_config = |reads, observation: &mut Value| {
        let manifest = retain(
            &root,
            "recorded-transcript.json",
            &json!({
                "schema":"ptlc-nom-observation-transcript-v1", "source_id":hex(&source), "reads":reads,
            }),
        );
        observation["policy"]["transport"]["transcript"] = manifest.clone();
        fs::write(&observation_input, serde_json::to_vec(observation).unwrap()).unwrap();
        manifest
    };
    let collect = || super::observe("--collect", &observation_input);
    let observe_error = |output: Output, code| {
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stderr).unwrap()["code"],
            code
        );
    };
    let before = retained_files(&root);
    let mut changed = reads.clone();
    changed[0]["reply"]["sha256"] = json!(hex(&[1; 32]));
    archive_config(&changed, &mut observation);
    observe_error(collect(), "archived_digest");
    assert_eq!(retained_files(&root), before);
    let mut changed = reads.clone();
    let different = root.join("reformatted-request.json");
    let mut request = fs::read(reads[0]["request"]["path"].as_str().unwrap()).unwrap();
    request.push(b'\n');
    fs::write(&different, &request).unwrap();
    changed[0]["request"] = json!({"path":different, "sha256":hex(&Sha256::digest(&request))});
    archive_config(&changed, &mut observation);
    observe_error(collect(), "rpc_view");
    assert_eq!(retained_files(&root), before);
    let without_rpc = |files: Vec<_>| {
        files
            .into_iter()
            .filter(|(path, _): &(std::path::PathBuf, Vec<u8>)| !path.starts_with(root.join("rpc")))
            .collect::<Vec<_>>()
    };
    let mut extra = reads.clone();
    extra.push(extra.last().unwrap().clone());
    archive_config(&extra, &mut observation);
    observe_error(collect(), "rpc_view");
    assert_eq!(without_rpc(retained_files(&root)), without_rpc(before));
    let manifest = archive_config(&reads, &mut observation);
    let captured = completed(&collect());
    assert_eq!(captured["archived_transcript_sha256"], manifest["sha256"]);
    assert_eq!(captured["action_permission"], "none");
    let head = &captured["checkpoint"];

    let patches: Vec<_> = rows.iter().enumerate().map(|(index, row)| {
        let raw = if index == 1 { patch.as_slice() } else { &[] };
        let path = root.join(format!("patch-{index}.bin"));
        fs::write(&path, raw).unwrap();
        json!({"height":row["height"], "hash":row["hash"], "path":path, "sha256":hex(&Sha256::digest(raw))})
    }).collect();
    config["capture_manifest"] = captured["capture_manifest"].clone();
    config["policy"] = json!({"expected_head":head, "producer_selection":hex(&selection),
        "reference_time":980, "maximum_age_seconds":4, "minimum_successors":2,
        "minimum_short_send_successors":1, "long_confirmation_after_short_seconds":5,
        "retained_long_original":{"journal_checkpoint":hex(&original.checkpoint), "original_sha256":hex(&original.original_digest),
            "block_hash":hex(&original.block_hash), "include_handoff_candidate":true, "entry_patch_window":patches}});
    let write_config =
        |value: &Value| fs::write(&input, serde_json::to_vec(value).unwrap()).unwrap();
    write_config(&config);
    let default = completed(&super::review(&input));
    let checks = |report: &Value| report["retained_long_original"]["handoff_checks"].clone();
    assert_eq!(
        checks(&default)["selected_view_candidate"]["status"],
        "incomplete"
    );
    assert_eq!(
        checks(&default)["entry"]["reclaim_policy"]["reason"],
        "long_reclaim_lock_unobserved"
    );

    config["policy"]["retained_long_original"]["reclaim_lock_profile"] = json!("rc3_plain_create");
    let mut without_checks = config.clone();
    without_checks["policy"]["retained_long_original"]["include_handoff_candidate"] = json!(false);
    write_config(&without_checks);
    super::assert_error(
        super::review(&input),
        "reclaim_lock_profile_requires_entry_handoff_checks",
    );
    let mut without_patches = config.clone();
    without_patches["policy"]["retained_long_original"]["entry_patch_window"] = Value::Null;
    write_config(&without_patches);
    super::assert_error(super::review(&input), "entry_patch_window_required");
    write_config(&config);
    let issued = super::make_receipt(&input);
    let document = completed(&issued);
    let report = &document["payload"]["report"];
    let checked = checks(report);
    assert_eq!(report["short"]["resolution"], "unresolved");
    assert_eq!(report["long"]["funding"], "accepted_in_view");
    assert_eq!(
        checked["selected_view_candidate"]["status"],
        "checks_passed_in_selected_view"
    );
    assert_eq!(
        checked["entry"]["reclaim_policy"]["reason"],
        "long_reclaim_lock_absent_by_rc3_plain_create_rule"
    );
    assert_eq!(
        checked["entry"]["reclaim_policy"]["evidence"],
        json!({"status":"unobserved"})
    );
    fs::write(&receipt_path, issued.stdout).unwrap();
    let pins = json!({"schema":"ptlc-nom-handoff-preflight-pins-v1", "receipt_digest":document["digest"],
        "journal_checkpoint":hex(&original.checkpoint), "terms_binding":hex(&terms.binding_digest()),
        "capture_manifest":config["capture_manifest"], "view_head":head, "producer_selection":hex(&selection),
        "reference_time":980, "maximum_age_seconds":4, "minimum_successors":2,
        "minimum_short_send_successors":1, "long_confirmation_seconds":5, "record_reference_time":980,
        "short_confirmation":{"short_block_hash":short_unlock["hash"], "short_included_at":position(confirmation),
            "short_send_timestamp":978}});
    fs::write(&pins_path, serde_json::to_vec(&pins).unwrap()).unwrap();
    let run = |mode| {
        Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
            .arg(mode)
            .arg(&input)
            .arg(&receipt_path)
            .arg(&pins_path)
            .output()
            .unwrap()
    };
    let preflight = completed(&run("--preflight-handoff"));
    assert_eq!(preflight["status"], "checks_passed_in_selected_view");
    assert_eq!(
        preflight["selection"]["original_digest"],
        hex(&original.original_digest)
    );
    assert_eq!(preflight["action_permission"], "none");
    let mut submission = rpc(
        101,
        "ledger.publishRawTransaction",
        json!([long_unlock]),
        Value::Null,
    );
    submission["schema"] = json!("ptlc-nom-handoff-submission-exchange-v1");
    let submission_path = root.join("submission.json");
    fs::write(&submission_path, serde_json::to_vec(&submission).unwrap()).unwrap();
    let check_submission = || {
        Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
            .arg("--check-handoff-submission")
            .arg(&input)
            .arg(&receipt_path)
            .arg(&pins_path)
            .arg(&submission_path)
            .output()
            .unwrap()
    };
    observe_error(check_submission(), "handoff_submission_record_required");

    let recorded = completed(&run("--record-handoff-selection"));
    assert_eq!(recorded["status"], "handoff_outcome_unknown");
    assert_eq!(recorded["selection"], preflight["selection"]);
    assert_eq!(recorded["action_permission"], "none");
    let journal = inputs.open_journal(&terms).unwrap();
    let retained = journal.review_long_original().unwrap().unwrap();
    assert_eq!(
        retained.status,
        ptlc_swap_engine::Status::HandoffOutcomeUnknown
    );
    assert_eq!(retained.original_digest, original.original_digest);
    assert!(journal.selected_handoff().unwrap().is_some());
    drop(journal);
    let archived = retained_files(&root);
    let accepted = completed(&check_submission());
    assert_eq!(accepted["rpc_outcome"], "reported_accepted");
    assert_eq!(
        accepted["journal_checkpoint"],
        recorded["journal_checkpoint"]
    );
    assert_eq!(accepted["block_hash"], long_unlock["hash"]);
    assert_eq!(accepted["action_permission"], "none");
    assert_eq!(retained_files(&root), archived);

    let mut request_only = json!({"schema":"ptlc-nom-handoff-submission-request-v1",
        "request":submission["request"]});
    let write_submission = |capture: &Value| {
        fs::write(&submission_path, serde_json::to_vec(capture).unwrap()).unwrap()
    };
    write_submission(&request_only);
    let interrupted = retained_files(&root);
    let unknown = completed(&check_submission());
    assert_eq!(
        unknown["schema"],
        "ptlc-nom-handoff-submission-request-check-v1"
    );
    assert_eq!(unknown["rpc_outcome"], "unknown");
    assert_eq!(unknown["outcome_reason"], "reply_not_retained");
    assert_eq!(unknown["transmission"], "not_established");
    assert_eq!(unknown["action_permission"], "none");
    assert!(unknown.get("reply_sha256").is_none());
    for key in [
        "journal_checkpoint",
        "review_receipt_digest",
        "block_hash",
        "request_sha256",
        "request_id",
    ] {
        assert_eq!(unknown[key], accepted[key]);
    }
    assert_eq!(retained_files(&root), interrupted);

    request_only["schema"] = submission["schema"].clone();
    write_submission(&request_only);
    observe_error(check_submission(), "handoff_submission_format");
    request_only["schema"] = json!("ptlc-nom-handoff-submission-request-v1");
    request_only["reply"] = submission["reply"].clone();
    write_submission(&request_only);
    observe_error(check_submission(), "handoff_submission_schema");
    request_only.as_object_mut().unwrap().remove("reply");
    request_only["request"]["sha256"] = json!(hex(&[0; 32]));
    write_submission(&request_only);
    observe_error(check_submission(), "handoff_submission_request_digest");

    let empty_successor = signed(point(tip), 982, &[], &[]);
    let included = signed(point(&empty_successor), 984, &[header(&long_unlock)], &[]);
    let account_exchange = account(102, &long_unlock);
    let archive_input = root.join("handoff inclusion.json");
    let make_archive = |id, suffix: &[Value]| {
        let archive_rows = rows.iter().chain(suffix).cloned().collect::<Vec<_>>();
        let end = archive_rows.last().unwrap();
        let producer_keys = archive_rows
            .iter()
            .map(|row| ProducerPin {
                momentum: point(row),
                public_key: producer.verifying_key().to_bytes(),
            })
            .collect::<Vec<_>>();
        let pins = ProducerPins::new(
            Selection {
                source_id: source,
                chain_id: chain,
                anchor,
                first_request_id: id,
            },
            &producer_keys,
        )
        .unwrap();
        let exchange = rpc(
            id,
            "ledger.getMomentumsByHeight",
            json!([anchor.height + 1, archive_rows.len()]),
            json!({"count":end["height"], "list":archive_rows}),
        );
        json!({"schema":"ptlc-nom-momentum-archive-v1", "chain_id":chain,
            "history":{"source_id":hex(&source), "anchor":position(anchor),
                "producers":producer_keys.iter().map(|pin| json!({"momentum":position(pin.momentum),
                    "public_key":hex(&pin.public_key)})).collect::<Vec<_>>()},
            "producer_selection":hex(&pins.digest()), "earlier":position(point(tip)), "end":position(point(end)),
            "request_id":id, "request":exchange["request"]["path"], "reply":exchange["reply"]["path"],
            "exchange_sha256":{"request":exchange["request"]["sha256"], "reply":exchange["reply"]["sha256"]}, "headers":[],
            "signed_account_send":{"block_hash":long_unlock["hash"], "request":account_exchange["request"]["path"],
                "reply":account_exchange["reply"]["path"], "reply_sha256":account_exchange["reply"]["sha256"]}})
    };
    let check_inclusion = |archive: &Value| {
        fs::write(&archive_input, serde_json::to_vec(archive).unwrap()).unwrap();
        Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
            .arg("--check-handoff-inclusion")
            .arg(&input)
            .arg(&receipt_path)
            .arg(&pins_path)
            .arg(&archive_input)
            .output()
            .unwrap()
    };
    let unobserved = completed(&check_inclusion(&make_archive(
        103,
        std::slice::from_ref(&empty_successor),
    )));
    assert_eq!(
        unobserved["signed_account_send"]["through_end"]["status"],
        "outside_selected_view"
    );
    let mut archive = make_archive(104, &[empty_successor, included.clone()]);
    let confirmed = completed(&check_inclusion(&archive));
    assert_eq!(
        confirmed["journal_checkpoint"],
        accepted["journal_checkpoint"]
    );
    assert_eq!(
        confirmed["review_receipt_digest"],
        accepted["review_receipt_digest"]
    );
    assert_eq!(
        confirmed["journal_checkpoint"],
        unknown["journal_checkpoint"]
    );
    assert_eq!(
        confirmed["signed_account_send"]["through_end"],
        json!({"status":"in_selected_view", "momentum":position(point(&included))})
    );
    assert_eq!(confirmed["action_permission"], "none");
    let missing_settlement = Command::new(env!("CARGO_BIN_EXE_ptlc-review"))
        .arg("--check-handoff-settlement")
        .arg(&input)
        .arg(&receipt_path)
        .arg(&pins_path)
        .arg(&archive_input)
        .output()
        .unwrap();
    observe_error(missing_settlement, "handoff_settlement_evidence_required");
    archive["earlier"] = position(confirmation);
    observe_error(check_inclusion(&archive), "handoff_inclusion_reviewed_tip");
    fs::remove_dir_all(root).unwrap();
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
    let run = |flag| {
        Command::new(executable)
            .arg(flag)
            .arg(&selection_file)
            .output()
            .unwrap()
    };
    let fixture: Value =
        serde_json::from_slice(include_bytes!("../../fixtures/nom_exchange_v1.json")).unwrap();
    let leg = &fixture["short"];
    let short_expiry = leg["expires_at"].as_u64().unwrap();
    let long_expiry = fixture["long"]["expires_at"].as_u64().unwrap();
    let send_time = short_expiry - 1;
    let receive_time = long_expiry + 4;
    let chain = fixture["chain_id"].as_u64().unwrap();
    let source = [7; 32];
    let (mut reference, _) = configure_archives(&root, ArchiveSetup::Uninitialized(source));
    let selected = build(&fixture, &mut reference["agreement"]);
    let config = cli_config::parse::<Value, Value>(
        &serde_json::to_vec(&reference).unwrap(),
        "ptlc-nom-resolution-review-v1",
    )
    .unwrap();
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
    let contract_zero = AccountHeader {
        address: header(&funding_receive).address,
        height: 0,
        hash: [0; 32],
    };
    let funded = place(
        &mut funding_receive,
        contract_zero,
        create_confirmed_at,
        &[],
    );

    let mut unlock = create.clone();
    unlock["amount"] = json!("0");
    unlock["tokenStandard"] = funding_receive["tokenStandard"].clone();
    unlock["data"] = json!(STANDARD.encode(&selected.unlock_data));
    let unlock_header = sign_first_send(&mut unlock, create_confirmed_at, &selected.unlock_key);
    let body = serde_json::to_vec(&unlock).unwrap();
    let mut journal = RecoveryJournal::create(&config.directories.journal, &terms).unwrap();
    let completion = journal
        .recover_from_rpc(RpcObservation {
            block_json: &body,
            capture_digest: Sha256::digest(body.as_slice()).into(),
            block_hash: unlock_header.hash,
            receipt_digest: [9; 32],
        })
        .unwrap();
    assert_eq!(completion, selected.long_completion);
    let checkpoint = journal.checkpoint().unwrap();
    drop(journal);
    let journal_before = retained_files(&root);

    let send_confirmation = signed_momentum(
        chain,
        create_confirmed_at,
        send_time,
        &[funded, unlock_header],
        &producer,
    );
    let earlier = point(&send_confirmation);
    let create_rpc = account_rpc(&root, "create", 60, create);
    let funding_rpc = account_rpc(&root, "funding", 61, &funding_receive);
    let send_rpc = account_rpc(&root, "unlock", 62, &unlock);
    for (execution, late_reason) in [
        ("success", "long_confirmation_bound_at_or_after_expiry"),
        (
            "method_error",
            "short_receive_rejection_requires_separate_policy",
        ),
    ] {
        let mut receive = leg["unlock_receive"].clone();
        receive["fromBlockHash"] = unlock["hash"].clone();
        let placed = if execution == "success" {
            receive["descendantBlocks"][0]["toAddress"] = json!(address(&bytes(
                &reference["agreement"]["short"]["recipient"]
            )));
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
        let selection = Selection {
            source_id: source,
            chain_id: chain,
            anchor,
            first_request_id: 17,
        };
        let pins = rows.map(|row| ProducerPin {
            momentum: point(row),
            public_key: keys,
        });
        let momentum_request = retain(
            &root,
            "momentums-request.json",
            &json!({"jsonrpc":"2.0", "id":17,
            "method":"ledger.getMomentumsByHeight", "params":[anchor.height + 1, rows.len()]}),
        );
        let momentum_reply = retain(
            &root,
            "momentums-reply.json",
            &json!({"jsonrpc":"2.0", "id":17, "result":{"count":end.height, "list":rows}}),
        );
        let plan = retain(
            &root,
            "capture-plan.json",
            &json!({"schema":"ptlc-rc3-archive-capture-plan-v1",
            "scope":"local_candidate_boundary_samples", "action_permission":"none", "chain_id":chain,
            "source_id":hex(&source), "anchor":position(anchor), "end":position(end)}),
        );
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
        assert!(
            !std::str::from_utf8(&issued.stdout)
                .unwrap()
                .contains(root.to_str().unwrap())
        );
        let report = &receipt["payload"]["report"];
        let handoff = &report["short_handoff"];
        let early = &handoff["earlier_prefix"];
        assert_eq!(early["funding"], "accepted_in_view");
        assert!(early["short_receive"].is_null());
        assert_eq!(
            early["short_confirmation"]["short_send_timestamp"],
            send_time
        );
        assert_eq!(
            early["short_confirmation"]["short_included_at"],
            position(earlier)
        );
        assert_eq!(
            early["long_confirmation_after_verified_send"]["observed_short_send"]["long"]["fits"],
            true
        );
        let transition = &handoff["short_receive_after_early_window"];
        assert_eq!(
            transition["short_confirmation"],
            early["short_confirmation"]
        );
        assert_eq!(transition["long_confirmation_bound"], send_time + 5);
        assert_eq!(transition["long_expires_at"], long_expiry);
        assert_eq!(transition["receive_after_long_expiry"], true);
        assert_eq!(transition["receive"]["timestamp"], receive_time);
        assert_eq!(transition["receive"]["execution_status"], execution);
        assert_eq!(
            handoff["long_confirmation_after_verified_send"]["timing_check"]["reason"],
            late_reason
        );
        assert_eq!(
            report["signed_account_send"]["contract_receive"]["execution_context"],
            position(earlier)
        );
        assert_eq!(
            report["account_capture_binding"]["short_funding"]["receive_receipt_sha256"],
            bound["short_funding"]["receive"]["sha256"]
        );
        assert_eq!(report["action_permission"], "none");
        fs::write(&saved, issued.stdout).unwrap();
        let verified = completed(
            &Command::new(executable)
                .arg("--verify-nom-momentum-archive-receipt")
                .arg(&selection_file)
                .arg(&saved)
                .output()
                .unwrap(),
        );
        assert_eq!(verified["receipt_digest"], receipt["digest"]);
        assert_eq!(verified["verified"], true);
    }
    assert_eq!(retained_files(&root), journal_before);
    fs::remove_dir_all(root).unwrap();
}
