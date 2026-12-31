use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    thread,
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ptlc_crypto_core::{
    AdaptorPoint, CompletionSecret,
    nom_unlock::{FixedUnlock, UnlockCall},
    signing::SigningKey,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sha3::Sha3_256;

use super::{
    abi::{self, AbiError, PointType},
    block::{Account, BlockError, Position, Template, USER_RECEIVE, USER_SEND, address_of},
    client::{Holding, NomClient, NomError},
    *,
};
use crate::{
    http::Limits,
    rpc::{as_amount, as_bech32, as_hex},
    runtime::holdings::holdings,
};

/// Vectors from go-zenon `e4d3b59`: its ABI packer, block hash, JSON form and
/// Ed25519 signatures over public synthetic seeds.
const PARITY: &[u8] = include_bytes!("../../fixtures/nom_block_parity_v1.json");
const PARITY_SHA256: &str = "0aec0d50a30a87b5127d7453ca23964fb032393a7159d6f29f3fa2efa9f52736";
/// Unlock sends signed and confirmed on the RC3 devnet.
const RC3_SENDS: &[u8] = include_bytes!("../../fixtures/nom_send_v1.json");

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2));
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

fn fixed<const N: usize>(text: &str) -> [u8; N] {
    unhex(text).try_into().unwrap()
}

fn parity() -> Value {
    assert_eq!(hex_digest(PARITY), PARITY_SHA256);
    let value: Value = serde_json::from_slice(PARITY).unwrap();
    assert_eq!(value["schema"], "ptlc-swap-engine-nom-block-parity-v1");
    assert_eq!(value["public_synthetic"], true);
    value
}

fn hex_digest(bytes: &[u8]) -> String {
    encode::hex(&Sha256::digest(bytes))
}

fn template_from_rpc(rpc: &Value) -> Template {
    let text = |name: &str| rpc[name].as_str().unwrap();
    let number = |name: &str| rpc[name].as_u64().unwrap();
    Template {
        position: Position {
            chain_id: number("chainIdentifier"),
            previous_hash: as_hex(text("previousHash")).unwrap(),
            height: number("height"),
            momentum_hash: as_hex(rpc["momentumAcknowledged"]["hash"].as_str().unwrap()).unwrap(),
            momentum_height: rpc["momentumAcknowledged"]["height"].as_u64().unwrap(),
        },
        block_type: number("blockType"),
        to_address: as_bech32(text("toAddress"), "z").unwrap(),
        amount: as_amount(text("amount")).unwrap(),
        token: as_bech32(text("tokenStandard"), "zts").unwrap(),
        from_block_hash: as_hex(text("fromBlockHash")).unwrap(),
        data: rpc["data"]
            .as_str()
            .map(|data| STANDARD.decode(data).unwrap())
            .unwrap_or_default(),
        fused_plasma: number("fusedPlasma"),
        difficulty: number("difficulty"),
        nonce: as_hex(text("nonce")).unwrap(),
    }
}

fn data_from_call(call: &Value) -> Vec<u8> {
    let text = |name: &str| call[name].as_str().unwrap();
    match text("method") {
        "Create" => abi::create(
            call["expiration_time"].as_i64().unwrap(),
            PointType::from_byte(call["point_type"].as_u64().unwrap() as u8).unwrap(),
            &unhex(text("point_lock_hex")),
            &as_bech32(text("destination"), "z").unwrap(),
        )
        .unwrap(),
        "Unlock" => {
            let witness = unhex(text("witness_hex"));
            let point_type = if witness.len() == 32 {
                PointType::Secp256k1Point
            } else {
                PointType::Bip340
            };
            abi::unlock(&fixed(text("id_hex")), point_type, &witness).unwrap()
        }
        "Reclaim" => abi::reclaim(&fixed(text("id_hex"))),
        "Fuse" => abi::fuse(&as_bech32(text("beneficiary"), "z").unwrap()),
        other => panic!("unexpected method {other}"),
    }
}

#[test]
fn constants_match_their_published_forms() {
    let suite = parity();
    assert_eq!(encode::address(&PTLC_CONTRACT), suite["ptlc_contract"]);
    assert_eq!(encode::address(&PLASMA_CONTRACT), suite["plasma_contract"]);
    assert_eq!(encode::token(&ZNN), "zts1znnxxxxxxxxxxxxx9z4ulx");
    assert_eq!(encode::token(&QSR), "zts1qsrxxxxxxxxxxxxxmrhjll");
    for (selector, signature) in [
        (abi::CREATE, "Create(int64,uint8,bytes,address)"),
        (abi::UNLOCK, "Unlock(hash,bytes)"),
        (abi::RECLAIM, "Reclaim(hash)"),
        (abi::FUSE, "Fuse(address)"),
    ] {
        assert_eq!(
            selector[..],
            Sha3_256::digest(signature)[..4],
            "{signature}"
        );
    }
}

#[test]
fn blocks_match_go_zenon_bytes_hashes_signatures_and_json() {
    let suite = parity();
    let vectors = suite["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), 7);
    for vector in vectors {
        let name = vector["name"].as_str().unwrap();
        let rpc = &vector["rpc_json"];
        let template = template_from_rpc(rpc);
        assert_eq!(encode::hex(&template.data), vector["data_hex"], "{name}");
        if !vector["call"].is_null() {
            assert_eq!(data_from_call(&vector["call"]), template.data, "{name}");
        }
        let account = Account::from_seed(&mut fixed(vector["seed_hex"].as_str().unwrap()));
        assert_eq!(
            encode::hex(&account.public_key()),
            vector["public_key_hex"],
            "{name}"
        );
        assert_eq!(
            encode::address(&account.address()),
            vector["address"],
            "{name}"
        );
        let block = account.sign(template).unwrap();
        assert_eq!(encode::hex(&block.hash()), vector["hash_hex"], "{name}");
        assert_eq!(
            encode::hex(&block.signature()),
            vector["signature_hex"],
            "{name}"
        );
        assert_eq!(&block.rpc_json(), rpc, "{name}");
        // A node shows it with what it has filled in and added.
        let mut shown = rpc.clone();
        for (field, value) in [
            ("basePlasma", json!(21_000)),
            ("usedPlasma", json!(63_000)),
            ("changesHash", json!("ab".repeat(32))),
            ("token", json!({"name": "ZNN", "decimals": 8})),
            ("confirmationDetail", json!({"numConfirmations": 1})),
            ("pairedAccountBlock", json!(null)),
        ] {
            shown[field] = value;
        }
        let signed = super::block::signed_form(&shown.to_string()).unwrap();
        let signed: Value = serde_json::from_slice(&signed).unwrap();
        assert_eq!(&signed, rpc, "{name}");
    }
}

#[test]
fn rc3_unlock_sends_keep_their_data_and_hashes() {
    let suite: Value = serde_json::from_slice(RC3_SENDS).unwrap();
    for vector in suite["vectors"].as_array().unwrap() {
        let fields = &vector["block"];
        let text = |name: &str| fields[name].as_str().unwrap();
        let number = |name: &str| text(name).parse::<u64>().unwrap();
        let data = unhex(text("data_hex"));
        let mut signature = [0; 64];
        signature.copy_from_slice(&data[data.len() - 64..]);
        let entry: Hash = data[4..36].try_into().unwrap();
        assert_eq!(
            abi::unlock(&entry, PointType::Bip340, &signature).unwrap(),
            data
        );
        let position = Position {
            chain_id: number("chain_id"),
            previous_hash: fixed(text("previous_hash_hex")),
            height: number("height"),
            momentum_hash: fixed(text("momentum_hash_hex")),
            momentum_height: number("momentum_height"),
        };
        let template = Template::send(
            position,
            fixed(text("to_address_hex")),
            fixed(text("amount_hex")),
            fixed(text("token_standard_hex")),
            data,
        )
        .with_fused_plasma(number("fused_plasma"));
        let sender: Address = fixed(text("address_hex"));
        assert_eq!(
            address_of(&fixed(vector["account_key"].as_str().unwrap())),
            sender
        );
        assert_eq!(encode::hex(&template.hash_for(&sender)), vector["hash"]);
    }
}

#[test]
fn encoded_unlock_carries_an_extractable_adaptor_completion() {
    let chain = 69;
    let entry: Hash = Sha3_256::digest(b"synthetic create send").into();
    let recipient = Account::from_seed(&mut [7; 32]).address();
    let mut key_bytes = [0; 32];
    key_bytes[31] = 3;
    let lock_key = SigningKey::from_mut_bytes(&mut key_bytes).unwrap();
    let mut adaptor_secret = [0; 32];
    adaptor_secret[31] = 2;
    let adaptor = AdaptorPoint::from_bytes(fixed(
        "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
    ))
    .unwrap();
    let unlock = FixedUnlock::new(chain, entry, recipient).unwrap();
    let pre = lock_key
        .pre_sign(&adaptor, unlock.message(), &[9; 32])
        .unwrap();
    let verification_key = lock_key.verification_key();
    let witness = CompletionSecret::from_mut_bytes(&mut adaptor_secret).unwrap();
    let completion = pre
        .verify(&verification_key, &adaptor, unlock.message())
        .unwrap()
        .complete(&witness)
        .unwrap();
    let data = abi::unlock(&entry, PointType::Bip340, &completion).unwrap();
    let call = UnlockCall {
        chain_id: chain,
        contract: PTLC_CONTRACT,
        sender: recipient,
        data: &data,
    };
    assert!(
        unlock
            .extract_from_call(&verification_key, &adaptor, &pre, &call)
            .is_ok()
    );
    let mut altered = data.clone();
    *altered.last_mut().unwrap() ^= 1;
    let call = UnlockCall {
        data: &altered,
        ..call
    };
    assert!(
        unlock
            .extract_from_call(&verification_key, &adaptor, &pre, &call)
            .is_err()
    );
}

#[test]
fn call_data_refuses_mismatched_lengths_and_packs_negative_integers() {
    let destination = Account::from_seed(&mut [1; 32]).address();
    assert_eq!(
        abi::create(1, PointType::Bip340, &[0; 33], &destination),
        Err(AbiError::LockLength)
    );
    assert_eq!(
        abi::create(1, PointType::Secp256k1Point, &[2; 32], &destination),
        Err(AbiError::LockLength)
    );
    assert_eq!(
        abi::unlock(&[1; 32], PointType::Bip340, &[0; 32]),
        Err(AbiError::WitnessLength)
    );
    assert_eq!(
        abi::unlock(&[1; 32], PointType::Secp256k1Point, &[0; 64]),
        Err(AbiError::WitnessLength)
    );
    let data = abi::create(-1, PointType::Ed25519, &[5; 32], &destination).unwrap();
    assert_eq!(data[4..36], [0xff; 32]);
    assert_eq!(data.len(), 4 + 6 * 32);
    assert_eq!(PointType::from_byte(3), None);
}

fn position(height: u64) -> Position {
    Position {
        chain_id: 69,
        previous_hash: if height == 1 { [0; 32] } else { [4; 32] },
        height,
        momentum_hash: [5; 32],
        momentum_height: 10,
    }
}

#[test]
fn templates_outside_the_user_block_profiles_are_refused() {
    let account = Account::from_seed(&mut [3; 32]);
    let send = Template::send(
        position(1),
        PTLC_CONTRACT,
        amount_from_u128(1),
        ZNN,
        abi::reclaim(&[1; 32]),
    );
    assert!(account.sign(send.clone()).is_ok());
    let largest = Template {
        data: vec![0; block::MAX_DATA],
        ..send.clone()
    };
    assert!(account.sign(largest).is_ok());
    let receive = Template::receive(position(2), [8; 32]);
    assert!(account.sign(receive.clone()).is_ok());
    let refused = [
        Template {
            block_type: 1,
            ..send.clone()
        },
        Template {
            from_block_hash: [1; 32],
            ..send.clone()
        },
        Template {
            data: vec![0; block::MAX_DATA + 1],
            ..send.clone()
        },
        Template {
            position: position(0),
            ..send.clone()
        },
        Template {
            position: Position {
                previous_hash: [4; 32],
                ..position(1)
            },
            ..send.clone()
        },
        Template {
            position: Position {
                previous_hash: [0; 32],
                ..position(2)
            },
            ..send
        },
        Template {
            data: vec![1],
            ..receive.clone()
        },
        Template {
            amount: amount_from_u128(1),
            ..receive.clone()
        },
        Template {
            token: QSR,
            ..receive.clone()
        },
        Template {
            to_address: PTLC_CONTRACT,
            ..receive.clone()
        },
        Template {
            from_block_hash: [0; 32],
            ..receive
        },
    ];
    for template in refused {
        assert_eq!(account.sign(template).err(), Some(BlockError::Profile));
    }
    assert_eq!(
        Template::receive(position(2), [8; 32]).block_type,
        USER_RECEIVE
    );
    assert_eq!(
        Template::send(position(2), [1; 20], [0; 32], ZNN, vec![]).block_type,
        USER_SEND
    );
}

#[test]
fn amounts_render_in_base_ten() {
    assert_eq!(encode::amount(&[0; 32]), "0");
    assert_eq!(encode::amount(&amount_from_u128(150_000_000)), "150000000");
    assert_eq!(
        encode::amount(&amount_from_u128(u128::MAX)),
        u128::MAX.to_string()
    );
    let mut largest = [0xff; 32];
    largest[0] = 0x7f;
    let text = encode::amount(&largest);
    assert_eq!(text.len(), 77);
    assert_eq!(as_amount(&text).unwrap(), largest);
}

/// A token's decimals come from the node, for that token only. A token that
/// was never issued has none.
#[test]
fn a_token_s_decimals_come_from_the_node() {
    let znn = "zts1znnxxxxxxxxxxxxx9z4ulx";
    let token = |zts: &str| {
        json!({"jsonrpc": "2.0", "id": 1, "result": {"name": "Zenon", "symbol": "ZNN",
            "tokenStandard": zts, "decimals": 8, "totalSupply": "1"}})
        .to_string()
    };
    let (url, server) = serve(vec![
        token(znn),
        token("zts1qsrxxxxxxxxxxxxxmrhjll").replace("\"id\":1", "\"id\":2"),
        json!({"jsonrpc": "2.0", "id": 3, "result": null}).to_string(),
    ]);
    let client = NomClient::new(&url, Limits::default()).unwrap();
    assert_eq!(client.token_decimals(&ZNN).unwrap(), Some(8));
    assert!(matches!(
        client.token_decimals(&ZNN),
        Err(NomError::Response)
    ));
    assert_eq!(client.token_decimals(&ZNN).unwrap(), None);
    for request in server.join().unwrap() {
        assert_eq!(request["method"], "embedded.token.getByZts");
        assert_eq!(request["params"], json!([znn]));
    }
    assert_eq!(token_standard(znn), Some(ZNN));
    assert_eq!(token_standard("zts1znnxxxxxxxxxxxxx9z4uly"), None);
}

/// Serve one canned JSON-RPC body per connection and return the requests.
fn serve(responses: Vec<String>) -> (String, thread::JoinHandle<Vec<Value>>) {
    serve_statuses(responses.into_iter().map(|body| ("200 OK", body)).collect())
}

/// As `serve`, with the HTTP status of each answer.
fn serve_statuses(
    responses: Vec<(&'static str, String)>,
) -> (String, thread::JoinHandle<Vec<Value>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let handle = thread::spawn(move || {
        let mut requests = Vec::new();
        for (status, response) in responses {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let mut length = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" {
                    break;
                }
                if let Some(value) = line.strip_prefix("Content-Length: ") {
                    length = value.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            let request: Value = serde_json::from_slice(&body).unwrap();
            let id = request["id"].clone();
            requests.push(request);
            let response = response.replace("\"ID\"", &id.to_string());
            write!(
                reader.get_mut(),
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{response}",
                response.len()
            )
            .unwrap();
        }
        requests
    });
    (url, handle)
}

fn result(value: Value) -> String {
    json!({"jsonrpc": "2.0", "id": "ID", "result": value}).to_string()
}

fn rpc_error(message: &str) -> String {
    json!({"jsonrpc": "2.0", "id": "ID", "error": {"code": -32000, "message": message}}).to_string()
}

/// The frontier momentum is read again until it reaches the height asked
/// for, and no momentum comes back when it does not within the tries.
#[test]
fn the_client_waits_for_a_momentum_height() {
    let at = |height: u64| {
        result(
            json!({"chainIdentifier": 69, "hash": encode::hex(&[0xab; 32]),
                      "height": height, "timestamp": 1765300000}),
        )
    };
    let (url, server) = serve(vec![at(1), at(1), at(2), at(1), at(1)]);
    let client = NomClient::new(&url, Limits::default()).unwrap();
    let pause = Duration::from_millis(1);
    let reached = client.momentum_at_least(2, 5, pause).unwrap();
    assert_eq!(reached.map(|momentum| momentum.height), Some(2));
    assert!(client.momentum_at_least(2, 2, pause).unwrap().is_none());
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 5);
    assert!(
        requests
            .iter()
            .all(|request| request["method"] == "ledger.getFrontierMomentum")
    );
}

/// The genesis hash comes from one momentum at height 1, and a momentum at a
/// height only from one at that height: the network check and the chain
/// watch compare these hashes.
#[test]
fn the_client_reads_momentums_only_at_the_height_asked_for() {
    let at = |height: u64, byte: u8| {
        json!({"chainIdentifier": 69, "hash": encode::hex(&[byte; 32]),
               "height": height, "timestamp": 1_765_300_000 + height})
    };
    let list = |momentums: Vec<Value>| result(json!({"count": momentums.len(), "list": momentums}));
    let (url, server) = serve(vec![
        list(vec![at(1, 0x11)]),
        list(vec![at(2, 0x22)]),
        list(vec![at(1, 0x11), at(2, 0x22)]),
        list(vec![]),
        list(vec![at(7, 0x77)]),
        list(vec![at(8, 0x88)]),
        list(vec![]),
        list(vec![at(7, 0x77)]),
        list(vec![at(7, 0x77), at(8, 0x88)]),
    ]);
    let client = NomClient::new(&url, Limits::default()).unwrap();
    assert_eq!(client.genesis_hash().unwrap(), [0x11; 32]);
    for _ in 0..3 {
        assert!(matches!(client.genesis_hash(), Err(NomError::Response)));
    }
    assert_eq!(client.momentum_hash_at(7).unwrap(), Some([0x77; 32]));
    assert_eq!(client.momentum_hash_at(7).unwrap(), None);
    assert_eq!(client.momentum_hash_at(7).unwrap(), None);
    assert_eq!(client.momentum_time_at(7).unwrap(), Some(1_765_300_007));
    assert_eq!(client.momentum_time_at(7).unwrap(), None);
    let requests = server.join().unwrap();
    assert!(
        requests
            .iter()
            .all(|request| request["method"] == "ledger.getMomentumsByHeight")
    );
    assert_eq!(requests[0]["params"], json!([1, 1]));
    assert_eq!(requests[4]["params"], json!([7, 1]));
}

#[test]
fn client_derives_the_next_position_and_checks_the_chain() {
    let momentum = json!({"chainIdentifier": 69, "hash": encode::hex(&[0xab; 32]), "height": 77, "timestamp": 1765300000});
    let frontier =
        json!({"hash": encode::hex(&[0xcd; 32]), "height": 4, "confirmationDetail": null});
    let (url, server) = serve(vec![
        result(momentum.clone()),
        result(frontier),
        result(momentum.clone()),
        result(Value::Null),
        result(momentum),
    ]);
    let client = NomClient::new(&url, Limits::default()).unwrap();
    let account = Account::from_seed(&mut [2; 32]).address();
    let position = client.next_position(69, &account).unwrap();
    assert_eq!(
        position,
        Position {
            chain_id: 69,
            previous_hash: [0xcd; 32],
            height: 5,
            momentum_hash: [0xab; 32],
            momentum_height: 77
        }
    );
    let first = client.next_position(69, &account).unwrap();
    assert_eq!((first.previous_hash, first.height), ([0; 32], 1));
    assert!(matches!(
        client.next_position(70, &account),
        Err(NomError::ChainMismatch {
            expected: 70,
            actual: 69
        })
    ));
    let requests = server.join().unwrap();
    assert_eq!(requests[0]["method"], "ledger.getFrontierMomentum");
    assert_eq!(requests[1]["method"], "ledger.getFrontierAccountBlock");
    assert_eq!(requests[1]["params"], json!([encode::address(&account)]));
    assert!(requests.iter().all(|request| request["jsonrpc"] == "2.0"));
}

/// What an account has is read as the node names it, and an answer about another
/// account or another token is refused.
#[test]
fn the_holdings_of_an_account_are_read() {
    let account = Account::from_seed(&mut [4; 32]).address();
    let held = |token: &str, name: &str, balance: Value| {
        let mut held = serde_json::Map::new();
        let token = json!({"name": "a", "tokenStandard": token, "decimals": 8});
        held.insert(name.to_owned(), json!({"token": token, "balance": balance}));
        Value::Object(held)
    };
    let answer = |address: &Address, held: Value| {
        result(
            json!({"address": encode::address(address), "accountHeight": 3,
                      "balanceInfoMap": held}),
        )
    };
    let (znn, qsr) = (encode::token(&ZNN), encode::token(&QSR));
    let (url, server) = serve(vec![
        answer(&account, held(&znn, &znn, json!("250000000"))),
        answer(&account, json!({})),
        answer(&account, Value::Null),
        result(Value::Null),
        answer(&PLASMA_CONTRACT, held(&znn, &znn, json!("1"))),
        answer(&account, held(&qsr, &znn, json!("1"))),
        answer(&account, held(&znn, &znn, json!("-1"))),
        answer(&account, held(&znn, &znn, json!("9".repeat(40)))),
        answer(&account, held("zts1", "zts1", json!("1"))),
    ]);
    let client = NomClient::new(&url, Limits::default()).unwrap();
    let some = Holding {
        token: ZNN,
        amount: 250_000_000,
        decimals: 8,
    };
    assert_eq!(client.holdings(&account).unwrap(), [some]);
    for _ in 0..3 {
        assert_eq!(client.holdings(&account).unwrap(), []);
    }
    for _ in 0..5 {
        client.holdings(&account).unwrap_err();
    }
    let requests = server.join().unwrap();
    assert_eq!(requests[0]["method"], "ledger.getAccountInfoByAddress");
    assert_eq!(requests[0]["params"], json!([encode::address(&account)]));
}

/// What waits for an account is added up over the pages of the node, by token. A
/// call that sends nothing is no payment.
#[test]
fn what_waits_for_an_account_is_added_up() {
    let account = Account::from_seed(&mut [4; 32]).address();
    let page = |sends: usize| {
        let send = |index: usize| {
            let (token, amount) = [(ZNN, "3"), (QSR, "5"), ([7; 10], "0")][index % 3];
            // One in six is from the contract.
            let from = match index % 6 {
                0 => PTLC_CONTRACT,
                _ => [9; 20],
            };
            json!({"hash": encode::hex(&[index as u8; 32]), "height": 1,
                   "address": encode::address(&from),
                   "tokenStandard": encode::token(&token), "amount": amount})
        };
        result(json!({"list": (0..sends).map(send).collect::<Vec<_>>(), "count": sends}))
    };
    let nothing = || {
        result(
            json!({"address": encode::address(&account), "accountHeight": 0,
                      "balanceInfoMap": {}}),
        )
    };
    // Of 50 sends, 17 are of 3 ZNN, and 17 of 5 QSR. The contract has sent 9 of the
    // first.
    let mut answers = vec![page(50), page(2), nothing()];
    answers.extend((0..20).map(|_| page(50)));
    answers.push(nothing());
    let (url, server) = serve(answers);
    let client = NomClient::new(&url, Limits::default()).unwrap();
    let few = holdings(&client, &account).unwrap();
    assert_eq!((few.held.len(), few.more), (0, false));
    assert_eq!(few.paid, [(ZNN, 10 * 3)]);
    assert_eq!(few.others, [(QSR, 18 * 5), (ZNN, 8 * 3)]);
    // It does not read on for ever, and says so.
    let many = holdings(&client, &account).unwrap();
    assert_eq!(many.paid, [(ZNN, 20 * 9 * 3)]);
    assert_eq!(many.others, [(QSR, 20 * 17 * 5), (ZNN, 20 * 8 * 3)]);
    assert!(many.more);
    let requests = server.join().unwrap();
    let pages: Vec<&Value> = requests[..2].iter().map(|asked| &asked["params"]).collect();
    let name = encode::address(&account);
    assert_eq!(pages, [&json!([name, 0, 50]), &json!([name, 1, 50])]);
}

#[test]
fn client_reads_blocks_entries_and_plasma_quotes() {
    let block = json!({
        "hash": encode::hex(&[1; 32]),
        "height": 9,
        "confirmationDetail": {
            "numConfirmations": 3,
            "momentumHeight": 120,
            "momentumHash": encode::hex(&[2; 32]),
            "momentumTimestamp": 1765300100
        }
    });
    let creator = Account::from_seed(&mut [4; 32]).address();
    let entry = json!({
        "id": encode::hex(&[3; 32]),
        "timeLocked": encode::address(&creator),
        "tokenStandard": encode::token(&QSR),
        "amount": "100000000",
        "expirationTime": 1765303600,
        "pointType": 2,
        "pointLock": STANDARD.encode([2; 33]),
        "destination": encode::address(&PLASMA_CONTRACT)
    });
    let quote = json!({"availablePlasma": 105000, "basePlasma": 73500, "requiredDifficulty": 0, "requiredFusedPlasma": 73500});
    let (url, server) = serve(vec![
        result(block.clone()),
        result(Value::Null),
        result(json!({"list": [block], "count": 1, "more": false})),
        result(entry),
        rpc_error("data non existent"),
        rpc_error("permission denied"),
        result(quote),
    ]);
    let client = NomClient::new(&url, Limits::default()).unwrap();
    let observed = client.account_block(&[1; 32]).unwrap().unwrap();
    assert_eq!((observed.hash, observed.height), ([1; 32], 9));
    let confirmation = observed.confirmation.unwrap();
    assert_eq!(
        (confirmation.confirmations, confirmation.momentum_timestamp),
        (3, 1765300100)
    );
    assert!(client.account_block(&[1; 32]).unwrap().is_none());
    assert_eq!(client.unreceived_blocks(&creator, 0, 10).unwrap().len(), 1);
    let entry = client.ptlc_entry(&[3; 32]).unwrap().unwrap();
    assert_eq!(
        (
            entry.creator,
            entry.token,
            entry.point_type,
            entry.point_lock.len(),
            entry.expiration_time
        ),
        (creator, QSR, 2, 33, 1765303600)
    );
    assert_eq!(entry.amount, amount_from_u128(100_000_000));
    assert!(client.ptlc_entry(&[3; 32]).unwrap().is_none());
    assert!(matches!(
        client.ptlc_entry(&[3; 32]),
        Err(NomError::Rpc { code: -32000, .. })
    ));
    let data = abi::reclaim(&[3; 32]);
    let quote = client
        .plasma_quote(&creator, USER_SEND, &PTLC_CONTRACT, &data)
        .unwrap();
    assert_eq!((quote.base, quote.required_fused), (73500, 73500));
    let requests = server.join().unwrap();
    assert_eq!(
        requests[2]["params"],
        json!([encode::address(&creator), 0, 10])
    );
    assert_eq!(requests[3]["method"], "embedded.ptlc.getById");
    // The method and the length, and nothing of what the call says.
    let asked = [&abi::RECLAIM[..], &[0; 32]].concat();
    assert_eq!(
        requests[6]["params"],
        json!([{
            "address": encode::address(&creator),
            "blockType": 2,
            "toAddress": encode::address(&PTLC_CONTRACT),
            "data": STANDARD.encode(asked)
        }])
    );
}

#[test]
fn client_publishes_signed_blocks_and_checks_the_envelope() {
    let account = Account::from_seed(&mut [6; 32]);
    let block = account
        .sign(
            Template::send(
                position(1),
                PTLC_CONTRACT,
                [0; 32],
                [0; 10],
                abi::reclaim(&[1; 32]),
            )
            .with_fused_plasma(73500),
        )
        .unwrap();
    // A publication succeeds only on a JSON-RPC 2.0 answer to this request
    // whose result is null, sent with status 200.
    let ok = "200 OK";
    let (url, server) = serve_statuses(vec![
        (ok, result(Value::Null)),
        (ok, rpc_error("account-block previous hash mismatch")),
        (
            ok,
            json!({"jsonrpc": "2.0", "id": 999, "result": null}).to_string(),
        ),
        (ok, "not json".to_owned()),
        (
            ok,
            json!({"jsonrpc": "1.0", "id": "ID", "result": null}).to_string(),
        ),
        (ok, result(json!("accepted"))),
        ("500 Internal Server Error", result(Value::Null)),
    ]);
    let client = NomClient::new(&url, Limits::default()).unwrap();
    client.publish(&block).unwrap();
    assert!(matches!(client.publish(&block), Err(NomError::Rpc { .. })));
    for _ in 0..4 {
        assert!(matches!(client.publish(&block), Err(NomError::Response)));
    }
    assert!(matches!(client.publish(&block), Err(NomError::Status(500))));
    let requests = server.join().unwrap();
    assert_eq!(requests[0]["method"], "ledger.publishRawTransaction");
    assert_eq!(requests[0]["params"], json!([block.rpc_json()]));
}

#[test]
fn plasma_quotes_pay_a_margin_within_the_budget() {
    use super::client::PlasmaQuote;
    let quote = |available, required_fused, required_difficulty| PlasmaQuote {
        available,
        base: 21_000,
        required_difficulty,
        required_fused,
    };
    assert_eq!(quote(100_000, 21_000, 0).fused_with_margin(), Some(42_000));
    assert_eq!(quote(30_000, 21_000, 0).fused_with_margin(), Some(30_000));
    assert_eq!(quote(21_000, 21_000, 0).fused_with_margin(), Some(21_000));
    assert_eq!(quote(20_999, 21_000, 0).fused_with_margin(), None);
    assert_eq!(quote(100_000, 21_000, 1).fused_with_margin(), None);
    assert_eq!(
        quote(u64::MAX, u64::MAX, 0).fused_with_margin(),
        Some(u64::MAX)
    );
}

/// A block that must not wait leaves the plasma for one more, unless it then
/// paid less than twice the price itself. What it leaves does not grow with
/// the price. What fused plasma lacks of twice the price, proof of work pays.
#[test]
fn a_block_that_must_not_wait_pays_all_but_one_more() {
    use super::{
        client::PlasmaQuote,
        plasma::{Payment, Prices, Rival},
        pow::MAX_DIFFICULTY,
    };
    let pays = |available, price: u64, rival: Option<u64>| {
        let quote = PlasmaQuote {
            available,
            base: 21_000,
            required_difficulty: 0,
            required_fused: 21_000 * price,
        };
        let rival = rival.map(|fused| Rival {
            payment: Payment {
                fused,
                difficulty: 0,
            },
            base: 21_000,
        });
        let payment = quote.in_full(Prices::new(1_000 * price, 1_000), MAX_DIFFICULTY, rival)?;
        Some((payment.fused, payment.difficulty))
    };
    assert_eq!(pays(1_000_000, 1, None), Some((958_000, 0)));
    assert_eq!(pays(84_001, 1, None), Some((42_001, 0)));
    assert_eq!(pays(83_999, 1, None), Some((42_000, 0)));
    assert_eq!(pays(42_000, 1, None), Some((42_000, 0)));
    assert_eq!(pays(41_999, 1, None), Some((41_999, 1_500)));
    assert_eq!(pays(30_000, 1, None), Some((30_000, 18_000_000)));
    assert_eq!(pays(0, 1, None), Some((0, 63_000_000)));
    assert_eq!(pays(1_000_000, 20, None), Some((958_000, 0)));
    assert_eq!(pays(1_000_000, 23, None), Some((966_000, 0)));
    assert_eq!(pays(1_000_000, 24, None), Some((1_000_000, 501_000)));

    assert_eq!(pays(1_000_000, 1, Some(50_000)), Some((958_000, 0)));
    assert_eq!(pays(1_000_000, 1, Some(490_000)), Some((980_000, 0)));
    assert_eq!(pays(100_000, 1, Some(60_000)), Some((100_000, 30_000_000)));
}

/// The two ways to pay with a margin: fused plasma where it suffices, and
/// proof of work otherwise.
#[test]
fn a_margin_is_paid_in_fused_plasma_or_in_work() {
    use super::{client::PlasmaQuote, plasma::Payment};
    let quote = |available, required_difficulty| PlasmaQuote {
        available,
        base: 21_000,
        required_difficulty,
        required_fused: 21_000,
    };
    let pays = |fused, difficulty| Some(Payment { fused, difficulty });
    assert_eq!(quote(30_000, 0).with_margin(), pays(30_000, 0));
    assert_eq!(quote(1_000, 1_500).with_margin(), pays(1_000, 3_000));
    assert_eq!(quote(0, u64::MAX).with_margin(), None);
}

/// Fused plasma and that of proof of work count together. Difficulty that
/// does not buy a whole unit counts for nothing.
#[test]
fn a_payment_counts_the_plasma_of_both_kinds() {
    use super::plasma::Payment;
    let plasma = |fused, difficulty| Payment { fused, difficulty }.plasma();
    assert_eq!(plasma(7, 0), 7);
    assert_eq!(plasma(7, 1_499), 7);
    assert_eq!(plasma(7, 4_500), 10);
    assert_eq!(plasma(u64::MAX, 1_500), u64::MAX);
}

#[test]
fn short_plasma_pays_with_twice_the_quoted_work() {
    use super::{client::PlasmaQuote, plasma::Payment, pow::MAX_DIFFICULTY};
    let quote = |available, required_difficulty| PlasmaQuote {
        available,
        base: 21_000,
        required_difficulty,
        required_fused: 21_000,
    };
    assert_eq!(quote(30_000, 0).work_with_margin(), None);
    assert_eq!(
        quote(0, 31_500_000).work_with_margin(),
        Some(Payment {
            fused: 0,
            difficulty: 63_000_000
        })
    );
    assert_eq!(
        quote(1_000, 30_000_000).work_with_margin(),
        Some(Payment {
            fused: 1_000,
            difficulty: 60_000_000
        })
    );
    assert_eq!(
        quote(0, MAX_DIFFICULTY / 2)
            .work_with_margin()
            .map(|work| work.difficulty),
        Some(MAX_DIFFICULTY)
    );
    assert_eq!(quote(0, MAX_DIFFICULTY / 2 + 1).work_with_margin(), None);
    assert_eq!(quote(0, u64::MAX).work_with_margin(), None);
}

#[test]
fn unlock_calls_decode_as_the_contract_reads_them() {
    use super::abi::{self, DecodedUnlock, PointType, decode_unlock};
    let id = [0x11; 32];
    let alice = [
        0x00, 0xa1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
    ];
    let scalar = [0x22; 32];
    let signature = [0x33; 64];
    let word = |value: u64| {
        let mut word = [0; 32];
        word[24..].copy_from_slice(&value.to_be_bytes());
        word
    };
    let unlock = abi::unlock(&id, PointType::Secp256k1Point, &scalar).unwrap();
    assert_eq!(
        decode_unlock(&unlock),
        Some(DecodedUnlock {
            id,
            destination: None,
            witness: scalar.to_vec()
        })
    );
    let proxy = abi::proxy_unlock(&id, &alice, PointType::Bip340, &signature).unwrap();
    assert_eq!(proxy.len(), 4 + 6 * 32);
    let expected = DecodedUnlock {
        id,
        destination: Some(alice),
        witness: signature.to_vec(),
    };
    assert_eq!(decode_unlock(&proxy), Some(expected.clone()));
    assert_eq!(expected.paid(&[9; 20]), alice);
    assert_eq!(decode_unlock(&unlock).unwrap().paid(&alice), alice);

    // go-zenon reads an address from the last 20 bytes of its word.
    let mut padded = proxy.clone();
    padded[4 + 32..4 + 44].fill(0xee);
    assert_eq!(decode_unlock(&padded), Some(expected));

    // An offset that points at its own word, which then reads as the length,
    // and an offset that is not a multiple of 32.
    let mut overlapping = abi::UNLOCK.to_vec();
    overlapping.extend(id);
    overlapping.extend(word(32));
    overlapping.extend(scalar);
    assert_eq!(decode_unlock(&overlapping).unwrap().witness, scalar);
    let mut unaligned = abi::UNLOCK.to_vec();
    unaligned.extend(id);
    // The length word starts at byte 65, after one byte of padding.
    unaligned.extend(word(65));
    unaligned.push(0);
    unaligned.extend(word(32));
    unaligned.extend(scalar);
    assert_eq!(decode_unlock(&unaligned).unwrap().witness, scalar);

    // Refusals: another method, no witness, offsets or lengths past the end,
    // and words of 2^63 or more.
    assert_eq!(decode_unlock(&abi::reclaim(&id)), None);
    assert_eq!(decode_unlock(&unlock[..4 + 32]), None);
    assert_eq!(decode_unlock(&unlock[..unlock.len() - 1]), None);
    let mut far = unlock.clone();
    far[4 + 32..4 + 64].copy_from_slice(&word(1 << 20));
    assert_eq!(decode_unlock(&far), None);
    let mut long = unlock.clone();
    long[4 + 64..4 + 96].copy_from_slice(&word(33));
    assert_eq!(decode_unlock(&long), None);
    let mut huge = unlock.clone();
    huge[4 + 32..4 + 64].copy_from_slice(&word(1 << 63));
    assert_eq!(decode_unlock(&huge), None);
    let mut wide = unlock;
    wide[4 + 32] = 1;
    assert_eq!(decode_unlock(&wide), None);
}

/// A reply with neither a result nor an error is refused. It used to read
/// as "no such block" and as an accepted publication, so a reclaim's
/// verdict could be journaled as "not executed" from a broken reply.
/// `"result": null` is still an answer.
#[test]
fn a_reply_without_result_or_error_is_refused() {
    let bare = json!({"jsonrpc": "2.0", "id": "ID"}).to_string();
    let null = json!({"jsonrpc": "2.0", "id": "ID", "result": null}).to_string();
    let (url, server) = serve(vec![bare.clone(), bare, null]);
    let client = NomClient::new(&url, Limits::default()).unwrap();
    assert!(matches!(
        client.account_block(&[1; 32]),
        Err(NomError::Response)
    ));
    let account = Account::from_seed(&mut [2; 32]);
    let template = Template::receive(position(2), [9; 32]).with_fused_plasma(21_000);
    let block = account.sign(template).unwrap();
    assert!(matches!(client.publish(&block), Err(NomError::Response)));
    assert!(matches!(client.account_block(&[1; 32]), Ok(None)));
    server.join().unwrap();
}
