use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use sha3::{Digest, Sha3_256};

use crate::view::{AccountHeader, MomentumId, Selection, Transcript, View, fixture_hash_window};

use super::fixed_hex;

const CHAIN: u64 = 69;

fn hex(value: &[u8]) -> String {
    value.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn address(value: &[u8; 20]) -> String {
    bech32::encode::<bech32::Bech32>(bech32::Hrp::parse("z").unwrap(), value).unwrap()
}

fn wire(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

pub(crate) fn momentum_at(
    previous: MomentumId,
    headers: &[AccountHeader],
    timestamp: u64,
) -> Value {
    let height = previous.height + 1;
    let mut content = Vec::new();
    for header in headers {
        content.extend(header.address);
        content.extend(header.height.to_be_bytes());
        content.extend(header.hash);
    }
    let mut preimage = Vec::new();
    preimage.extend(1u64.to_be_bytes());
    preimage.extend(CHAIN.to_be_bytes());
    preimage.extend(previous.hash);
    preimage.extend(height.to_be_bytes());
    preimage.extend(timestamp.to_be_bytes());
    preimage.extend(Sha3_256::digest([]));
    preimage.extend(Sha3_256::digest(content));
    preimage.extend([0; 32]);
    let content: Vec<_> = headers.iter().map(|header| json!({
        "address": address(&header.address), "height": header.height, "hash": hex(&header.hash),
    })).collect();
    json!({"version":1,"chainIdentifier":CHAIN,"hash":hex(&Sha3_256::digest(preimage)),
        "height":height,"previousHash":hex(&previous.hash),"timestamp":timestamp,"data":"","content":content,
        "changesHash":hex(&[0;32]),"publicKey":STANDARD.encode([0;32]),"signature":STANDARD.encode([0;64])})
}

pub(crate) fn id(momentum: &Value) -> MomentumId {
    MomentumId {
        height: momentum["height"].as_u64().unwrap(),
        hash: fixed_hex(&momentum["hash"]),
    }
}

pub(crate) fn selected_view(momentums: &[Value]) -> View {
    let first = &momentums[0];
    let anchor = MomentumId {
        hash: fixed_hex(&first["previousHash"]),
        height: first["height"].as_u64().unwrap() - 1,
    };
    let tip = momentums.last().unwrap();
    let reply = |request_id: u64, result: &Value| {
        wire(&json!({"jsonrpc":"2.0","id":request_id,"result":result}))
    };
    fixture_hash_window(
        Selection {
            source_id: [1; 32],
            chain_id: CHAIN,
            anchor,
            first_request_id: 1,
        },
        &Transcript {
            frontier_before: reply(1, tip),
            momentums: Some(reply(2, &json!({"list":momentums,"count":tip["height"]}))),
            frontier_after: reply(3, tip),
        },
    )
    .unwrap()
}
