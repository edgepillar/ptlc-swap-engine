use std::{env, fs};

use serde_json::Value;
use sha2::{Digest, Sha256};

use super::*;
use crate::{
    funding::Deposit,
    payout::Asset,
    rpc::RpcBlock,
    tests::{fixed_hex, fixture},
};

fn header(data: &Value) -> AccountHeader {
    AccountHeader {
        address: crate::rpc::as_bech32(data["address"].as_str().unwrap(), "z").unwrap(),
        height: data["height"].as_u64().unwrap(),
        hash: fixed_hex(&data["hash"]),
    }
}

fn point(data: &Value) -> MomentumId {
    MomentumId {
        height: data["momentumHeight"].as_u64().unwrap(),
        hash: fixed_hex(&data["momentumHash"]),
    }
}

fn capture(bytes: &[u8]) -> Capture<'_> {
    Capture {
        bytes,
        expected_sha256: Sha256::digest(bytes).into(),
    }
}

#[test]
#[ignore = "requires custody of the pinned synthetic devnet account capture"]
fn point_lock_credit_links_signed_account_blocks_across_modeled_archive_prefixes() {
    let path = env::var_os("PTLC_PUBLIC_ACCOUNT_FIXTURE").expect("pinned synthetic devnet fixture");
    let raw = fs::read(path).unwrap();
    assert_eq!(raw.len(), 115564);
    let data = fixture(
        &raw,
        "34ecd936d81475acf7c19508ff24f77c944b3984983bfbc3fd73b2474d88aad9",
    );
    let rows = data["result"]["list"].as_array().unwrap();
    let create = &rows[3]["pairedAccountBlock"];
    let parent = &rows[5];
    let unlock = &parent["pairedAccountBlock"];
    let child = &parent["descendantBlocks"][0];
    let recipient = rows
        .iter()
        .find(|row| row["hash"] == child["hash"])
        .unwrap()
        .get("pairedAccountBlock")
        .unwrap();
    let [create_raw, unlock_raw, parent_raw, recipient_raw] =
        [create, unlock, parent, recipient].map(|value| serde_json::to_vec(value).unwrap());
    let wire = RpcBlock::parse(&create_raw).unwrap();
    let data = wire.data().unwrap();
    let fields = wire.fields(&data, &[]).unwrap();
    let expires_at = u64::from_be_bytes(data[28..36].try_into().unwrap());
    let terms = Terms {
        chain_id: fields.chain_id,
        entry_id: header(create).hash,
        recipient: data[112..132].try_into().unwrap(),
        deposit: Deposit {
            funder: fields.sender,
            expires_at,
        },
        asset: Asset {
            token: fields.token,
            amount: fields.amount,
        },
    };
    let selected = || Evidence {
        point: data[164..197].try_into().unwrap(),
        unlock_hash: header(unlock).hash,
        create: capture(&create_raw),
        unlock: capture(&unlock_raw),
        contract_receive: capture(&parent_raw),
        recipient_receive: capture(&recipient_raw),
    };

    let anchor = point(&create["confirmationDetail"]);
    let unlocked = point(&unlock["confirmationDetail"]);
    let paid = point(&parent["confirmationDetail"]);
    let credited = point(&recipient["confirmationDetail"]);
    assert_eq!(
        (anchor.height, unlocked.height, paid.height, credited.height),
        (30, 32, 33, 35)
    );
    let earlier = MomentumId {
        height: 34,
        hash: [0x34; 32],
    };
    let mut modeled = [
        (
            MomentumId {
                height: 31,
                hash: [0x31; 32],
            },
            expires_at - 2,
            vec![],
        ),
        (unlocked, expires_at - 1, vec![header(unlock)]),
        (paid, expires_at, vec![header(parent), header(child)]),
        (earlier, expires_at + 1, vec![]),
        (credited, expires_at + 2, vec![header(recipient)]),
    ];
    let archive = view::fixture_model_archive(terms.chain_id, anchor, &modeled);
    let checked = review_credit(&archive, earlier, credited, terms, selected()).unwrap();
    assert_eq!(checked.create_placement, AccountMembership::Unobserved);
    assert_eq!(checked.unlock_included_at, unlocked);
    assert_eq!(checked.unlock.method, unlock::Method::Unlock);
    assert_eq!(checked.payout.child, header(child));
    assert_eq!(checked.recipient_included_at, credited);
    assert!(matches!(
        review_credit(&archive, unlocked, credited, terms, selected()),
        Err(Error::CreditTransition)
    ));
    let wrong_prefix = MomentumId {
        hash: [0x99; 32],
        ..earlier
    };
    assert!(matches!(
        review_credit(&archive, wrong_prefix, credited, terms, selected()),
        Err(Error::Archive(_))
    ));
    let mut wrong = selected();
    wrong.recipient_receive.expected_sha256 = [0; 32];
    assert!(matches!(
        review_credit(&archive, earlier, credited, terms, wrong),
        Err(Error::Capture)
    ));
    let mut wrong = selected();
    wrong.unlock_hash[0] ^= 1;
    assert!(matches!(
        review_credit(&archive, earlier, credited, terms, wrong),
        Err(Error::Unlock(_))
    ));

    modeled[1].1 = expires_at;
    for (offset, row) in modeled[2..].iter_mut().enumerate() {
        row.1 = expires_at + offset as u64 + 1;
    }
    let expired = view::fixture_model_archive(terms.chain_id, anchor, &modeled);
    assert!(matches!(
        review_credit(&expired, earlier, credited, terms, selected()),
        Err(Error::Expiry)
    ));
}
