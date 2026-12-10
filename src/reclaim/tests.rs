use serde_json::{Value, json};

use super::*;
use crate::{
    rpc,
    tests::{fixed_hex, fixture},
    view::fixture_model_window,
};

fn vector() -> Value {
    fixture(
        include_bytes!("../../fixtures/nom_reclaim_v1.json"),
        "09f931fff72cb7fe0c119936fa70f7cc9e9569be78065e899c02a9f66813cadd",
    )
}

fn wire(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn header(value: &Value) -> AccountHeader {
    AccountHeader {
        address: rpc::as_bech32(value["address"].as_str().unwrap(), "z").unwrap(),
        height: value["height"].as_u64().unwrap(),
        hash: fixed_hex(&value["hash"]),
    }
}

fn rehash(
    value: &mut Value,
    ack: MomentumId,
    predecessors: (u64, Hash),
    children: &[Hash],
) -> AccountHeader {
    value["momentumAcknowledged"] = json!({"height": ack.height, "hash": hex(&ack.hash)});
    value["height"] = Value::from(predecessors.0 + 1);
    value["previousHash"] = Value::from(hex(&predecessors.1));
    let rpc = RpcBlock::parse(&wire(value)).unwrap();
    let data = rpc.data().unwrap();
    value["hash"] = Value::from(hex(&rpc.fields(&data, children).unwrap().computed_hash()));
    header(value)
}

struct Scenario {
    anchor: MomentumId,
    view_rows: [(MomentumId, u64, Vec<AccountHeader>); 3],
    send: RetainedSend,
    creation_header: AccountHeader,
    deposit: funding::Deposit,
    asset: payout::Asset,
    parent: Value,
}

fn scenario(at: u64, success: bool) -> Scenario {
    let data = vector();
    let anchor = MomentumId {
        height: 100,
        hash: [10; 32],
    };
    let m1 = MomentumId {
        height: 101,
        hash: [11; 32],
    };
    let m2 = MomentumId {
        height: 102,
        hash: [12; 32],
    };
    let m3 = MomentumId {
        height: 103,
        hash: [13; 32],
    };
    let mut create_receive = data["create_receive"].clone();
    let creation_header = rehash(&mut create_receive, anchor, (0, [0; 32]), &[]);
    let mut original = data["send"].clone();
    let reclaim = rehash(&mut original, m1, (21, [21; 32]), &[]);
    // The source VM uses unsigned account candidates. Only the execution
    // checks below use this modeled send. The public path verifies the signature.
    let send = RetainedSend {
        header: reclaim,
        acknowledged: m1,
        amount: [0; 32],
        previous_hash: None,
    };
    let mut parent = if success {
        data["refund"].clone()
    } else {
        data["early_failure"].clone()
    };
    parent["fromBlockHash"] = Value::from(hex(&reclaim.hash));
    let tail = (creation_header.height, creation_header.hash);
    let parent_header = if success {
        let child = rehash(&mut parent["descendantBlocks"][0], m2, tail, &[]);
        rehash(&mut parent, m2, (child.height, child.hash), &[child.hash])
    } else {
        rehash(&mut parent, m2, tail, &[])
    };
    let deposit = funding::Deposit {
        funder: fixed_hex(&data["creator"]),
        expires_at: data["expires_at"].as_u64().unwrap(),
    };
    let mut amount = [0; 32];
    amount[31] = 200;
    let asset = payout::Asset {
        token: fixed_hex(&data["token"]),
        amount,
    };
    Scenario {
        anchor,
        view_rows: [
            (m1, 990, vec![creation_header]),
            (m2, at, vec![reclaim]),
            (m3, at + 1, vec![parent_header]),
        ],
        send,
        creation_header,
        deposit,
        asset,
        parent,
    }
}

impl Scenario {
    fn observe(&self) -> Result<Progress, Error> {
        let view = fixture_model_window(69, self.anchor, &self.view_rows);
        observe_verified_send(
            &view,
            &self.send,
            ConfirmedCreation {
                receive: self.creation_header,
                included_at: self.view_rows[0].0,
            },
            self.deposit,
            self.asset,
            Some(&wire(&self.parent)),
            None,
        )
    }
}

#[test]
fn accepts_the_exact_funder_refund_at_expiry_and_distinguishes_displaced_evidence() {
    let mut test = scenario(1000, true);
    let expected = payout::ConfirmedPayout {
        parent: header(&test.parent),
        child: header(&test.parent["descendantBlocks"][0]),
        included_at: test.view_rows[2].0,
    };
    assert_eq!(
        test.observe().unwrap(),
        Progress::InView {
            send_included_at: test.view_rows[1].0,
            refund: payout::Observation::PayoutInView(expected)
        }
    );
    test.view_rows[2].2.clear();
    assert!(matches!(
        test.observe(),
        Ok(Progress::InView {
            refund: payout::Observation::OutsideView(payout::Component::ContractReceive),
            ..
        })
    ));
    test.view_rows[1].2.clear();
    assert_eq!(
        test.observe().unwrap(),
        Progress::SendOutsideView(test.send.header)
    );
}

#[test]
fn rejects_a_success_claim_before_expiry_but_preserves_the_method_error() {
    assert!(matches!(
        scenario(999, true).observe(),
        Err(Error::ReclaimNotDue)
    ));
    assert!(matches!(
        scenario(999, false).observe(),
        Ok(Progress::InView {
            refund: payout::Observation::MethodErrorInView { .. },
            ..
        })
    ));
}

#[test]
fn refuses_a_wrong_funder_or_creation_predecessor() {
    let mut test = scenario(1000, true);
    test.deposit.funder[1] ^= 1;
    assert!(matches!(
        test.observe(),
        Err(Error::Payout(payout::Error::Payout))
    ));
    let mut wrong = scenario(1000, true);
    wrong.creation_header.hash[0] ^= 1;
    assert!(matches!(wrong.observe(), Err(Error::ContractOrder)));
}

#[test]
fn refuses_an_unsigned_reclaim_and_args_for_a_different_entry() {
    let data = vector();
    let raw = wire(&data["send"]);
    let send = Send {
        block_json: &raw,
        capture_digest: Sha256::digest(&raw).into(),
        block_hash: fixed_hex(&data["send"]["hash"]),
    };
    let funder = fixed_hex(&data["creator"]);
    let entry = fixed_hex(&data["entry_id"]);
    assert!(matches!(
        verify_send(&send, 69, funder, entry),
        Err(Error::Authorization)
    ));
    assert!(matches!(
        verify_send(&send, 69, funder, [7; 32]),
        Err(Error::Arguments)
    ));
    let other = Send {
        capture_digest: [8; 32],
        ..send
    };
    assert!(matches!(
        verify_send(&other, 69, funder, entry),
        Err(Error::CaptureDigest)
    ));
}
