use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};

use super::*;
use crate::{
    PreparedTerms, Status, rpc,
    tests::{
        SHORT_RPC, directory, fixed_hex, fixture, fixtures,
        momentum::{id, momentum_at, selected_view},
        rpc_observation,
    },
};

const CHAIN: u64 = 69;

fn vector() -> Value {
    fixture(
        include_bytes!("../../fixtures/nom_payout_v1.json"),
        "8eecc86f304a458f24ddd99689efee715b2cf854424dcb057fc0d08fc8e0ecf9",
    )
}

fn wire(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn hex(value: &[u8]) -> String {
    value.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn address(value: &[u8; 20]) -> String {
    bech32::encode::<bech32::Bech32>(bech32::Hrp::parse("z").unwrap(), value).unwrap()
}

fn financial_terms() -> Opening {
    let mut amount = [0; 32];
    amount[31] = 200;
    let asset = Asset {
        amount,
        token: [2; 10],
    };
    Opening {
        context_digest: [9; 32],
        short: asset,
        long: asset,
    }
}

fn head(value: &Value) -> AccountHeader {
    AccountHeader {
        address: rpc::as_bech32(text(&value["address"]), "z").unwrap(),
        height: value["height"].as_u64().unwrap(),
        hash: fixed_hex(&value["hash"]),
    }
}

fn acknowledged(value: &Value) -> MomentumId {
    let point = &value["momentumAcknowledged"];
    MomentumId {
        height: point["height"].as_u64().unwrap(),
        hash: fixed_hex(&point["hash"]),
    }
}

#[test]
fn verifies_the_source_parent_and_its_exact_child_economics() {
    let data = vector();
    let parent = &data["contract_receive"];
    let payout = &parent["descendantBlocks"][0];
    let recipient = rpc::as_bech32(text(&payout["toAddress"]), "z").unwrap();
    let ack = acknowledged(parent);
    let unlock_hash = fixed_hex(&parent["fromBlockHash"]);
    let checked = verify_parent(
        &wire(parent),
        CHAIN,
        unlock_hash,
        recipient,
        financial_terms().short,
    )
    .unwrap();
    assert_eq!(checked.header, head(parent));
    assert_eq!(checked.execution_context, ack);
    assert_eq!(checked.child.map(|child| child.header), Some(head(payout)));

    let mut wrong = parent.clone();
    wrong["descendantBlocks"][0]["amount"] = Value::from("201");
    assert!(matches!(
        verify_parent(
            &wire(&wrong),
            CHAIN,
            unlock_hash,
            recipient,
            financial_terms().short
        ),
        Err(Error::Payout)
    ));
    let mut wrong = parent.clone();
    wrong["descendantBlocks"][0]["nonce"] = Value::from("0000000000000001");
    assert!(matches!(
        verify_parent(
            &wire(&wrong),
            CHAIN,
            unlock_hash,
            recipient,
            financial_terms().short
        ),
        Err(Error::Hash)
    ));
    assert!(matches!(
        verify_parent(
            &wire(parent),
            CHAIN,
            [3; 32],
            recipient,
            financial_terms().short
        ),
        Err(Error::Link)
    ));
}

#[test]
fn checks_a_signed_user_receipt_and_rejects_it_for_a_different_recipient() {
    let data = vector();
    let receipt = &data["authorized_relocated_receipt"];
    let payout = &data["contract_receive"]["descendantBlocks"][0];
    let reported_account = head(receipt).address;
    let actual_payee = rpc::as_bech32(text(&payout["toAddress"]), "z").unwrap();
    assert_ne!(reported_account, actual_payee);
    assert_eq!(
        verify_recipient(&wire(receipt), CHAIN, reported_account, head(payout)).unwrap(),
        (head(receipt), acknowledged(receipt))
    );
    assert!(matches!(
        verify_recipient(&wire(receipt), CHAIN, actual_payee, head(payout)),
        Err(Error::Link)
    ));
    let mut tampered = receipt.clone();
    tampered["signature"] = Value::from(STANDARD.encode([0; 64]));
    assert!(matches!(
        verify_recipient(&wire(&tampered), CHAIN, reported_account, head(payout)),
        Err(Error::Authorization)
    ));
}

fn rehash(block: &mut Value, descendants: &[Hash]) {
    let raw = RpcBlock::parse(&wire(block)).unwrap();
    let data = raw.data().unwrap();
    let fields = raw.fields(&data, descendants).unwrap();
    block["hash"] = Value::from(hex(&fields.computed_hash()));
}

fn momentum(previous: MomentumId, headers: &[AccountHeader]) -> Value {
    momentum_at(previous, headers, 901 + previous.height)
}

fn synthetic_parent(unlock: AccountHeader, confirmed: MomentumId, recipient: [u8; 20]) -> Value {
    let mut parent = vector()["contract_receive"].clone();
    let ack = json!({"height":confirmed.height,"hash":hex(&confirmed.hash)});
    parent["momentumAcknowledged"] = ack.clone();
    parent["fromBlockHash"] = Value::from(hex(&unlock.hash));
    let child = &mut parent["descendantBlocks"][0];
    child["momentumAcknowledged"] = ack;
    child["toAddress"] = Value::from(address(&recipient));
    rehash(child, &[]);
    let child_hash = head(child).hash;
    parent["previousHash"] = Value::from(hex(&child_hash));
    rehash(&mut parent, &[child_hash]);
    parent
}

#[test]
fn delayed_signed_receive_for_another_account_never_confirms_the_payout_credit() {
    let data = vector();
    let parent = &data["contract_receive"];
    let child = &parent["descendantBlocks"][0];
    let receipt = &data["authorized_relocated_receipt"];
    let (parent_bytes, receipt_bytes) = (wire(parent), wire(receipt));
    let payout_recipient = rpc::as_bech32(text(&child["toAddress"]), "z").unwrap();
    let recipient_header = head(receipt);
    assert_ne!(recipient_header.address, payout_recipient);
    assert_eq!(
        verify_recipient(&receipt_bytes, CHAIN, recipient_header.address, head(child))
            .unwrap()
            .0,
        recipient_header
    );

    let execution = acknowledged(parent);
    let anchor = MomentumId {
        height: execution.height - 1,
        hash: [80; 32],
    };
    let paid = MomentumId {
        height: execution.height + 1,
        hash: [81; 32],
    };
    let wait = MomentumId {
        height: paid.height + 1,
        hash: [82; 32],
    };
    let received = MomentumId {
        height: wait.height + 1,
        hash: [83; 32],
    };
    let rows = [
        (execution, 900, Vec::new()),
        (paid, 910, vec![head(parent), head(child)]),
        (wait, 920, Vec::new()),
        (received, 930, vec![recipient_header]),
    ];
    let previous = view::fixture_model_window(CHAIN, anchor, &rows[..2]);
    let later = view::fixture_model_window(CHAIN, anchor, &rows);
    assert_eq!(later.membership(&recipient_header).unwrap(), Some(received));

    let send_hash = fixed_hex(&parent["fromBlockHash"]);
    let expected = ConfirmedPayout {
        parent: head(parent),
        child: head(child),
        included_at: paid,
    };
    for view in [&previous, &later] {
        let check = |signed_receive: Option<&[u8]>| {
            checked_transfer(
                view,
                send_hash,
                execution,
                payout_recipient,
                financial_terms().short,
                Some(&parent_bytes),
                signed_receive,
            )
        };
        let observed = check(None).unwrap().outcome;
        assert_eq!(observed, Observation::PayoutInView(expected));
        assert_eq!(
            observed.credit_evidence(),
            Some(CreditEvidence::ReceiveNotSupplied)
        );
        assert!(matches!(
            check(Some(receipt_bytes.as_slice())),
            Err(Error::Link)
        ));
    }
}

#[test]
fn ties_the_selected_unlock_to_a_payout_through_parent_membership() {
    let mut fixture = fixtures();
    let opening = financial_terms();
    fixture.terms.agreement_digest = opening.agreement_digest();
    let terms = PreparedTerms::new(&fixture.terms).unwrap();
    let mut journal = RecoveryJournal::create(&directory(), &terms).unwrap();
    journal
        .recover_from_rpc(rpc_observation(SHORT_RPC, fixture.short.block_hash))
        .unwrap();
    let unlock = view::retained_send(&journal, Leg::Short).unwrap();
    let unrelated_anchor = MomentumId {
        hash: [7; 32],
        ..unlock.acknowledged
    };
    let unrelated = selected_view(&[momentum(unrelated_anchor, &[unlock.header])]);
    assert!(matches!(
        observed_payout(&journal, &unrelated, Leg::Short, &opening, None, None),
        Err(Error::Confirmation)
    ));
    let first = momentum(unlock.acknowledged, &[unlock.header]);
    let parent = synthetic_parent(unlock.header, id(&first), fixture.terms.short.recipient);
    let included = momentum(id(&first), &[head(&parent)]);
    let displaced = momentum(id(&first), &[]);
    let current = selected_view(&[first.clone(), included.clone()]);
    let later = selected_view(&[first, displaced]);
    let body = wire(&parent);
    assert_eq!(
        observed_payout(&journal, &current, Leg::Short, &opening, Some(&body), None).unwrap(),
        Observation::PayoutInView(ConfirmedPayout {
            parent: head(&parent),
            child: head(&parent["descendantBlocks"][0]),
            included_at: id(&included)
        })
    );
    assert_eq!(
        observed_payout(&journal, &later, Leg::Short, &opening, Some(&body), None).unwrap(),
        Observation::OutsideView(Component::ContractReceive)
    );
    assert_eq!(
        journal.retained_completion().unwrap(),
        Some(fixture.completion)
    );
}

#[test]
fn refuses_a_child_at_a_different_confirmation_and_terms_substitution() {
    let mut fixture = fixtures();
    let mut opening = financial_terms();
    fixture.terms.agreement_digest = opening.agreement_digest();
    let terms = PreparedTerms::new(&fixture.terms).unwrap();
    let mut journal = RecoveryJournal::create(&directory(), &terms).unwrap();
    journal
        .recover_from_rpc(rpc_observation(SHORT_RPC, fixture.short.block_hash))
        .unwrap();
    let unlock = view::retained_send(&journal, Leg::Short).unwrap();
    let first = momentum(unlock.acknowledged, &[unlock.header]);
    let parent = synthetic_parent(unlock.header, id(&first), fixture.terms.short.recipient);
    let second = momentum(id(&first), &[head(&parent)]);
    let third = momentum(id(&second), &[head(&parent["descendantBlocks"][0])]);
    let view = selected_view(&[first, second, third]);
    let raw = wire(&parent);
    assert!(matches!(
        observed_payout(&journal, &view, Leg::Short, &opening, Some(&raw), None),
        Err(Error::Confirmation)
    ));
    opening.short.amount[31] ^= 1;
    assert!(matches!(
        observed_payout(&journal, &view, Leg::Short, &opening, Some(&raw), None),
        Err(Error::Terms)
    ));
}

#[test]
fn reports_a_confirmed_method_error_without_a_payout() {
    let mut fixture = fixtures();
    let opening = financial_terms();
    fixture.terms.agreement_digest = opening.agreement_digest();
    let terms = PreparedTerms::new(&fixture.terms).unwrap();
    let mut journal = RecoveryJournal::create(&directory(), &terms).unwrap();
    journal
        .recover_from_rpc(rpc_observation(SHORT_RPC, fixture.short.block_hash))
        .unwrap();
    let unlock = view::retained_send(&journal, Leg::Short).unwrap();
    let first = momentum(unlock.acknowledged, &[unlock.header]);
    let mut parent = synthetic_parent(unlock.header, id(&first), fixture.terms.short.recipient);
    parent["descendantBlocks"] = json!([]);
    parent["data"] = Value::from(STANDARD.encode(2u64.to_be_bytes()));
    rehash(&mut parent, &[]);
    let second = momentum(id(&first), &[head(&parent)]);
    let view = selected_view(&[first, second.clone()]);
    assert_eq!(
        observed_payout(
            &journal,
            &view,
            Leg::Short,
            &opening,
            Some(&wire(&parent)),
            None
        )
        .unwrap(),
        Observation::MethodErrorInView {
            parent: head(&parent),
            included_at: id(&second)
        }
    );
    assert_eq!(journal.status().unwrap(), Status::LongCompletionRetained);
}

#[test]
fn contract_execution_requires_the_exact_rc3_status_encoding() {
    assert_eq!(
        ContractExecution::from_data(&1u64.to_be_bytes()).unwrap(),
        ContractExecution::Success
    );
    assert_eq!(
        ContractExecution::from_data(&2u64.to_be_bytes()).unwrap(),
        ContractExecution::MethodError
    );
    for malformed in [
        &0u64.to_be_bytes()[..],
        &3u64.to_be_bytes(),
        &[2],
        &[0, 0, 0, 0, 0, 0, 0, 2, 0],
    ] {
        assert!(matches!(
            ContractExecution::from_data(malformed),
            Err(Error::ExecutionStatus)
        ));
    }
}
