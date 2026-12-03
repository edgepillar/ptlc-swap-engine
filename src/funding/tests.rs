use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};

use super::*;
use crate::{rpc, tests::{fixture, fixed_hex, fixtures, momentum::{id, momentum_at, selected_view}}};

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn wire(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn header(value: &Value) -> AccountHeader {
    AccountHeader {
        address: rpc::as_bech32(text(&value["address"]), "z").unwrap(),
        height: value["height"].as_u64().unwrap(),
        hash: fixed_hex(&value["hash"]),
    }
}

fn window_anchor(send: &Value) -> MomentumId {
    id(&send["momentumAcknowledged"])
}

fn disclosure_budget() -> DisclosureBudget {
    DisclosureBudget {
        short_confirmation_seconds: 100,
        short_execution_observation_seconds: 850,
        long_confirmation_seconds: 150,
    }
}

struct Inputs {
    data: Value,
    funding: Opening,
    assets: AssetOpening,
    terms: PreparedTerms,
}

fn inputs() -> Inputs {
    let data = fixture(include_bytes!("../../fixtures/nom_funding_v1.json"),
        "0d1029f0dacf255373dc795c2a5d5960e429194345c413f5857114325bb23653");
    let funding = Opening {
        context_root: [0x42; 32],
        short: Deposit { funder: header(&data["short"]).address, expires_at: 1000 },
        long: Deposit { funder: header(&data["long"]).address, expires_at: 2000 },
        minimum_gap_seconds: 600,
    };
    let asset = |amount, token| {
        let mut word = [0; 32];
        word[31] = amount;
        Asset { token: [token; 10], amount: word }
    };
    let assets = AssetOpening { context_digest: funding.context_digest(), short: asset(200, 2), long: asset(100, 1) };
    assert_eq!(hex(&assets.context_digest), "b5a736a4e66edc7b4c04864af84b49fe999c9fd4a4d98828bba31fe8cbe83a70");
    // The account-authorized Create vectors predate the recovery pre-signatures.
    // The entries selected here are only used for funding observation.
    let mut terms = fixtures().terms;
    terms.short.entry_id = header(&data["short"]).hash;
    terms.long.entry_id = header(&data["long"]).hash;
    terms.short.recipient = [0x11; 20];
    terms.short.recipient[0] = 0;
    terms.long.recipient = [0x22; 20];
    terms.long.recipient[0] = 0;
    terms.agreement_digest = assets.agreement_digest();
    Inputs { data, funding, assets, terms: PreparedTerms::new(&terms).unwrap() }
}

#[test]
fn disclosure_timing_checks_both_strict_confirmation_deadlines() {
    let test = inputs();
    let assess = |reference_time| test.funding.disclosure_timing(
        &test.terms, &test.assets, reference_time, disclosure_budget(),
    ).unwrap();
    let before = assess(899);
    assert_eq!(before.short, ConfirmationWindow { bound: 999, expires_at: 1000 });
    assert_eq!(before.long, ConfirmationWindow { bound: 1999, expires_at: 2000 });
    assert!(before.short.fits() && before.long.fits());
    let at = assess(900);
    assert_eq!((at.short.bound, at.long.bound), (1000, 2000));
    assert!(!at.short.fits() && !at.long.fits());
}

#[test]
fn disclosure_timing_accounts_for_observation_after_short_confirmation() {
    let test = inputs();
    let budget = DisclosureBudget { short_execution_observation_seconds: 852, ..disclosure_budget() };
    let timing = test.funding.disclosure_timing(&test.terms, &test.assets, 899, budget).unwrap();
    assert!(timing.short.fits());
    assert_eq!(timing.long.bound, 2001);
    assert!(!timing.long.fits());
}

#[test]
fn disclosure_timing_refuses_unbound_terms_zero_delays_and_overflow() {
    let mut test = inputs();
    let budget = disclosure_budget();
    let no_observation_budget = DisclosureBudget { short_execution_observation_seconds: 0, ..budget };
    assert_eq!(test.funding.disclosure_timing(&test.terms, &test.assets, 899, no_observation_budget),
        Err(TimingError::Policy));
    assert_eq!(test.funding.disclosure_timing(&test.terms, &test.assets, u64::MAX - 100, budget),
        Err(TimingError::Overflow));
    test.funding.long.expires_at += 1;
    assert_eq!(test.funding.disclosure_timing(&test.terms, &test.assets, 899, budget), Err(TimingError::Agreement));
}

fn receive_for(template: &Value, send: &Value, confirming: MomentumId) -> Value {
    let mut receive = template.clone();
    receive["fromBlockHash"] = send["hash"].clone();
    receive["momentumAcknowledged"] = json!({"height": confirming.height, "hash": hex(&confirming.hash)});
    let raw = RpcBlock::parse(&wire(&receive)).unwrap();
    let data = raw.data().unwrap();
    receive["hash"] = Value::from(hex(&raw.fields(&data, &[]).unwrap().computed_hash()));
    receive
}

#[test]
fn verifies_both_signed_create_vectors_and_the_pinned_receive() {
    let test = inputs();
    for (role, leg, deposit, asset) in [("short", &test.terms.short, test.funding.short, test.assets.short),
        ("long", &test.terms.long, test.funding.long, test.assets.long)]
    {
        let send = &test.data[role];
        assert_eq!(verify_send(&wire(send), 69, leg, deposit, asset).unwrap(), (header(send), window_anchor(send)));
    }
    let receive = &test.data["source_receive"];
    let source_send_hash = fixed_hex(&receive["fromBlockHash"]);
    assert_eq!(verify_receive(&wire(receive), 69, source_send_hash).unwrap(), (header(receive), window_anchor(receive)));
}

#[test]
fn refuses_changed_create_arguments_and_unverified_authorization() {
    let mut test = inputs();
    let send = &test.data["short"];
    let check = |raw: &Value, leg: &crate::Leg, deposit| verify_send(&wire(raw), 69, leg, deposit, test.assets.short);
    let mut changed = send.clone();
    let mut data = STANDARD.decode(text(&send["data"])).unwrap();
    data.push(0);
    changed["data"] = Value::from(STANDARD.encode(data));
    assert!(matches!(check(&changed, &test.terms.short, test.funding.short), Err(Error::CreateArguments)));
    assert!(matches!(check(send, &test.terms.short, Deposit { expires_at: 1001, ..test.funding.short }),
        Err(Error::CreateArguments)));
    let mut changed = send.clone();
    changed["signature"] = Value::from(STANDARD.encode([0; 64]));
    assert!(matches!(check(&changed, &test.terms.short, test.funding.short), Err(Error::Send(SendError::Signature))));
    test.terms.short.entry_id[0] ^= 1;
    assert!(matches!(check(send, &test.terms.short, test.funding.short), Err(Error::Send(SendError::Hash))));
}

#[test]
fn distinguishes_send_and_receive_membership_in_the_selected_branch() {
    let test = inputs();
    let send = &test.data["short"];
    let anchor = window_anchor(send);
    let first = momentum_at(anchor, &[header(send)], 999);
    let receive = receive_for(&test.data["source_receive"], send, id(&first));
    let included = momentum_at(id(&first), &[header(&receive)], 1000);
    let absent = momentum_at(id(&first), &[], 1000);
    let check = |window: &[Value], receipt: Option<&Value>| {
        let receipt = receipt.map(wire);
        observed_funding(&test.terms, &selected_view(window), Leg::Short, &test.funding, &test.assets,
            &wire(send), receipt.as_deref())
    };
    assert_eq!(check(&[momentum_at(anchor, &[], 999)], Some(&receive)).unwrap(), Observation::SendOutsideView(header(send)));
    assert_eq!(check(std::slice::from_ref(&first), None).unwrap(), Observation::AwaitingReceive { send_included_at: id(&first) });
    assert_eq!(check(&[first.clone(), absent], Some(&receive)).unwrap(),
        Observation::ReceiveOutsideView { send_included_at: id(&first), receive: header(&receive) });
    assert_eq!(check(&[first.clone(), included.clone()], Some(&receive)).unwrap(),
        Observation::AcceptedInView { send_included_at: id(&first), receive: header(&receive), receive_included_at: id(&included) });
    let wrong_anchor = MomentumId { hash: [1; 32], ..anchor };
    assert!(matches!(check(&[momentum_at(wrong_anchor, &[header(send)], 999)], None), Err(Error::Confirmation)));
}

#[test]
fn rejects_expiry_at_confirmation_and_mislinked_or_failed_receives() {
    let test = inputs();
    let send = &test.data["short"];
    let first = momentum_at(window_anchor(send), &[header(send)], 1000);
    let receive = receive_for(&test.data["source_receive"], send, id(&first));
    let included = momentum_at(id(&first), &[header(&receive)], 1001);
    let view = selected_view(&[first.clone(), included]);
    let check = |receipt: &Value| observed_funding(&test.terms, &view, Leg::Short, &test.funding, &test.assets,
        &wire(send), Some(&wire(receipt)));
    assert!(matches!(check(&receive), Err(Error::ExpiredAtConfirmation)));
    let wrong = receive_for(&receive, send, window_anchor(send));
    assert!(matches!(check(&wrong), Ok(Observation::ReceiveOutsideView { .. })));
    let included_wrong = momentum_at(id(&first), &[header(&wrong)], 1001);
    assert!(matches!(observed_funding(&test.terms, &selected_view(&[first, included_wrong]), Leg::Short,
        &test.funding, &test.assets, &wire(send), Some(&wire(&wrong))), Err(Error::Confirmation)));
    let mut failed = receive.clone();
    failed["data"] = Value::from(STANDARD.encode(2u64.to_be_bytes()));
    assert!(matches!(check(&failed), Err(Error::ExecutionStatus)));
    let mut signed = receive.clone();
    signed["publicKey"] = test.data["short"]["publicKey"].clone();
    assert!(matches!(check(&signed), Err(Error::Authorization)));
}

#[test]
fn refuses_an_unbound_opening_or_a_smaller_than_selected_expiry_gap() {
    let mut test = inputs();
    let send = &test.data["short"];
    let view = selected_view(&[momentum_at(window_anchor(send), &[header(send)], 999)]);
    test.funding.short.expires_at = 1001;
    assert!(matches!(observed_funding(&test.terms, &view, Leg::Short, &test.funding, &test.assets,
        &wire(send), None), Err(Error::Terms)));
    test.funding.minimum_gap_seconds = 1000;
    test.assets.context_digest = test.funding.context_digest();
    test.terms.agreement_digest = test.assets.agreement_digest();
    assert!(matches!(observed_funding(&test.terms, &view, Leg::Short, &test.funding, &test.assets,
        &wire(send), None), Err(Error::Terms)));
}
