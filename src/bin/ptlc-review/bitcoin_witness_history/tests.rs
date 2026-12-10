use super::*;

#[test]
fn witness_trace_keeps_exact_binding_and_earliest_verified_capture() {
    let input = || Input {
        claim_template_sha256: Hex([1; 32]),
        alice_pre_signature_sha256: Hex([2; 32]),
        adaptor_point: Hex([3; 33]),
    };
    let mut trace = Trace::new(input());
    let binding = trace.binding;
    let unrelated = CompletionBinding {
        adaptor_point: [4; 33],
        ..binding
    };
    let observed = NomWitness {
        chain_id: 9,
        entry_id: [5; 32],
        create_sha256: [6; 32],
        unlock_hash: [7; 32],
        capture_sha256: [8; 32],
    };
    let retained = Evidence {
        binding,
        bitcoin: None,
        nom: Some(observed),
    };
    let competing = Evidence {
        binding: unrelated,
        bitcoin: None,
        nom: Some(observed),
    };
    let missing = Evidence {
        binding,
        bitcoin: None,
        nom: None,
    };

    trace.record(0, [9; 32], Some(&competing));
    assert_eq!(trace.report()["status"], "selected_binding_not_established");
    trace.record(1, [10; 32], Some(&missing));
    assert_eq!(trace.report()["status"], "witness_not_established");
    trace.record(2, [11; 32], Some(&retained));
    let head = trace.report();
    assert_eq!(
        head["nom"]["head_verified_input"],
        head["nom"]["first_verified_input"]
    );
    assert_eq!(head["nom"]["first_verified_input"]["proof_index"], 2);
    assert_eq!(
        head["nom"]["first_verified_input"]["proof_receipt_digest"],
        hex(&[11; 32])
    );
    assert_eq!(
        head["nom"]["first_verified_input"]["capture"]["unlock_hash"],
        hex(&observed.unlock_hash)
    );
    trace.record(3, [12; 32], Some(&missing));
    trace.record(4, [13; 32], Some(&competing));
    let replayed = trace.report();
    assert_eq!(replayed["matching_proofs"], 3);
    assert_eq!(replayed["nom"]["verified_input_count"], 1);
    assert_eq!(
        replayed["nom"]["first_verified_input"],
        head["nom"]["first_verified_input"]
    );
    assert_eq!(replayed["nom"]["head_verified_input"], Value::Null);
    assert_eq!(replayed["bitcoin"]["first_verified_input"], Value::Null);
    assert_eq!(replayed["status"], "witness_verified_in_replayed_inputs");
    assert_eq!(replayed["public_dissemination"], "not_established");
    assert_eq!(replayed["public_disclosure_time"], "not_established");
    assert_eq!(replayed["action_permission"], "none");
}
