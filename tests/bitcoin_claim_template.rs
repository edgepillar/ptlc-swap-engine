use bitcoin::{
    Amount, Block, OutPoint, ScriptBuf, Sequence, Transaction, Witness,
    absolute::LockTime,
    consensus::{deserialize, serialize},
    hex::FromHex,
    transaction::Version,
};
use ptlc_swap_engine::bitcoin::{
    Contract,
    claim_template::{self, Error, Terms},
    claim_witness,
    funding_proof::{self, MatchedOutput},
};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn setup() -> (MatchedOutput, Value) {
    let profile: Value =
        serde_json::from_slice(include_bytes!("../fixtures/bitcoin_v1b_funding_v1.json")).unwrap();
    let proof: Value =
        serde_json::from_slice(include_bytes!("../fixtures/bitcoin_funding_proof_v1.json"))
            .unwrap();
    let claim: Value =
        serde_json::from_slice(include_bytes!("../fixtures/bitcoin_claim_template_v1.json"))
            .unwrap();
    let contract = Contract::new(
        <[u8; 32]>::from_hex(profile["alice_xonly"].as_str().unwrap()).unwrap(),
        <[u8; 32]>::from_hex(profile["bob_xonly"].as_str().unwrap()).unwrap(),
        u32::try_from(proof["refund_locktime"].as_u64().unwrap()).unwrap(),
        profile["amount_sat"].as_u64().unwrap(),
    )
    .unwrap();
    let outpoint = OutPoint::new(
        claim["funding_txid"].as_str().unwrap().parse().unwrap(),
        u32::try_from(claim["funding_vout"].as_u64().unwrap()).unwrap(),
    );
    let transaction = Vec::from_hex(proof["transaction_hex"].as_str().unwrap()).unwrap();
    (
        funding_proof::match_output(&contract, outpoint, &transaction, None).unwrap(),
        claim,
    )
}

fn template(row: &Value) -> (Terms, Vec<u8>) {
    let terms = Terms {
        recipient_output_key: <[u8; 32]>::from_hex(row["recipient_output_key"].as_str().unwrap())
            .unwrap(),
        fee_sat: row["fee_sat"].as_u64().unwrap(),
    };
    (
        terms,
        Vec::from_hex(row["transaction_hex"].as_str().unwrap()).unwrap(),
    )
}

fn witness_capture(bytes: &[u8]) -> claim_witness::Capture<'_> {
    claim_witness::Capture {
        bytes,
        sha256: Sha256::digest(bytes).into(),
    }
}

#[test]
fn bitcoin_claim_witness_requires_the_exact_two_signature_path() {
    use claim_witness::Error as WitnessError;

    let (funding, claims) = setup();
    let (terms, bytes) = template(&claims["cases"][0]);
    let claim = claim_template::match_template(&funding, terms, &bytes).unwrap();
    let vector: Value =
        serde_json::from_slice(include_bytes!("../fixtures/bitcoin_claim_witness_v1.json"))
            .unwrap();
    let raw = Vec::from_hex(vector["transaction_hex"].as_str().unwrap()).unwrap();
    let tx: Transaction = deserialize(&raw).unwrap();
    let selected = witness_capture(&raw);
    let checked = claim_witness::review(&claim, selected, None).unwrap();
    assert_eq!(checked.txid.to_string(), vector["txid"].as_str().unwrap());
    assert_eq!(checked.wtxid.to_string(), vector["wtxid"].as_str().unwrap());
    assert_eq!(checked.inclusion, None);
    assert_eq!(
        claim_witness::review(
            &claim,
            claim_witness::Capture {
                sha256: [0; 32],
                ..selected
            },
            None
        ),
        Err(WitnessError::Digest)
    );

    let run = |candidate: &Transaction| {
        claim_witness::review(&claim, witness_capture(&serialize(candidate)), None)
    };
    let mut changed = tx.clone();
    changed.input[0].witness.clear();
    assert_eq!(run(&changed), Err(WitnessError::WitnessShape));
    let mut changed = tx.clone();
    changed.output[0].value = bitcoin::Amount::from_sat(999_101);
    assert_eq!(run(&changed), Err(WitnessError::Template));

    let stack = tx.input[0].witness.to_vec();
    let run_stack = |stack: &[Vec<u8>]| {
        let mut changed = tx.clone();
        changed.input[0].witness = Witness::from_slice(stack);
        run(&changed)
    };
    let mut changed = stack.clone();
    changed.swap(0, 1);
    assert_eq!(run_stack(&changed), Err(WitnessError::AliceSignature));
    for (index, error) in [
        (0, WitnessError::BobSignature),
        (1, WitnessError::AliceSignature),
        (2, WitnessError::ScriptPath),
        (3, WitnessError::ScriptPath),
    ] {
        let mut changed = stack.clone();
        changed[index][0] ^= 1;
        assert_eq!(run_stack(&changed), Err(error));
    }
    let mut changed = stack.clone();
    changed[0].push(1);
    assert_eq!(run_stack(&changed), Err(WitnessError::WitnessShape));
    let mut changed = stack;
    changed.push(vec![0x50]);
    assert_eq!(run_stack(&changed), Err(WitnessError::WitnessShape));
}

#[test]
fn bitcoin_claim_block_membership_requires_the_exact_witness_commitment() {
    use claim_witness::Error as WitnessError;

    let (funding, claims) = setup();
    let (terms, bytes) = template(&claims["cases"][0]);
    let claim = claim_template::match_template(&funding, terms, &bytes).unwrap();
    let vector: Value =
        serde_json::from_slice(include_bytes!("../fixtures/bitcoin_claim_witness_v1.json"))
            .unwrap();
    let raw = Vec::from_hex(vector["transaction_hex"].as_str().unwrap()).unwrap();
    let alternate = Vec::from_hex(vector["alternate_transaction_hex"].as_str().unwrap()).unwrap();
    let block = Vec::from_hex(vector["block_hex"].as_str().unwrap()).unwrap();
    let hash = vector["block_hash"].as_str().unwrap().parse().unwrap();
    let pin = claim_witness::BlockCapture {
        hash,
        capture: witness_capture(&block),
    };
    let included = claim_witness::review(&claim, witness_capture(&raw), Some(pin)).unwrap();
    assert_eq!(
        included.inclusion,
        Some(claim_witness::Inclusion {
            block: hash,
            index: 1,
            block_sha256: pin.capture.sha256,
            spent_outpoint: funding.report().outpoint,
            funding_index: None,
        })
    );
    let alternative = claim_witness::review(&claim, witness_capture(&alternate), None).unwrap();
    assert_eq!(included.txid, alternative.txid);
    assert_ne!(included.wtxid, alternative.wtxid);
    assert_eq!(
        claim_witness::review(&claim, witness_capture(&alternate), Some(pin)),
        Err(WitnessError::DifferentWitness)
    );

    let parsed: Block = deserialize(&block).unwrap();
    let run = |block: &Block| {
        claim_witness::review(
            &claim,
            witness_capture(&raw),
            Some(claim_witness::BlockCapture {
                hash: block.block_hash(),
                capture: witness_capture(&serialize(block)),
            }),
        )
    };
    let mut changed = parsed.clone();
    changed.txdata[0].input[0].witness = Witness::from_slice(&[[1; 32]]);
    assert_eq!(changed.block_hash(), pin.hash);
    assert_eq!(run(&changed), Err(WitnessError::BlockWitnessCommitment));
    let mut changed = parsed.clone();
    changed.txdata[0].output.swap(0, 1);
    assert_eq!(run(&changed), Err(WitnessError::TransactionRoot));
    changed.header.merkle_root = changed.compute_merkle_root().unwrap();
    assert_eq!(run(&changed), Err(WitnessError::BlockWitnessCommitment));
    let mut changed = parsed;
    changed.txdata.push(changed.txdata[1].clone());
    changed.header.merkle_root = changed.compute_merkle_root().unwrap();
    assert_eq!(run(&changed), Err(WitnessError::BlockTransactions));
}

#[test]
fn bitcoin_claim_template_matches_independent_tapscript_hashes() {
    let (funding, expected) = setup();
    // The fixture was assembled with Python struct and hashlib from the BIP341/BIP342 field layout.
    for row in expected["cases"].as_array().unwrap() {
        let (terms, bytes) = template(row);
        let actual = claim_template::review(&funding, terms, &bytes).unwrap();
        assert_eq!(actual.txid.to_string(), row["txid"].as_str().unwrap());
        assert_eq!(
            actual.recipient_amount_sat,
            row["recipient_amount_sat"].as_u64().unwrap()
        );
        assert_eq!(
            actual.claim_leaf,
            <[u8; 32]>::from_hex(expected["claim_leaf"].as_str().unwrap()).unwrap()
        );
        assert_eq!(
            actual.raw_template_sha256,
            <[u8; 32]>::from_hex(row["raw_template_sha256"].as_str().unwrap()).unwrap()
        );
        assert_eq!(
            actual.sighash,
            <[u8; 32]>::from_hex(row["sighash"].as_str().unwrap()).unwrap()
        );
    }
}

#[test]
fn bitcoin_claim_template_requires_the_exact_unsigned_spend_shape() {
    let (funding, expected) = setup();
    let (terms, bytes) = template(&expected["cases"][0]);
    let transaction: Transaction = deserialize(&bytes).unwrap();
    let review = |tx: &Transaction| claim_template::review(&funding, terms, &serialize(tx));
    let mut altered = transaction.clone();
    altered.input[0].previous_output.vout += 1;
    assert_eq!(review(&altered), Err(Error::Outpoint));
    let mut altered = transaction.clone();
    altered.input.push(transaction.input[0].clone());
    assert_eq!(review(&altered), Err(Error::TransactionShape));
    let mut altered = transaction.clone();
    altered.output.push(transaction.output[0].clone());
    assert_eq!(review(&altered), Err(Error::TransactionShape));
    let mut altered = transaction.clone();
    altered.version = Version::ONE;
    assert_eq!(review(&altered), Err(Error::TransactionShape));
    let mut altered = transaction.clone();
    altered.lock_time = LockTime::from_height(1).unwrap();
    assert_eq!(review(&altered), Err(Error::TransactionShape));
    let mut altered = transaction.clone();
    altered.input[0].sequence = Sequence::ZERO;
    assert_eq!(review(&altered), Err(Error::InputShape));
    let mut altered = transaction.clone();
    altered.input[0].script_sig = ScriptBuf::from_bytes(vec![0x51]);
    assert_eq!(review(&altered), Err(Error::InputShape));
    let mut altered = transaction.clone();
    altered.input[0].witness.push([1u8]);
    assert_eq!(review(&altered), Err(Error::InputShape));
    let mut trailing = bytes;
    trailing.push(0);
    assert_eq!(
        claim_template::review(&funding, terms, &trailing),
        Err(Error::Encoding)
    );
    assert_eq!(
        claim_template::review(
            &funding,
            terms,
            &vec![0; claim_template::MAX_TEMPLATE_BYTES + 1]
        ),
        Err(Error::Size)
    );
}

#[test]
fn bitcoin_claim_template_requires_the_selected_recipient_and_exact_fee() {
    let (funding, expected) = setup();
    let (terms, bytes) = template(&expected["cases"][0]);
    let (_, different_fee) = template(&expected["cases"][1]);
    let (_, different_recipient) = template(&expected["cases"][2]);
    assert_eq!(
        claim_template::review(&funding, terms, &different_fee),
        Err(Error::Fee)
    );
    assert_eq!(
        claim_template::review(&funding, terms, &different_recipient),
        Err(Error::Recipient)
    );
    let invalid_key = Terms {
        recipient_output_key: [0xff; 32],
        ..terms
    };
    assert_eq!(
        claim_template::review(&funding, invalid_key, &bytes),
        Err(Error::RecipientKey)
    );
    let excessive_fee = Terms {
        fee_sat: u64::MAX,
        ..terms
    };
    assert_eq!(
        claim_template::review(&funding, excessive_fee, &bytes),
        Err(Error::Fee)
    );

    let profile: Value =
        serde_json::from_slice(include_bytes!("../fixtures/bitcoin_v1b_funding_v1.json")).unwrap();
    let original = Vec::from_hex(profile["cases"][1]["script_pubkey"].as_str().unwrap()).unwrap();
    let recursive = Terms {
        recipient_output_key: original[2..].try_into().unwrap(),
        ..terms
    };
    let mut transaction: Transaction = deserialize(&bytes).unwrap();
    transaction.output[0].script_pubkey = ScriptBuf::from_bytes(original);
    assert_eq!(
        claim_template::review(&funding, recursive, &serialize(&transaction)),
        Err(Error::Recipient)
    );

    // A fee of the whole output leaves Bob nothing, even in an output of zero.
    let whole_output = Terms {
        fee_sat: profile["amount_sat"].as_u64().unwrap(),
        ..terms
    };
    let mut nothing: Transaction = deserialize(&bytes).unwrap();
    nothing.output[0].value = Amount::ZERO;
    assert_eq!(
        claim_template::review(&funding, whole_output, &serialize(&nothing)),
        Err(Error::Fee)
    );
}

fn pre_signature(row: &Value) -> ([u8; 33], [u8; 65]) {
    (
        <[u8; 33]>::from_hex(row["expected_adaptor_point"].as_str().unwrap()).unwrap(),
        <[u8; 65]>::from_hex(row["wire_hex"].as_str().unwrap()).unwrap(),
    )
}

#[test]
fn bitcoin_claim_verifies_alice_presignature_for_both_v1_nonce_parities() {
    let (funding, claims) = setup();
    let cases: Value = serde_json::from_slice(include_bytes!(
        "../fixtures/bitcoin_claim_presignature_v1.json"
    ))
    .unwrap();
    let (terms, bytes) = template(&claims["cases"][0]);
    let checked = claim_template::match_template(&funding, terms, &bytes).unwrap();
    assert_eq!(
        checked.report().sighash,
        <[u8; 32]>::from_hex(cases["bitcoin_claim_sighash"].as_str().unwrap()).unwrap()
    );
    let mut parities = Vec::new();
    for row in cases["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["valid_for_role"] == "alice")
    {
        let (adaptor, wire) = pre_signature(row);
        let verified = checked.verify_alice_pre_signature(adaptor, &wire).unwrap();
        assert_eq!(
            verified.alice_xonly,
            <[u8; 32]>::from_hex(cases["alice_xonly"].as_str().unwrap()).unwrap()
        );
        assert_eq!(verified.adaptor_point, adaptor);
        assert_eq!(
            verified.wire_sha256,
            <[u8; 32]>::from_hex(row["wire_sha256"].as_str().unwrap()).unwrap()
        );
        parities.push(wire[0]);
    }
    assert_eq!(parities, [2u8, 3]);
}

#[test]
fn bitcoin_claim_rejects_presignature_for_changed_terms_or_role() {
    let (funding, claims) = setup();
    let cases: Value = serde_json::from_slice(include_bytes!(
        "../fixtures/bitcoin_claim_presignature_v1.json"
    ))
    .unwrap();
    let (adaptor, wire) = pre_signature(&cases["cases"][0]);
    for row in &claims["cases"].as_array().unwrap()[1..] {
        let (terms, bytes) = template(row);
        let altered = claim_template::match_template(&funding, terms, &bytes).unwrap();
        assert_eq!(
            altered.verify_alice_pre_signature(adaptor, &wire),
            Err(Error::PreSignature)
        );
    }

    let (terms, bytes) = template(&claims["cases"][0]);
    let checked = claim_template::match_template(&funding, terms, &bytes).unwrap();
    let mut opposite_adaptor = adaptor;
    opposite_adaptor[0] ^= 1;
    assert_eq!(
        checked.verify_alice_pre_signature(opposite_adaptor, &wire),
        Err(Error::PreSignature)
    );
    let mut opposite_nonce = wire;
    opposite_nonce[0] ^= 1;
    assert_eq!(
        checked.verify_alice_pre_signature(adaptor, &opposite_nonce),
        Err(Error::PreSignature)
    );

    let bob = &cases["cases"][2];
    assert_eq!(bob["valid_for_role"], "bob");
    let (bob_adaptor, bob_wire) = pre_signature(bob);
    assert_eq!(
        checked.verify_alice_pre_signature(bob_adaptor, &bob_wire),
        Err(Error::PreSignature)
    );
    assert_eq!(
        checked.verify_alice_pre_signature([0; 33], &wire),
        Err(Error::AdaptorPoint)
    );
    assert_eq!(
        checked.verify_alice_pre_signature(adaptor, &wire[..64]),
        Err(Error::PreSignatureEncoding)
    );
    let mut zero_scalar = wire;
    zero_scalar[33..].fill(0);
    assert_eq!(
        checked.verify_alice_pre_signature(adaptor, &zero_scalar),
        Err(Error::PreSignatureEncoding)
    );
}
