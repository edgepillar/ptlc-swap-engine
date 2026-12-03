use bitcoin::{
    OutPoint, ScriptBuf, Sequence, Transaction, absolute::LockTime,
    consensus::{deserialize, serialize}, hex::FromHex, transaction::Version,
};
use ptlc_swap_engine::bitcoin::{Contract, claim_template::{self, Error, Terms}, funding_proof::{self, MatchedOutput}};
use serde_json::Value;

fn setup() -> (MatchedOutput, Value) {
    let profile: Value = serde_json::from_slice(include_bytes!("../fixtures/bitcoin_v1b_funding_v1.json")).unwrap();
    let proof: Value = serde_json::from_slice(include_bytes!("../fixtures/bitcoin_funding_proof_v1.json")).unwrap();
    let claim: Value = serde_json::from_slice(include_bytes!("../fixtures/bitcoin_claim_template_v1.json")).unwrap();
    let contract = Contract::new(
        <[u8; 32]>::from_hex(profile["alice_xonly"].as_str().unwrap()).unwrap(),
        <[u8; 32]>::from_hex(profile["bob_xonly"].as_str().unwrap()).unwrap(),
        u32::try_from(proof["refund_locktime"].as_u64().unwrap()).unwrap(),
        profile["amount_sat"].as_u64().unwrap(),
    ).unwrap();
    let outpoint = OutPoint::new(
        claim["funding_txid"].as_str().unwrap().parse().unwrap(),
        u32::try_from(claim["funding_vout"].as_u64().unwrap()).unwrap(),
    );
    let transaction = Vec::from_hex(proof["transaction_hex"].as_str().unwrap()).unwrap();
    (funding_proof::match_output(&contract, outpoint, &transaction, None).unwrap(), claim)
}

fn template(row: &Value) -> (Terms, Vec<u8>) {
    let terms = Terms {
        recipient_output_key: <[u8; 32]>::from_hex(row["recipient_output_key"].as_str().unwrap()).unwrap(),
        fee_sat: row["fee_sat"].as_u64().unwrap(),
    };
    (terms, Vec::from_hex(row["transaction_hex"].as_str().unwrap()).unwrap())
}

#[test]
fn bitcoin_claim_template_matches_independent_tapscript_hashes() {
    let (funding, expected) = setup();
    // The fixture was assembled with Python struct and hashlib from the BIP341/BIP342 field layout.
    for row in expected["cases"].as_array().unwrap() {
        let (terms, bytes) = template(row);
        let actual = claim_template::review(&funding, terms, &bytes).unwrap();
        assert_eq!(actual.txid.to_string(), row["txid"].as_str().unwrap());
        assert_eq!(actual.recipient_amount_sat, row["recipient_amount_sat"].as_u64().unwrap());
        assert_eq!(actual.claim_leaf, <[u8; 32]>::from_hex(expected["claim_leaf"].as_str().unwrap()).unwrap());
        assert_eq!(actual.raw_template_sha256, <[u8; 32]>::from_hex(row["raw_template_sha256"].as_str().unwrap()).unwrap());
        assert_eq!(actual.sighash, <[u8; 32]>::from_hex(row["sighash"].as_str().unwrap()).unwrap());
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
    assert_eq!(claim_template::review(&funding, terms, &trailing), Err(Error::Encoding));
    assert_eq!(claim_template::review(&funding, terms, &vec![0; claim_template::MAX_TEMPLATE_BYTES + 1]), Err(Error::Size));
}

#[test]
fn bitcoin_claim_template_requires_the_selected_recipient_and_exact_fee() {
    let (funding, expected) = setup();
    let (terms, bytes) = template(&expected["cases"][0]);
    let (_, different_fee) = template(&expected["cases"][1]);
    let (_, different_recipient) = template(&expected["cases"][2]);
    assert_eq!(claim_template::review(&funding, terms, &different_fee), Err(Error::Fee));
    assert_eq!(claim_template::review(&funding, terms, &different_recipient), Err(Error::Recipient));
    let invalid_key = Terms { recipient_output_key: [0xff; 32], ..terms };
    assert_eq!(claim_template::review(&funding, invalid_key, &bytes), Err(Error::RecipientKey));
    let excessive_fee = Terms { fee_sat: u64::MAX, ..terms };
    assert_eq!(claim_template::review(&funding, excessive_fee, &bytes), Err(Error::Fee));

    let profile: Value = serde_json::from_slice(include_bytes!("../fixtures/bitcoin_v1b_funding_v1.json")).unwrap();
    let original = Vec::from_hex(profile["cases"][1]["script_pubkey"].as_str().unwrap()).unwrap();
    let recursive = Terms { recipient_output_key: original[2..].try_into().unwrap(), ..terms };
    let mut transaction: Transaction = deserialize(&bytes).unwrap();
    transaction.output[0].script_pubkey = ScriptBuf::from_bytes(original);
    assert_eq!(claim_template::review(&funding, recursive, &serialize(&transaction)), Err(Error::Recipient));
}
