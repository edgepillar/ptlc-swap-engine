use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, Witness,
    absolute::LockTime,
    consensus::{deserialize, serialize},
    hex::FromHex,
    transaction::Version,
};
use ptlc_swap_engine::bitcoin::{
    Contract, funding_proof,
    refund_witness::{self, Error, Terms},
    spend_capture,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

#[test]
fn bitcoin_refund_witness_binds_locktime_sequence_payout_and_alice_signature() {
    let vector: Value =
        serde_json::from_slice(include_bytes!("../fixtures/bitcoin_refund_witness_v1.json"))
            .unwrap();
    let row = &vector["profiles"]["height"];
    let contract = Contract::new(
        <[u8; 32]>::from_hex(vector["alice_xonly"].as_str().unwrap()).unwrap(),
        <[u8; 32]>::from_hex(vector["bob_xonly"].as_str().unwrap()).unwrap(),
        row["locktime"].as_u64().unwrap() as u32,
        vector["amount_sat"].as_u64().unwrap(),
    )
    .unwrap();
    let outpoint = OutPoint::new(row["txid"].as_str().unwrap().parse().unwrap(), 0);
    let original = Vec::from_hex(row["funding_hex"].as_str().unwrap()).unwrap();
    let funding = funding_proof::match_output(&contract, outpoint, &original, None).unwrap();
    let terms = Terms {
        recipient_output_key: <[u8; 32]>::from_hex(row["recipient_output_key"].as_str().unwrap())
            .unwrap(),
        fee_sat: row["fee_sat"].as_u64().unwrap(),
    };
    let signed = Vec::from_hex(row["refund_hex"].as_str().unwrap()).unwrap();
    let tx: Transaction = deserialize(&signed).unwrap();
    let review = |tx: &Transaction, terms| {
        let raw = serialize(tx);
        let capture = spend_capture::Capture {
            bytes: &raw,
            sha256: Sha256::digest(&raw).into(),
        };
        refund_witness::review(&funding, terms, capture, None)
    };
    let checked = review(&tx, terms).unwrap();
    assert_eq!(
        checked.sighash,
        <[u8; 32]>::from_hex(row["refund_sighash"].as_str().unwrap()).unwrap()
    );
    assert_eq!(checked.inclusion, None);

    let mut changed = tx.clone();
    changed.lock_time = LockTime::from_height(145).unwrap();
    assert_eq!(review(&changed, terms), Err(Error::Locktime));
    changed.lock_time = LockTime::from_time(500_000_000).unwrap();
    assert_eq!(review(&changed, terms), Err(Error::Locktime));
    for sequence in [Sequence::MAX, Sequence::ZERO, Sequence(0xffff_fffd)] {
        let mut changed = tx.clone();
        changed.input[0].sequence = sequence;
        assert_eq!(review(&changed, terms), Err(Error::Sequence));
    }
    let mut changed = tx.clone();
    changed.input[0].previous_output.vout = 1;
    assert_eq!(review(&changed, terms), Err(Error::Outpoint));
    assert_eq!(
        review(
            &tx,
            Terms {
                fee_sat: terms.fee_sat + 1,
                ..terms
            }
        ),
        Err(Error::Fee)
    );
    let bob = <[u8; 32]>::from_hex(vector["bob_xonly"].as_str().unwrap()).unwrap();
    assert_eq!(
        review(
            &tx,
            Terms {
                recipient_output_key: bob,
                ..terms
            }
        ),
        Err(Error::Recipient)
    );

    let witness = tx.input[0].witness.to_vec();
    for (index, error) in [
        (0, Error::Signature),
        (1, Error::ScriptPath),
        (2, Error::ScriptPath),
    ] {
        let mut stack = witness.clone();
        stack[index][0] ^= 1;
        let mut changed = tx.clone();
        changed.input[0].witness = Witness::from_slice(&stack);
        assert_eq!(review(&changed, terms), Err(error));
    }
    let mut stack = witness.clone();
    stack.push(vec![0x50]);
    let mut changed = tx.clone();
    changed.input[0].witness = Witness::from_slice(&stack);
    assert_eq!(review(&changed, terms), Err(Error::WitnessShape));
    // A signature with a sighash byte appended has the wrong length for the
    // default sighash type the refund commits to.
    let mut stack = witness;
    stack[0].push(0x01);
    let mut changed = tx.clone();
    changed.input[0].witness = Witness::from_slice(&stack);
    assert_eq!(review(&changed, terms), Err(Error::WitnessShape));

    let mut changed = tx.clone();
    changed.version = Version::ONE;
    assert_eq!(review(&changed, terms), Err(Error::Shape));
    let mut changed = tx.clone();
    changed.input[0].script_sig = ScriptBuf::from_bytes(vec![0x51]);
    assert_eq!(review(&changed, terms), Err(Error::Shape));
    // A fee of the whole output leaves Alice nothing, even in an output of zero.
    let mut changed = tx.clone();
    changed.output[0].value = Amount::ZERO;
    assert_eq!(
        review(
            &changed,
            Terms {
                fee_sat: vector["amount_sat"].as_u64().unwrap(),
                ..terms
            }
        ),
        Err(Error::Fee)
    );
}
