use bitcoin::{OutPoint, hex::FromHex};
use ptlc_swap_engine::bitcoin::{
    Contract, Error as ContractError,
    funding_proof::{self, Error, Proof},
};
use serde_json::Value;

struct Vector {
    contract: Contract,
    outpoint: OutPoint,
    transaction: Vec<u8>,
    proof: Vec<u8>,
    expected: Value,
}

impl Vector {
    fn load() -> Self {
        let profile: Value =
            serde_json::from_slice(include_bytes!("../fixtures/bitcoin_v1b_funding_v1.json"))
                .unwrap();
        // The transaction and partial tree bytes and hashes were assembled with Python struct and hashlib.
        let expected: Value =
            serde_json::from_slice(include_bytes!("../fixtures/bitcoin_funding_proof_v1.json"))
                .unwrap();
        let contract = Contract::new(
            <[u8; 32]>::from_hex(profile["alice_xonly"].as_str().unwrap()).unwrap(),
            <[u8; 32]>::from_hex(profile["bob_xonly"].as_str().unwrap()).unwrap(),
            expected["refund_locktime"]
                .as_u64()
                .unwrap()
                .try_into()
                .unwrap(),
            profile["amount_sat"].as_u64().unwrap(),
        )
        .unwrap();
        let txid = expected["txid"].as_str().unwrap().parse().unwrap();
        let vout = expected["vout"].as_u64().unwrap().try_into().unwrap();
        Self {
            contract,
            outpoint: OutPoint::new(txid, vout),
            transaction: Vec::from_hex(expected["transaction_hex"].as_str().unwrap()).unwrap(),
            proof: Vec::from_hex(expected["merkle_block_hex"].as_str().unwrap()).unwrap(),
            expected,
        }
    }

    fn proof<'a>(&self, bytes: &'a [u8]) -> Proof<'a> {
        Proof {
            block_hash: self.expected["block_hash"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap(),
            bytes,
        }
    }
}

#[test]
fn bitcoin_funding_proof_matches_independent_outpoint_and_merkle_vector() {
    let vector = Vector::load();
    let result = funding_proof::review(
        &vector.contract,
        vector.outpoint,
        &vector.transaction,
        Some(vector.proof(&vector.proof)),
    )
    .unwrap();
    assert_eq!(result.outpoint, vector.outpoint);
    assert_eq!(
        result.transaction_sha256,
        <[u8; 32]>::from_hex(vector.expected["raw_transaction_sha256"].as_str().unwrap()).unwrap()
    );
    assert_eq!(
        result.output_sha256,
        <[u8; 32]>::from_hex(vector.expected["output_sha256"].as_str().unwrap()).unwrap()
    );
    let inclusion = result.inclusion.unwrap();
    assert_eq!(inclusion.block_hash, vector.proof(&vector.proof).block_hash);
    assert_eq!(
        u64::from(inclusion.proof_index),
        vector.expected["proof_index"].as_u64().unwrap()
    );
    assert_eq!(
        inclusion.proof_sha256,
        <[u8; 32]>::from_hex(vector.expected["merkle_block_sha256"].as_str().unwrap()).unwrap()
    );

    let mut changed_witness = vector.transaction.clone();
    let last_witness_byte = changed_witness.len() - 5;
    changed_witness[last_witness_byte] ^= 1;
    let other = funding_proof::review(
        &vector.contract,
        vector.outpoint,
        &changed_witness,
        Some(vector.proof(&vector.proof)),
    )
    .unwrap();
    assert_eq!(other.inclusion, Some(inclusion));
    assert_ne!(other.transaction_sha256, result.transaction_sha256);
    assert_eq!(other.output_sha256, result.output_sha256);
}

#[test]
fn bitcoin_funding_proof_requires_the_selected_txid_and_output() {
    let vector = Vector::load();
    let review =
        |selected, bytes: &[u8]| funding_proof::review(&vector.contract, selected, bytes, None);
    assert_eq!(
        review(vector.outpoint, &vector.transaction)
            .unwrap()
            .inclusion,
        None
    );
    assert_eq!(
        review(OutPoint::null(), &vector.transaction),
        Err(Error::TransactionId)
    );
    assert_eq!(
        review(
            OutPoint::new(vector.outpoint.txid, u32::MAX),
            &vector.transaction
        ),
        Err(Error::OutputIndex)
    );
    assert_eq!(
        review(OutPoint::new(vector.outpoint.txid, 0), &vector.transaction),
        Err(Error::Output(ContractError::OutputEncoding))
    );
    let mut trailing = vector.transaction.clone();
    trailing.push(0);
    assert_eq!(
        review(vector.outpoint, &trailing),
        Err(Error::TransactionEncoding)
    );
    // The same outputs in a coinbase: they mature only 100 blocks later.
    let mut coinbase: bitcoin::Transaction =
        bitcoin::consensus::deserialize(&vector.transaction).unwrap();
    coinbase.input.truncate(1);
    coinbase.input[0].previous_output = OutPoint::null();
    assert!(coinbase.is_coinbase());
    let bytes = bitcoin::consensus::serialize(&coinbase);
    assert_eq!(
        review(
            OutPoint::new(coinbase.compute_txid(), vector.outpoint.vout),
            &bytes
        ),
        Err(Error::Coinbase)
    );
    assert_eq!(
        review(
            vector.outpoint,
            &vec![0; funding_proof::MAX_TRANSACTION_BYTES + 1]
        ),
        Err(Error::TransactionSize)
    );
}

#[test]
fn bitcoin_funding_proof_requires_the_selected_header_and_matching_leaf() {
    let vector = Vector::load();
    let review = |proof| {
        funding_proof::review(
            &vector.contract,
            vector.outpoint,
            &vector.transaction,
            Some(proof),
        )
    };
    let mut wrong_block = vector.proof(&vector.proof);
    wrong_block.block_hash = "00".repeat(32).parse().unwrap();
    assert_eq!(review(wrong_block), Err(Error::BlockHash));
    let mut other_leaf = vector.proof.clone();
    *other_leaf.last_mut().unwrap() = 3;
    assert_eq!(
        review(vector.proof(&other_leaf)),
        Err(Error::TransactionMatch)
    );
    let mut changed_sibling = vector.proof.clone();
    changed_sibling[85] ^= 1;
    assert_eq!(
        review(vector.proof(&changed_sibling)),
        Err(Error::MerkleTree)
    );
    assert_eq!(
        review(vector.proof(&vector.proof[..150])),
        Err(Error::ProofEncoding)
    );
    let mut trailing = vector.proof.clone();
    trailing.push(0);
    assert_eq!(review(vector.proof(&trailing)), Err(Error::ProofEncoding));
    assert_eq!(
        review(vector.proof(&vec![0; funding_proof::MAX_PROOF_BYTES + 1])),
        Err(Error::ProofSize)
    );
}
