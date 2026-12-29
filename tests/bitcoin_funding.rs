use ptlc_swap_engine::bitcoin::{Contract, Error, RefundLocktime, ScriptPath};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn vector() -> Value {
    let raw = include_bytes!("../fixtures/bitcoin_v1b_funding_v1.json");
    assert_eq!(
        format!("{:x}", Sha256::digest(raw)),
        "a5f52809b95398680f52f1ddc28c8ca66382ce54b9f8479b4c47827a2fe4edd9"
    );
    serde_json::from_slice(raw).unwrap()
}

fn decode(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    assert!(text.is_ascii() && text.len().is_multiple_of(2));
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn bytes<const N: usize>(value: &Value) -> [u8; N] {
    decode(value).try_into().unwrap()
}

#[test]
fn bitcoin_funding_matches_public_profile_vectors_for_both_locktime_domains() {
    let vector = vector();
    let alice = bytes(&vector["alice_xonly"]);
    let bob = bytes(&vector["bob_xonly"]);
    let amount = vector["amount_sat"].as_u64().unwrap();
    let claim = decode(&vector["claim_script"]);
    for row in vector["cases"].as_array().unwrap() {
        let locktime = u32::try_from(row["refund_locktime"].as_u64().unwrap()).unwrap();
        let expected = match row["refund_kind"].as_str().unwrap() {
            "block_height" => RefundLocktime::BlockHeight(locktime),
            "unix_time" => RefundLocktime::UnixTime(locktime),
            _ => panic!("unexpected locktime domain"),
        };
        let refund = decode(&row["refund_script"]);
        let blocks = [
            bytes::<65>(&row["control_blocks"][0]),
            bytes::<65>(&row["control_blocks"][1]),
        ];
        let contract = Contract::new(alice, bob, locktime, amount).unwrap();
        assert_eq!(contract.refund_locktime(), expected);
        assert_eq!(contract.script(ScriptPath::Claim), claim);
        assert_eq!(contract.script(ScriptPath::Refund), refund);
        assert_eq!(
            contract.commitment().script_pubkey(),
            bytes(&row["script_pubkey"])
        );
        assert_eq!(
            contract.commitment().merkle_root(),
            bytes(&row["merkle_root"])
        );
        assert_eq!(
            contract.commitment().leaf_hashes(),
            [bytes(&row["leaf_hashes"][0]), bytes(&row["leaf_hashes"][1])]
        );
        assert_eq!(contract.commitment().control_blocks(), blocks);
        assert_eq!(
            contract.verify_funding_output(&decode(&row["output_hex"])),
            Ok(())
        );
        assert_eq!(
            contract.match_script_path(&claim, &blocks[0]),
            Ok(ScriptPath::Claim)
        );
        assert_eq!(
            contract.match_script_path(&refund, &blocks[1]),
            Ok(ScriptPath::Refund)
        );
    }
}

#[test]
fn bitcoin_funding_refuses_different_terms_amounts_scripts_and_control_blocks() {
    let vector = vector();
    let alice = bytes(&vector["alice_xonly"]);
    let bob = bytes(&vector["bob_xonly"]);
    let amount = vector["amount_sat"].as_u64().unwrap();
    let contract = Contract::new(alice, bob, 144, amount).unwrap();
    let output: [u8; 43] = bytes(&vector["cases"][1]["output_hex"]);
    assert_eq!(
        Contract::new(alice, alice, 144, amount),
        Err(Error::DuplicateKeys)
    );
    assert_eq!(
        Contract::new(alice, [0xff; 32], 144, amount),
        Err(Error::Key)
    );
    assert_eq!(
        Contract::new(alice, bob, 0, amount),
        Err(Error::RefundLocktime)
    );
    assert_eq!(Contract::new(alice, bob, 144, 0), Err(Error::FundingAmount));
    assert_eq!(
        Contract::new(alice, bob, 144, 2_100_000_000_000_001),
        Err(Error::FundingAmount)
    );
    let changed_parties = Contract::new(bob, alice, 144, amount).unwrap();
    assert_eq!(
        changed_parties.verify_funding_output(&output),
        Err(Error::OutputScript)
    );
    let changed_locktime = Contract::new(alice, bob, 145, amount).unwrap();
    assert_eq!(
        changed_locktime.verify_funding_output(&output),
        Err(Error::OutputScript)
    );
    let mut wrong_amount = output;
    wrong_amount[0] ^= 1;
    assert_eq!(
        contract.verify_funding_output(&wrong_amount),
        Err(Error::OutputAmount)
    );
    let mut wrong_script = output;
    wrong_script[42] ^= 1;
    assert_eq!(
        contract.verify_funding_output(&wrong_script),
        Err(Error::OutputScript)
    );
    assert_eq!(
        contract.verify_funding_output(&output[..42]),
        Err(Error::OutputEncoding)
    );
    assert_eq!(
        contract.verify_funding_output(&[&output[..8], &[253, 34, 0], &output[9..]].concat()),
        Err(Error::OutputEncoding)
    );
    let [claim, refund] = contract.commitment().control_blocks();
    let script = contract.script(ScriptPath::Claim);
    assert_eq!(
        contract.match_script_path(script, &refund),
        Err(Error::ScriptPath)
    );
    let mut wrong_parity = claim;
    wrong_parity[0] ^= 1;
    assert_eq!(
        contract.match_script_path(script, &wrong_parity),
        Err(Error::ScriptPath)
    );
    assert_eq!(
        contract.match_script_path(script, &claim[..64]),
        Err(Error::ScriptPath)
    );
    let script = contract.script(ScriptPath::Refund);
    for control in [claim, {
        let mut wrong = refund;
        wrong[64] ^= 1;
        wrong
    }] {
        assert_eq!(
            contract.match_script_path(script, &control),
            Err(Error::ScriptPath)
        );
    }
}

/// The refund script begins with its locktime in the shortest form, as every node
/// asks of a number: up to 16 it has an opcode of its own.
#[test]
fn a_refund_script_has_its_locktime_in_the_shortest_form() {
    let vector = vector();
    let [alice, bob] = ["alice_xonly", "bob_xonly"].map(|key| bytes(&vector[key]));
    for (locktime, pushed) in [
        (1, &[0x51][..]),
        (16, &[0x60]),
        (17, &[1, 17]),
        (127, &[1, 127]),
        (128, &[2, 128, 0]),
        (65_535, &[3, 255, 255, 0]),
        (0x7fff_ffff, &[4, 255, 255, 255, 127]),
        (u32::MAX, &[5, 255, 255, 255, 255, 0]),
    ] {
        let contract = Contract::new(alice, bob, locktime, 1_000).unwrap();
        let script = contract.script(ScriptPath::Refund);
        let rest = [&[0xb1, 0x75, 32][..], &alice, &[0xac]].concat();
        assert_eq!(script, [pushed, &rest].concat(), "{locktime}");
    }
}
