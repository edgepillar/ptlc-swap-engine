#![forbid(unsafe_code)]

use ptlc_crypto_core::{
    AdaptorPoint, PreSignature, VerificationKey,
    nom_unlock::{FixedUnlock, PTLC_CONTRACT, UnlockCall},
};
use serde_json::Value;

fn bytes<const N: usize>(value: &Value) -> [u8; N] {
    let encoded = value.as_str().unwrap();
    assert_eq!(encoded.len(), 2 * N);
    let mut decoded = [0; N];
    for (i, byte) in decoded.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&encoded[2 * i..2 * i + 2], 16).unwrap();
    }
    decoded
}

#[test]
fn rc3_boundary_fixture_recovers_the_exact_long_completion_from_the_short_call() {
    let fixture: Value =
        serde_json::from_str(include_str!("../devnet/rc3_v1a_adaptor_receive.json")).unwrap();
    let chain_id = fixture["chain_id"].as_u64().unwrap();
    let adaptor = AdaptorPoint::from_bytes(bytes(&fixture["adaptor"])).unwrap();
    let short = &fixture["short"];
    let long = &fixture["long"];

    let short_entry = bytes(&short["entry_id"]);
    let short_recipient = bytes(&short["recipient"]);
    let short_unlock = FixedUnlock::new(chain_id, short_entry, short_recipient).unwrap();
    let short_key = VerificationKey::from_bytes(bytes(&short["entry_key"])).unwrap();
    let short_pre = PreSignature::from_bytes(&bytes::<65>(&short["pre_signature"])).unwrap();

    let mut data = [0; 164];
    data[..4].copy_from_slice(&[0xd3, 0x37, 0x91, 0xd3]);
    data[4..36].copy_from_slice(&short_entry);
    data[67] = 64;
    data[99] = 64;
    data[100..].copy_from_slice(&bytes::<64>(&short["completion"]));
    let witness = short_unlock
        .extract_from_call(
            &short_key,
            &adaptor,
            &short_pre,
            &UnlockCall {
                chain_id,
                contract: PTLC_CONTRACT,
                sender: short_recipient,
                data: &data,
            },
        )
        .unwrap();

    let long_entry = bytes(&long["entry_id"]);
    assert_ne!(short_entry, long_entry);
    let long_unlock = FixedUnlock::new(chain_id, long_entry, bytes(&long["recipient"])).unwrap();
    let long_key = VerificationKey::from_bytes(bytes(&long["entry_key"])).unwrap();
    let long_pre = PreSignature::from_bytes(&bytes::<65>(&long["pre_signature"])).unwrap();
    let recovered = long_pre
        .verify(&long_key, &adaptor, long_unlock.message())
        .unwrap()
        .complete(&witness)
        .unwrap();
    assert_eq!(recovered, bytes(&long["completion"]));
}
