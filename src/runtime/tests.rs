//! Keystore and mailbox tests. The runtime loop itself is accepted against a
//! live devnet in `tests/devnet_swap.rs`.

use std::{
    fs::{self, Permissions},
    os::unix::fs::{MetadataExt, PermissionsExt},
};

use bitcoin::secp256k1::PublicKey;

use super::{
    keystore::{Keystore, KeystoreError},
    mailbox::{Mailbox, Transport},
};
use crate::{
    peer::envelope::Envelope,
    session::{
        LegId, Role,
        message::{AbortReason, Body},
        tests::{LONG_ID, agreement, directory, identity, pre_signature},
        v1a,
    },
};

const SEED: [u8; 32] = [0x44; 32];

#[test]
fn keystores_round_trip_and_stay_private() {
    let alice_directory = directory();
    let alice = Keystore::generate(&alice_directory, Role::Alice, &SEED).unwrap();
    let file = alice_directory.join("keys-v1.json");
    assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
    let reopened = Keystore::open(&alice_directory).unwrap();
    assert_eq!(reopened.card(), alice.card());
    assert_eq!(
        alice.card().account,
        crate::nom::block::Account::from_seed(&mut SEED.clone()).address()
    );

    // `T` is the point of the stored secret, and the secret completes a
    // pre-signature adapted with it.
    let adaptor = alice.adaptor().unwrap();
    let mut agreement = agreement();
    agreement.adaptor = adaptor;
    agreement.long.lock_key = alice.lock().verification_key().to_bytes();
    let pre = v1a::pre_sign(&agreement, LegId::Long, &LONG_ID, alice.lock(), &[1; 32]).unwrap();
    v1a::complete(
        &agreement,
        LegId::Long,
        &LONG_ID,
        &pre,
        &alice.adaptor_secret().unwrap(),
    )
    .unwrap();
    PublicKey::from_slice(&adaptor).unwrap();

    let bob_directory = directory();
    let bob = Keystore::generate(&bob_directory, Role::Bob, &SEED).unwrap();
    assert!(bob.adaptor().is_none() && bob.adaptor_secret().is_none());
    assert_ne!(bob.card().identity, alice.card().identity);
    assert_ne!(bob.card().lock_key, alice.card().lock_key);

    // A second keystore in the same directory is refused.
    assert!(matches!(
        Keystore::generate(&alice_directory, Role::Alice, &SEED),
        Err(KeystoreError::Storage(_))
    ));
    fs::set_permissions(&file, Permissions::from_mode(0o640)).unwrap();
    assert!(matches!(
        Keystore::open(&alice_directory),
        Err(KeystoreError::Invalid)
    ));
    fs::set_permissions(&file, Permissions::from_mode(0o600)).unwrap();

    let shared = directory();
    fs::set_permissions(&shared, Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        Keystore::generate(&shared, Role::Bob, &SEED),
        Err(KeystoreError::Invalid)
    ));

    // A Bob keystore that carries an adaptor secret is malformed.
    let text = fs::read_to_string(&file).unwrap();
    let forged = text.replace("\"role\":\"alice\"", "\"role\":\"bob\"");
    let forged_directory = directory();
    let forged_file = forged_directory.join("keys-v1.json");
    fs::write(&forged_file, forged).unwrap();
    fs::set_permissions(&forged_file, Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(
        Keystore::open(&forged_directory),
        Err(KeystoreError::Invalid)
    ));
}

fn envelope(role: Role, sequence: u64, body: Body) -> Envelope {
    Envelope::seal(&identity(role), &agreement(), role, sequence, body).unwrap()
}

#[test]
fn mailboxes_deliver_each_message_once() {
    let root = directory();
    let mut alice = Mailbox::open(&root, Role::Alice).unwrap();
    let mut bob = Mailbox::open(&root, Role::Bob).unwrap();
    let funded = envelope(
        Role::Alice,
        1,
        Body::LongFunded {
            entry_id: LONG_ID,
            pre_signature: pre_signature(LegId::Long, &LONG_ID),
        },
    );
    let offer = envelope(
        Role::Alice,
        0,
        Body::Offer {
            agreement: Box::new(agreement()),
        },
    );
    alice.send(&funded).unwrap();
    alice.send(&offer).unwrap();
    // Sending the same envelope again is a no-op.
    alice.send(&offer).unwrap();
    assert_eq!(bob.receive().unwrap(), [offer.clone(), funded.clone()]);
    assert_eq!(bob.receive().unwrap(), []);
    assert_eq!(alice.receive().unwrap(), []);

    // A different message under a used sequence number is refused.
    let abort = envelope(
        Role::Alice,
        1,
        Body::Abort {
            reason: AbortReason::Timing,
        },
    );
    assert!(alice.send(&abort).is_err());

    // Malformed and temporary files are skipped; a new reader sees all.
    let inbox = root.join("to-bob");
    fs::write(inbox.join("zz-junk.json"), b"{").unwrap();
    fs::write(inbox.join(".partial.json.tmp"), b"{").unwrap();
    let accept = envelope(Role::Bob, 0, Body::Accept);
    bob.send(&accept).unwrap();
    assert_eq!(alice.receive().unwrap(), [accept]);
    let mut restarted = Mailbox::open(&root, Role::Bob).unwrap();
    assert_eq!(restarted.receive().unwrap(), [offer, funded]);
    assert_eq!(bob.receive().unwrap(), []);
}
