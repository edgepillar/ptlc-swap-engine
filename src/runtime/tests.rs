//! Keystore and mailbox tests. The runtime loop itself is accepted against a
//! live devnet in `tests/devnet_swap.rs`.

use std::{
    fs::{self, Permissions},
    os::unix::fs::{MetadataExt, PermissionsExt},
};

use bitcoin::secp256k1::PublicKey;

use super::{
    keystore::{BitcoinOutput, Card, Keystore, KeystoreError},
    mailbox::{Mailbox, Transport},
};
use crate::{
    peer::envelope::Envelope,
    session::{
        LegId, Role,
        agreement::BitcoinNetwork,
        message::{AbortReason, Body},
        tests::{LONG_ID, agreement, directory, identity, pre_signature, terms},
        v1a,
    },
};

const SEED: [u8; 32] = [0x44; 32];

const PASSPHRASE: &[u8] = b"correct horse battery staple";

/// A sealed keystore opens only with its passphrase, holds no secret in
/// the clear, and refuses changes to its role or costs.
#[test]
fn sealed_keystores_open_only_with_their_passphrase() {
    let alice_directory = directory();
    let sealed =
        Keystore::generate_sealed(&alice_directory, Role::Alice, &SEED, None, PASSPHRASE).unwrap();
    let file = alice_directory.join("keys-sealed-v1.json");
    assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
    assert!(!alice_directory.join("keys-v1.json").exists());
    let text = fs::read_to_string(&file).unwrap();
    assert!(!text.contains(&crate::session::wire::hex::encode(&SEED)));

    let reopened = Keystore::open_sealed(&alice_directory, PASSPHRASE).unwrap();
    assert_eq!(reopened.card(), sealed.card());
    assert!(matches!(
        Keystore::open(&alice_directory),
        Err(KeystoreError::Sealed)
    ));
    assert!(matches!(
        Keystore::open_sealed(&alice_directory, b"another passphrase"),
        Err(KeystoreError::Passphrase)
    ));
    // A directory holds one keystore.
    assert!(matches!(
        Keystore::generate(&alice_directory, Role::Alice, &SEED, None),
        Err(KeystoreError::Storage(_))
    ));
    assert!(matches!(
        Keystore::generate_sealed(&directory(), Role::Bob, &SEED, None, b"too short"),
        Err(KeystoreError::Passphrase)
    ));

    // A changed role fails authentication before the document is read.
    // Costs other than the ones keygen writes are refused before any work.
    // Any other change fails authentication, or leaves an unknown version.
    let original: serde_json::Value = serde_json::from_str(&text).unwrap();
    let flip = |value: &serde_json::Value| {
        let text = value.as_str().unwrap();
        let first = if text.starts_with('0') { "1" } else { "0" };
        serde_json::Value::from(format!("{first}{}", &text[1..]))
    };
    type Case = (&'static str, serde_json::Value, fn(&KeystoreError) -> bool);
    let mut cases: Vec<Case> = Vec::new();
    let mut changed = original.clone();
    changed["role"] = "bob".into();
    cases.push(("role", changed, |error| {
        matches!(error, KeystoreError::Passphrase)
    }));
    for (field, value) in [("passes", 2), ("memory_kib", 4_194_304), ("lanes", 1)] {
        let mut changed = original.clone();
        changed["kdf"][field] = value.into();
        cases.push((field, changed, |error| {
            matches!(error, KeystoreError::Invalid)
        }));
    }
    for field in ["nonce", "ciphertext"] {
        let mut changed = original.clone();
        changed[field] = flip(&original[field]);
        cases.push((field, changed, |error| {
            matches!(error, KeystoreError::Passphrase)
        }));
    }
    let mut changed = original.clone();
    changed["kdf"]["salt"] = flip(&original["kdf"]["salt"]);
    cases.push(("salt", changed, |error| {
        matches!(error, KeystoreError::Passphrase)
    }));
    let mut changed = original.clone();
    changed["version"] = 2.into();
    cases.push(("version", changed, |error| {
        matches!(error, KeystoreError::Invalid)
    }));
    for (name, changed, expected) in cases {
        fs::write(&file, changed.to_string()).unwrap();
        match Keystore::open_sealed(&alice_directory, PASSPHRASE) {
            Err(error) => assert!(expected(&error), "{name}: {error:?}"),
            Ok(_) => panic!("{name}: a changed keystore opened"),
        }
    }
    fs::write(&file, &text).unwrap();
    assert!(Keystore::open_sealed(&alice_directory, PASSPHRASE).is_ok());

    // A plain keystore is not opened as a sealed one, and is not sealed over.
    let plain_directory = directory();
    Keystore::generate(&plain_directory, Role::Bob, &SEED, None).unwrap();
    assert!(matches!(
        Keystore::open_sealed(&plain_directory, PASSPHRASE),
        Err(KeystoreError::NotSealed)
    ));
    assert!(matches!(
        Keystore::generate_sealed(&plain_directory, Role::Bob, &SEED, None, PASSPHRASE),
        Err(KeystoreError::Storage(_))
    ));
}

/// The passphrase is the first line of a small private file, read without
/// following a symbolic link.
#[test]
fn passphrase_files_are_private_small_and_read_to_their_first_line() {
    use std::os::unix::fs::{OpenOptionsExt as _, symlink};

    use super::keystore::read_passphrase;

    let folder = directory();
    let write = |name: &str, bytes: &[u8], mode: u32| {
        let path = folder.join(name);
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&path)
            .unwrap();
        std::io::Write::write_all(&mut file, bytes).unwrap();
        path
    };
    let unix = write("unix", b"correct horse battery staple\nsecond line", 0o600);
    let dos = write("dos", b"correct horse battery staple\r\n", 0o600);
    assert_eq!(read_passphrase(&unix).unwrap().as_slice(), PASSPHRASE);
    assert_eq!(read_passphrase(&dos).unwrap().as_slice(), PASSPHRASE);

    let shared = write("shared", b"correct horse battery staple\n", 0o640);
    assert!(matches!(
        read_passphrase(&shared),
        Err(KeystoreError::Invalid)
    ));
    let large = write("large", &[b'a'; 1025], 0o600);
    assert!(matches!(
        read_passphrase(&large),
        Err(KeystoreError::Invalid)
    ));
    let link = folder.join("link");
    symlink(&unix, &link).unwrap();
    assert!(matches!(
        read_passphrase(&link),
        Err(KeystoreError::Storage(_))
    ));
    // A FIFO is refused at once; opening one for reading would otherwise
    // wait for a writer. It is private, so its type alone refuses it.
    let fifo = folder.join("fifo");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    fs::set_permissions(&fifo, Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(
        read_passphrase(&fifo),
        Err(KeystoreError::Invalid)
    ));
}

/// An account seed is 64 hexadecimal digits in a private file, read
/// without following a symbolic link.
#[test]
fn account_seeds_come_from_private_files() {
    use std::os::unix::fs::{OpenOptionsExt as _, symlink};

    use super::keystore::read_seed;

    let folder = directory();
    let write = |name: &str, text: &str, mode: u32| {
        let path = folder.join(name);
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&path)
            .unwrap();
        std::io::Write::write_all(&mut file, text.as_bytes()).unwrap();
        path
    };
    let hex = crate::session::wire::hex::encode(&SEED);
    let plain = write("plain", &format!("  {hex}\n"), 0o600);
    assert_eq!(*read_seed(&plain).unwrap(), SEED);
    let upper = write("upper", &hex.to_uppercase(), 0o600);
    assert_eq!(*read_seed(&upper).unwrap(), SEED);
    for (name, text) in [
        ("short", &hex[..62]),
        ("sign", &format!("+{}", &hex[1..])),
        ("two", &format!("{hex} {hex}")),
    ] {
        let path = write(name, text, 0o600);
        assert!(
            matches!(read_seed(&path), Err(KeystoreError::Invalid)),
            "{name}"
        );
    }
    let shared = write("shared", &hex, 0o644);
    assert!(matches!(read_seed(&shared), Err(KeystoreError::Invalid)));
    let link = folder.join("link");
    symlink(&plain, &link).unwrap();
    assert!(matches!(read_seed(&link), Err(KeystoreError::Storage(_))));
}

/// Only a claim or refund, whose fee the agreement fixes, goes out without
/// the RPC's fee-rate ceiling; Alice's wallet-built funding keeps it.
#[test]
fn only_claims_and_refunds_lift_the_fee_ceiling() {
    use crate::{btc::FeeLimit, session::Intent};

    assert_eq!(super::fee_limit(Intent::ClaimBitcoin), FeeLimit::Engine);
    assert_eq!(super::fee_limit(Intent::RefundBitcoin), FeeLimit::Engine);
    assert_eq!(super::fee_limit(Intent::FundBitcoin), FeeLimit::Node);
    assert_eq!(super::fee_limit(Intent::CreateShort), FeeLimit::Node);
}

/// A v1b session runs only with the keystore whose output key its claim
/// or refund pays: the runtime does not rely on `accept` alone to bind it.
#[test]
fn a_v1b_session_needs_the_keystore_s_output_key() {
    use crate::session::{agreement::Terms, tests::bitcoin_swap::bitcoin_agreement};

    const OUTPUT: [u8; 32] = [0x73; 32];
    let output = BitcoinOutput {
        network: BitcoinNetwork::Regtest,
        key: OUTPUT,
    };
    let bob = Keystore::generate(&directory(), Role::Bob, &SEED, Some(output)).unwrap();
    let card = bob.card();
    let mut agreement = bitcoin_agreement();
    agreement.bob.identity = card.identity;
    agreement.bob.account = card.account;
    agreement.bitcoin.bob_key = card.bitcoin_key;
    agreement.bitcoin.bob_output_key = OUTPUT;
    assert!(super::keys_match(
        &bob,
        &Terms::V1b(agreement.clone()),
        Role::Bob
    ));
    let mut elsewhere = agreement.clone();
    elsewhere.bitcoin.bob_output_key = [0x74; 32];
    assert!(!super::keys_match(&bob, &Terms::V1b(elsewhere), Role::Bob));
    // The same key on another network is not the address he gave.
    let mut signet = agreement.clone();
    signet.bitcoin.network = BitcoinNetwork::Signet;
    assert!(!super::keys_match(&bob, &Terms::V1b(signet), Role::Bob));
    let unset = Keystore::generate(&directory(), Role::Bob, &SEED, None).unwrap();
    let mut other = agreement;
    other.bob.identity = unset.card().identity;
    other.bitcoin.bob_key = unset.card().bitcoin_key;
    assert!(!super::keys_match(&unset, &Terms::V1b(other), Role::Bob));
}

/// The keystore file is refused through a symbolic link, and while it has
/// a second name that could change it unseen.
#[test]
fn a_keystore_with_a_second_name_is_refused() {
    let folder = directory();
    Keystore::generate(&folder, Role::Alice, &SEED, None).unwrap();
    let file = folder.join("keys-v1.json");
    let other = directory().join("other-name.json");
    fs::hard_link(&file, &other).unwrap();
    assert!(matches!(
        Keystore::open(&folder),
        Err(KeystoreError::Invalid)
    ));
    fs::remove_file(&other).unwrap();
    assert!(Keystore::open(&folder).is_ok());

    let moved = folder.join("moved.json");
    fs::rename(&file, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &file).unwrap();
    assert!(matches!(
        Keystore::open(&folder),
        Err(KeystoreError::Storage(_))
    ));
}

/// Secrets are read straight from the document's own buffer. A secret
/// that would need unescaping, or is not lowercase hexadecimal, is refused.
#[test]
fn keystore_secrets_have_one_spelling() {
    let folder = directory();
    Keystore::generate(&folder, Role::Bob, &SEED, None).unwrap();
    let file = folder.join("keys-v1.json");
    let text = fs::read_to_string(&file).unwrap();
    let seed = crate::session::wire::hex::encode(&SEED);
    assert!(text.contains(&seed));
    for spelling in [
        format!("\\u0034{}", &seed[1..]),
        format!("4A{}", &seed[2..]),
        format!("{}F", &seed[..63]),
        format!("{seed}00"),
    ] {
        fs::write(&file, text.replacen(&seed, &spelling, 1)).unwrap();
        assert!(
            matches!(Keystore::open(&folder), Err(KeystoreError::Invalid)),
            "{spelling}"
        );
    }
    // A key file of another version is refused too.
    let mut document: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(document["version"], 1);
    document["version"] = 2.into();
    fs::write(&file, document.to_string()).unwrap();
    assert!(matches!(
        Keystore::open(&folder),
        Err(KeystoreError::Invalid)
    ));
    fs::write(&file, &text).unwrap();
    assert!(Keystore::open(&folder).is_ok());
}

/// A keystore and its card keep the network of the Bitcoin address. Regtest
/// is left out, so files and cards from before the field read as regtest.
#[test]
fn a_card_names_the_network_of_its_bitcoin_address() {
    for (network, name) in [
        (BitcoinNetwork::Regtest, None),
        (BitcoinNetwork::Signet, Some("signet")),
    ] {
        let output = BitcoinOutput {
            network,
            key: [0x73; 32],
        };
        let folder = directory();
        let card = Keystore::generate(&folder, Role::Bob, &SEED, Some(output))
            .unwrap()
            .card();
        assert_eq!(card.bitcoin_output(), Some(output));
        let reopened = Keystore::open(&folder).unwrap();
        assert_eq!(reopened.bitcoin_output(), Some(output));
        assert_eq!(reopened.card(), card);
        let file = fs::read(folder.join("keys-v1.json")).unwrap();
        for json in [
            serde_json::from_slice::<serde_json::Value>(&file).unwrap(),
            serde_json::to_value(&card).unwrap(),
        ] {
            let named = json.get("bitcoin_network").and_then(|name| name.as_str());
            assert_eq!(named, name);
        }
        let read = serde_json::from_value::<Card>(serde_json::to_value(&card).unwrap());
        assert_eq!(read.unwrap(), card);
    }
    let unset = Keystore::generate(&directory(), Role::Bob, &SEED, None).unwrap();
    assert_eq!(unset.card().bitcoin_output(), None);
}

#[test]
fn keystores_round_trip_and_stay_private() {
    let alice_directory = directory();
    let alice = Keystore::generate(&alice_directory, Role::Alice, &SEED, None).unwrap();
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
    let pre = v1a::pre_sign(
        &agreement,
        LegId::Long,
        &LONG_ID,
        alice.lock_secret(),
        &[1; 32],
    )
    .unwrap();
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
    let bob = Keystore::generate(&bob_directory, Role::Bob, &SEED, None).unwrap();
    assert!(bob.adaptor().is_none() && bob.adaptor_secret().is_none());
    assert_ne!(bob.card().identity, alice.card().identity);
    assert_ne!(bob.card().lock_key, alice.card().lock_key);

    // A second keystore in the same directory is refused.
    assert!(matches!(
        Keystore::generate(&alice_directory, Role::Alice, &SEED, None),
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
        Keystore::generate(&shared, Role::Bob, &SEED, None),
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

    // A document with an escape is refused unread, wherever the escape is:
    // serde_json would copy an escaped secret into a buffer that is not
    // wiped. Here the escape spells the role the file already has.
    let escaped = text.replace("\"role\":\"alice\"", "\"role\":\"\\u0061lice\"");
    assert_ne!(escaped, text);
    let escaped_directory = directory();
    let escaped_file = escaped_directory.join("keys-v1.json");
    fs::write(&escaped_file, escaped).unwrap();
    fs::set_permissions(&escaped_file, Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(
        Keystore::open(&escaped_directory),
        Err(KeystoreError::Invalid)
    ));
}

fn envelope(role: Role, sequence: u64, body: Body) -> Envelope {
    Envelope::seal(&identity(role), &terms(), role, sequence, body).unwrap()
}

/// An inbox entry that is not a regular file is skipped: a FIFO does not
/// block the round, and a link or a directory does not fail the receive. A
/// genuine message beside them still arrives.
#[test]
fn a_mailbox_skips_entries_that_are_not_files() {
    let root = directory();
    let mut alice = Mailbox::open(&root, Role::Alice).unwrap();
    let mut bob = Mailbox::open(&root, Role::Bob).unwrap();
    let inbox = root.join("to-bob");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(inbox.join("00-fifo.json"))
            .status()
            .unwrap()
            .success()
    );
    fs::create_dir(inbox.join("01-directory.json")).unwrap();
    std::os::unix::fs::symlink("/dev/null", inbox.join("02-link.json")).unwrap();
    // A link to a genuine message elsewhere is not followed either.
    let elsewhere = directory().join("message.json");
    fs::write(
        &elsewhere,
        envelope(Role::Alice, 1, Body::Accept {}).to_json().unwrap(),
    )
    .unwrap();
    std::os::unix::fs::symlink(&elsewhere, inbox.join("03-message-link.json")).unwrap();
    let offer = envelope(
        Role::Alice,
        0,
        Body::Offer {
            agreement: Box::new(terms()),
        },
    );
    alice.send(&offer).unwrap();
    let started = std::time::Instant::now();
    assert_eq!(bob.receive().unwrap(), [offer]);
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
    assert_eq!(bob.receive().unwrap(), []);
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
            agreement: Box::new(terms()),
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
    let accept = envelope(Role::Bob, 0, Body::Accept {});
    bob.send(&accept).unwrap();
    assert_eq!(alice.receive().unwrap(), [accept]);
    let mut restarted = Mailbox::open(&root, Role::Bob).unwrap();
    assert_eq!(restarted.receive().unwrap(), [offer, funded]);
    assert_eq!(bob.receive().unwrap(), []);
}

mod tcp {
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        thread,
        time::{Duration, Instant},
    };

    use super::*;
    use crate::{
        peer::{
            call::{Call, Line},
            envelope::MAX_ENVELOPE,
        },
        runtime::tcp::{
            ANSWERED, CALL_FOR, CONNECTION_BUDGET, FINISH_FOR, MAX_ENVELOPES, MAX_LINES,
            QUIET_AFTER, RECEIVE_BUDGET, REPEAT_BUDGET, TIMEOUT, TcpTransport,
        },
    };

    /// More idle connections than one round could read at a full budget
    /// each, and fewer than a listen backlog holds.
    const IDLE: usize = 40;

    /// Scheduling slack on a loaded test machine.
    const SLACK: Duration = Duration::from_millis(750);

    fn timed_receive(transport: &mut TcpTransport) -> (Vec<Envelope>, Duration) {
        let started = Instant::now();
        let received = transport.receive().unwrap();
        (received, started.elapsed())
    }

    fn deliver(address: &str, envelope: &Envelope) {
        let mut stream = TcpStream::connect(address).unwrap();
        stream.write_all(&envelope.to_json().unwrap()).unwrap();
        stream.write_all(b"\n").unwrap();
    }

    fn listener() -> (TcpListener, String) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        (listener, address)
    }

    /// Bob's side of the line with Alice, or hers with him.
    fn line(role: Role) -> Line {
        Line {
            own: identity(role),
            peer: identity(role.peer()).verifying_key().to_bytes(),
        }
    }

    /// The transport of a party that has no address of the peer, which calls it.
    fn listening(role: Role, listener: TcpListener) -> TcpTransport {
        TcpTransport::new(Some(listener), None, line(role)).unwrap()
    }

    fn receive_until(transport: &mut TcpTransport, count: usize) -> Vec<Envelope> {
        let mut received = Vec::new();
        for _ in 0..100 {
            received.extend(transport.receive().unwrap());
            if received.len() >= count {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        received
    }

    #[test]
    fn envelopes_wait_for_a_peer_that_starts_late() {
        // Reserve a port, then close it so the first call fails.
        let (reserved, bob_address) = listener();
        drop(reserved);
        let mut alice = caller(Role::Alice, &bob_address).retry_after(Duration::from_millis(200));
        let messages = messages(Role::Alice, 2);
        alice.send(&messages[0]).unwrap();
        alice.receive().unwrap();
        // The failed call is reported once.
        let problems = alice.take_problems();
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].starts_with(&format!("could not reach the peer at {bob_address}")));
        alice.send(&messages[1]).unwrap();
        // Messages delivered again while the peer cannot be reached are
        // kept once, and wait for the next try without connecting.
        for message in &messages {
            alice.send(message).unwrap();
            alice.receive().unwrap();
        }
        has_no_problem(&mut alice);

        let bob_listener = TcpListener::bind(&bob_address).unwrap();
        let mut bob = listening(Role::Bob, bob_listener);
        assert_eq!(bob.receive().unwrap(), []);
        // Once the pause is over, the next call on Alice's side delivers
        // both, in order, once.
        thread::sleep(Duration::from_millis(250));
        alice.receive().unwrap();
        assert_eq!(receive_until(&mut bob, 2), messages);
        assert_eq!(bob.receive().unwrap(), []);
    }

    /// A peer that cannot be reached costs a round at most one attempt:
    /// further rounds wait for the next try without connecting.
    #[test]
    fn an_unreachable_peer_costs_one_attempt() {
        // Nothing answers in TEST-NET-1; the connect fails or times out.
        let mut alice = caller(Role::Alice, "192.0.2.1:9");
        // Sealing signs and is slow in a debug build on a loaded machine,
        // so the envelopes are made before the clock starts: it times only
        // the transport.
        let messages = messages(Role::Alice, 20);
        let started = Instant::now();
        alice.send(&messages[0]).unwrap();
        alice.receive().unwrap();
        assert!(
            started.elapsed() < TIMEOUT + SLACK,
            "{:?}",
            started.elapsed()
        );
        let started = Instant::now();
        for envelope in &messages[1..] {
            alice.send(envelope).unwrap();
            alice.receive().unwrap();
        }
        assert!(started.elapsed() < SLACK, "{:?}", started.elapsed());
        assert_eq!(alice.take_problems().len(), 1);
    }

    /// Over its budget, an address's further connections give what they
    /// have sent without waiting, so many idle ones cannot hide a delivery.
    #[test]
    fn many_idle_connections_cannot_hide_a_delivery() {
        let (bob_listener, bob_address) = listener();
        let mut bob = listening(Role::Bob, bob_listener);
        // More than the two seconds a round reads would hold at ten
        // milliseconds each, and fewer than the listen backlog of 128.
        let _idle: Vec<_> = (0..120)
            .map(|_| TcpStream::connect(&bob_address).unwrap())
            .collect();
        let accept = envelope(Role::Bob, 0, Body::Accept {});
        deliver(&bob_address, &accept);
        thread::sleep(Duration::from_millis(100));
        let (received, took) = timed_receive(&mut bob);
        assert_eq!(received, [accept]);
        assert!(took < CONNECTION_BUDGET + SLACK, "the round took {took:?}");
    }

    /// One host's IPv6 addresses share a budget by their /64; IPv4 ones
    /// count each, and a mapped address counts as its IPv4 form.
    #[test]
    fn ipv6_addresses_share_a_budget_by_network() {
        use crate::runtime::tcp::budget_key;
        let key = |text: &str| budget_key(text.parse().unwrap());
        assert_eq!(key("2001:db8:1:2::1"), key("2001:db8:1:2:ffff::9"));
        assert_ne!(key("2001:db8:1:2::1"), key("2001:db8:1:3::1"));
        assert_ne!(key("192.0.2.1"), key("192.0.2.2"));
        assert_eq!(key("::ffff:192.0.2.1"), key("192.0.2.1"));
    }

    #[test]
    fn malformed_lines_are_skipped() {
        use std::io::Write;
        let (bob_listener, bob_address) = listener();
        let mut bob = listening(Role::Bob, bob_listener);
        let accept = envelope(Role::Bob, 0, Body::Accept {});
        let mut stream = std::net::TcpStream::connect(&bob_address).unwrap();
        stream.write_all(b"{not json}\n").unwrap();
        stream.write_all(&accept.to_json().unwrap()).unwrap();
        stream.write_all(b"\n").unwrap();
        drop(stream);
        assert_eq!(receive_until(&mut bob, 1), [accept]);
    }

    #[test]
    fn a_trickling_connection_cannot_stall_a_round() {
        let (bob_listener, bob_address) = listener();
        let mut bob = listening(Role::Bob, bob_listener);
        // One space every 200 ms, never a newline: each read succeeds well
        // within a per-call timeout.
        let stop = Arc::new(AtomicBool::new(false));
        let trickle = {
            let (stop, address) = (stop.clone(), bob_address.clone());
            thread::spawn(move || {
                let mut stream = TcpStream::connect(&address).unwrap();
                while !stop.load(Ordering::Relaxed) && stream.write_all(b" ").is_ok() {
                    thread::sleep(Duration::from_millis(200));
                }
            })
        };
        thread::sleep(Duration::from_millis(100));
        let (received, took) = timed_receive(&mut bob);
        assert_eq!(received, []);
        assert!(took < CONNECTION_BUDGET + SLACK, "the round took {took:?}");
        stop.store(true, Ordering::Relaxed);
        trickle.join().unwrap();

        let accept = envelope(Role::Bob, 0, Body::Accept {});
        deliver(&bob_address, &accept);
        assert_eq!(receive_until(&mut bob, 1), [accept]);
    }

    #[test]
    fn idle_connections_cannot_stall_a_round() {
        let (bob_listener, bob_address) = listener();
        let mut bob = listening(Role::Bob, bob_listener);
        let idle: Vec<_> = (0..IDLE)
            .map(|_| TcpStream::connect(&bob_address).unwrap())
            .collect();
        thread::sleep(Duration::from_millis(100));
        let (received, took) = timed_receive(&mut bob);
        assert_eq!(received, []);
        assert!(took < RECEIVE_BUDGET + SLACK, "the round took {took:?}");

        // Once they close, a genuine envelope gets through.
        drop(idle);
        let accept = envelope(Role::Bob, 0, Body::Accept {});
        deliver(&bob_address, &accept);
        assert_eq!(receive_until(&mut bob, 1), [accept]);
    }

    /// With an allow list, a delivery from any other address is closed
    /// unread, and one from an allowed address arrives.
    #[test]
    fn only_allowed_addresses_are_read() {
        let accept = envelope(Role::Bob, 0, Body::Accept {});
        let (bob_listener, bob_address) = listener();
        let elsewhere = "192.0.2.1".parse().unwrap();
        let mut bob = listening(Role::Bob, bob_listener).accept_only(vec![elsewhere]);
        deliver(&bob_address, &accept);
        thread::sleep(Duration::from_millis(100));
        let (received, took) = timed_receive(&mut bob);
        assert_eq!(received, []);
        assert!(took < REPEAT_BUDGET + SLACK, "the round took {took:?}");

        let (bob_listener, bob_address) = listener();
        let local = "127.0.0.1".parse().unwrap();
        let mut bob = listening(Role::Bob, bob_listener).accept_only(vec![elsewhere, local]);
        deliver(&bob_address, &accept);
        assert_eq!(receive_until(&mut bob, 1), [accept]);
    }

    /// On a dual-stack listener an IPv4 peer arrives under its IPv4-mapped
    /// IPv6 address, and still matches its IPv4 entry in the allow list.
    #[test]
    fn an_ipv4_peer_of_a_dual_stack_listener_matches_its_entry() {
        let Ok(listener) = TcpListener::bind("[::]:0") else {
            return;
        };
        let address = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        if TcpStream::connect(&address).is_err() {
            // The host keeps IPv6 sockets to IPv6.
            return;
        }
        let mut bob =
            listening(Role::Bob, listener).accept_only(vec!["127.0.0.1".parse().unwrap()]);
        let accept = envelope(Role::Bob, 0, Body::Accept {});
        deliver(&address, &accept);
        assert!(receive_until(&mut bob, 1).contains(&accept));
    }

    /// One connection that writes these.
    fn deliver_lines(address: &str, envelopes: &[Envelope]) {
        let mut stream = TcpStream::connect(address).unwrap();
        for envelope in envelopes {
            stream.write_all(&envelope.to_json().unwrap()).unwrap();
            stream.write_all(b"\n").unwrap();
        }
    }

    /// One connection gives at most [`MAX_LINES`] lines, and the bytes of
    /// that many full envelopes: a line it sends past them is not read.
    #[test]
    fn one_connection_gives_a_bounded_number_of_envelopes_and_bytes() {
        let accept = envelope(Role::Bob, 0, Body::Accept {});
        let (bob_listener, bob_address) = listener();
        let mut bob = listening(Role::Bob, bob_listener);
        deliver_lines(&bob_address, &messages(Role::Bob, MAX_LINES as u64 + 4));
        thread::sleep(Duration::from_millis(100));
        assert_eq!(bob.receive().unwrap().len(), MAX_LINES);

        let (bob_listener, bob_address) = listener();
        let mut bob = listening(Role::Bob, bob_listener);
        let line = accept.to_json().unwrap();
        let writer = thread::spawn(move || {
            let mut stream = TcpStream::connect(&bob_address).unwrap();
            // One line as long as every byte the connection may send, then
            // a genuine envelope.
            let junk = vec![b'x'; MAX_LINES * (MAX_ENVELOPE + 1)];
            let _ = stream.write_all(&junk);
            let _ = stream.write_all(b"\n");
            let _ = stream.write_all(&line);
            let _ = stream.write_all(b"\n");
        });
        thread::sleep(Duration::from_millis(100));
        assert_eq!(bob.receive().unwrap(), []);
        writer.join().unwrap();

        // Lines that hold no envelope count too, so empty ones cannot keep
        // a connection's reader parsing for its whole budget.
        let (bob_listener, bob_address) = listener();
        let mut bob = listening(Role::Bob, bob_listener);
        let mut line = accept.to_json().unwrap();
        line.push(b'\n');
        let mut stream = TcpStream::connect(&bob_address).unwrap();
        stream.write_all(&[b'\n'; MAX_LINES - 1]).unwrap();
        stream.write_all(&line).unwrap();
        stream.write_all(&line).unwrap();
        drop(stream);
        thread::sleep(Duration::from_millis(100));
        assert_eq!(bob.receive().unwrap(), [accept]);
    }

    /// One `receive` takes at most [`MAX_ENVELOPES`] envelopes. A connection
    /// it no longer has room for waits in the backlog for the next call,
    /// and one it has partial room for gives only that much.
    #[test]
    fn one_receive_takes_at_most_max_envelopes() {
        let full = MAX_ENVELOPES / MAX_LINES;
        let different = messages(Role::Bob, (MAX_ENVELOPES + MAX_LINES) as u64);
        let connections: Vec<_> = different.chunks(MAX_LINES).collect();
        let (bob_listener, bob_address) = listener();
        let mut bob = listening(Role::Bob, bob_listener);
        for connection in &connections {
            deliver_lines(&bob_address, connection);
        }
        thread::sleep(Duration::from_millis(100));
        assert_eq!(bob.receive().unwrap(), different[..MAX_ENVELOPES]);
        assert_eq!(bob.receive().unwrap(), different[MAX_ENVELOPES..]);

        let (bob_listener, bob_address) = listener();
        let mut bob = listening(Role::Bob, bob_listener);
        for connection in &connections[1..full] {
            deliver_lines(&bob_address, connection);
        }
        deliver_lines(&bob_address, &connections[0][..MAX_LINES - 6]);
        deliver_lines(&bob_address, connections[full]);
        thread::sleep(Duration::from_millis(100));
        assert_eq!(bob.receive().unwrap().len(), MAX_ENVELOPES);
    }

    /// Copies of what has come take no room, whoever sends them again. And a call
    /// is not answered if one of its messages found none, since the answer says
    /// that they have been taken.
    #[test]
    fn a_message_without_room_is_not_said_to_be_taken() {
        let (mut alice, address) = callee(Role::Alice);
        let mut bob = caller(Role::Bob, &address);
        let different = messages(Role::Bob, MAX_ENVELOPES as u64 + 1);
        for _ in 0..MAX_ENVELOPES {
            deliver_lines(&address, &different[..1]);
        }
        let (last, first) = different.split_last().unwrap();
        bob.send(last).unwrap();
        bob.receive().unwrap();
        thread::sleep(Duration::from_millis(100));
        let came = alice.receive().unwrap();
        assert_eq!(came, [first[0].clone(), last.clone()]);
        thread::sleep(Duration::from_millis(20));
        bob.receive().unwrap();
        assert_eq!(bob.undelivered(), Vec::<u64>::new());

        // One place is left for two messages of a call.
        for connection in first[1..].chunks(MAX_LINES) {
            deliver_lines(&address, connection);
        }
        bob.send(&first[0]).unwrap();
        bob.send(last).unwrap();
        bob.receive().unwrap();
        thread::sleep(Duration::from_millis(100));
        assert_eq!(alice.receive().unwrap().len(), MAX_ENVELOPES);
        thread::sleep(Duration::from_millis(20));
        bob.receive().unwrap();
        assert_eq!(bob.undelivered(), [0, MAX_ENVELOPES as u64]);
        thread::sleep(Duration::from_millis(20));
        assert_eq!(alice.receive().unwrap(), [first[0].clone(), last.clone()]);
    }

    /// Whoever reaches the port can send what looks like messages. What is not
    /// from the peer does not count, so that a genuine delivery behind it, even
    /// from the same address, arrives in the same round. The runtime holds its
    /// transport in a box.
    #[test]
    fn junk_from_one_address_cannot_hide_a_delivery() {
        let (bob_listener, bob_address) = listener();
        let bob = listening(Role::Bob, bob_listener);
        let mut bob: Box<dyn Transport> = Box::new(bob);
        let expected = terms();
        bob.only(Box::new(move |envelope| {
            envelope.open(&expected, Role::Bob).map(|_| ())
        }));
        let accept = envelope(Role::Bob, 0, Body::Accept {});
        let mut elsewhere = accept.clone();
        elsewhere.session[0] ^= 1;
        let mut forged = accept.clone();
        forged.signature[0] ^= 1;
        deliver_lines(&bob_address, &[forged]);
        let elsewhere = vec![elsewhere; MAX_LINES];
        // Many times what a call takes, and fewer than the backlog holds.
        for _ in 0..100 {
            deliver_lines(&bob_address, &elsewhere);
        }
        deliver(&bob_address, &accept);
        thread::sleep(Duration::from_millis(100));
        let started = Instant::now();
        assert_eq!(bob.receive().unwrap(), [accept]);
        assert!(started.elapsed() < RECEIVE_BUDGET + SLACK);
        let ignored = "ignored 1601 message(s), the first: its signature does not verify";
        assert_eq!(bob.take_problems(), [ignored]);
        assert_eq!(bob.receive().unwrap(), []);
        assert_eq!(bob.take_problems(), Vec::<String>::new());
    }

    /// A party that nobody can reach, and the address that it calls.
    fn caller(role: Role, peer: &str) -> TcpTransport {
        TcpTransport::new(None, Some(peer), line(role)).unwrap()
    }

    /// A party that listens, and where.
    fn callee(role: Role) -> (TcpTransport, String) {
        let (listener, address) = listener();
        (listening(role, listener), address)
    }

    /// A round of each party, one after the other, and what both received.
    fn rounds(one: &mut TcpTransport, other: &mut TcpTransport) -> [Vec<Envelope>; 2] {
        [one, other].map(|party| {
            // What the other one has just written is there.
            thread::sleep(Duration::from_millis(20));
            party.receive().unwrap()
        })
    }

    /// The messages of one role, in the order of their numbers.
    fn messages(role: Role, count: u64) -> Vec<Envelope> {
        let message = |sequence| envelope(role, sequence, Body::Accept {});
        (0..count).map(message).collect()
    }

    fn has_no_problem(party: &mut TcpTransport) {
        assert_eq!(party.take_problems(), Vec::<String>::new());
    }

    /// One party listens, the other has its address, and it does not matter which,
    /// or whether one of them, or each, does both. The messages of both cross
    /// within a few rounds, in order, and neither has any left.
    #[test]
    fn one_address_is_enough_for_both_directions() {
        for (caller_listens, callee_calls) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            for role in [Role::Alice, Role::Bob] {
                let ((own, own_address), (listener, address)) = (listener(), listener());
                let own = caller_listens.then_some(own);
                let mut caller = TcpTransport::new(own, Some(&address), line(role)).unwrap();
                // Without a listener, the callee calls in vain.
                let calls = callee_calls.then_some(own_address.as_str());
                let mut callee =
                    TcpTransport::new(Some(listener), calls, line(role.peer())).unwrap();
                assert_eq!(rounds(&mut caller, &mut callee), [vec![], vec![]]);

                let (his, hers) = (messages(role, 3), messages(role.peer(), 2));
                for envelope in &his {
                    caller.send(envelope).unwrap();
                }
                for envelope in &hers {
                    callee.send(envelope).unwrap();
                }
                assert_eq!(callee.undelivered(), [0, 1]);
                // The call that is open already has no message of his. He makes
                // another, and it brings him hers.
                let mut came = [vec![], vec![]];
                for _ in 0..4 {
                    let more = rounds(&mut caller, &mut callee);
                    for (came, more) in came.iter_mut().zip(more) {
                        came.extend(more);
                    }
                }
                // If both call, a message can come over both connections.
                let twice = caller_listens && callee_calls;
                for came in &mut came {
                    came.sort_by_key(|envelope| envelope.sequence);
                    came.dedup_by(|one, other| twice && one == other);
                }
                assert_eq!(came, [hers, his]);
                assert_eq!(caller.undelivered(), Vec::<u64>::new());
                assert_eq!(callee.undelivered(), Vec::<u64>::new());
                assert_eq!(rounds(&mut caller, &mut callee), [vec![], vec![]]);
                assert_eq!(caller.took, Vec::<u64>::new());
                has_no_problem(&mut caller);
                if caller_listens || !callee_calls {
                    has_no_problem(&mut callee);
                }
            }
        }
    }

    /// What is sent again each minute crosses again: a party that has been started
    /// again may have missed it.
    #[test]
    fn a_message_that_is_sent_again_crosses_again() {
        let (mut alice, address) = callee(Role::Alice);
        let mut bob = caller(Role::Bob, &address);
        let offer = messages(Role::Alice, 1);
        for _ in 0..3 {
            alice.send(&offer[0]).unwrap();
            alice.send(&offer[0]).unwrap();
            assert_eq!(alice.undelivered(), [0]);
            let mut came = Vec::new();
            for _ in 0..3 {
                came.extend(rounds(&mut bob, &mut alice)[0].clone());
            }
            assert_eq!(came, offer);
            assert_eq!(alice.undelivered(), Vec::<u64>::new());
        }
        // A caller that starts anew has none of them.
        alice.send(&offer[0]).unwrap();
        let mut bob = caller(Role::Bob, &address);
        rounds(&mut bob, &mut alice);
        assert_eq!(rounds(&mut bob, &mut alice)[0], offer);
    }

    /// The party that listens is not there, but something takes the connection
    /// in its place and ends it, as a tunnel does. The caller keeps its message,
    /// says what is wrong, and delivers it once there is somebody.
    #[test]
    fn a_tunnel_without_a_listener_loses_no_message() {
        let (tunnel, address) = listener();
        let mut bob = caller(Role::Bob, &address);
        let accept = messages(Role::Bob, 1);
        bob.send(&accept[0]).unwrap();
        for _ in 0..3 {
            bob.receive().unwrap();
            hang_up(tunnel.accept().unwrap().0);
        }
        bob.receive().unwrap();
        let problems = bob.take_problems();
        assert_eq!(problems.len(), 3);
        let ended = format!("the connection to {address} ended without an answer");
        assert!(problems[0].starts_with(&ended), "{problems:?}");
        assert_eq!(bob.undelivered(), [0]);

        let mut alice = listening(Role::Alice, tunnel);
        assert_eq!(alice.receive().unwrap(), accept);
        thread::sleep(Duration::from_millis(20));
        bob.receive().unwrap();
        assert_eq!(bob.undelivered(), Vec::<u64>::new());
    }

    /// End a connection as a tunnel does, once it has taken what has come. With
    /// unread bytes, it would be reset instead.
    fn hang_up(mut stream: TcpStream) {
        thread::sleep(Duration::from_millis(20));
        stream.set_nonblocking(true).unwrap();
        let _ = stream.read_to_end(&mut Vec::new());
        drop(stream);
        thread::sleep(Duration::from_millis(20));
    }

    /// Something that sends without an end in the place of an answer is not kept
    /// beyond what an answer can have.
    #[test]
    fn an_answer_without_an_end_is_given_up() {
        let (listener, address) = listener();
        let mut bob = caller(Role::Bob, &address);
        bob.receive().unwrap();
        let mut stream = listener.accept().unwrap().0;
        let sender = thread::spawn(move || {
            let junk = vec![b'x'; 2 * MAX_LINES * (MAX_ENVELOPE + 1)];
            let _ = stream.write_all(&junk);
            // It stays open.
            stream
        });
        let started = Instant::now();
        let mut problems = Vec::new();
        while problems.is_empty() && started.elapsed() < CALL_FOR / 2 {
            assert_eq!(bob.receive().unwrap(), []);
            problems = bob.take_problems();
            thread::sleep(Duration::from_millis(10));
        }
        let ended = format!("the connection to {address} ended without an answer (invalid data)");
        assert!(problems[0].starts_with(&ended), "{problems:?}");
        drop(sender.join().unwrap());
    }

    /// Half of an answer, and one that ends before its last line, count for
    /// nothing: the caller takes the whole one later.
    #[test]
    fn only_a_whole_answer_counts() {
        let (listener, address) = listener();
        let mut bob = caller(Role::Bob, &address);
        let mut offer = messages(Role::Alice, 1)[0].to_json().unwrap();
        offer.push(b'\n');
        bob.send(&messages(Role::Bob, 1)[0]).unwrap();
        bob.receive().unwrap();
        let mut stream = listener.accept().unwrap().0;
        stream.write_all(&offer).unwrap();
        thread::sleep(Duration::from_millis(20));
        assert_eq!(bob.receive().unwrap(), []);
        has_no_problem(&mut bob);
        hang_up(stream);
        assert_eq!(bob.receive().unwrap(), []);
        assert_eq!(bob.take_problems().len(), 1);
        assert_eq!((bob.undelivered(), bob.took.len()), (vec![0], 0));

        let mut stream = listener.accept().unwrap().0;
        stream.write_all(&offer).unwrap();
        stream.write_all(&ANSWERED[..5]).unwrap();
        thread::sleep(Duration::from_millis(20));
        assert_eq!(bob.receive().unwrap(), []);
        stream.write_all(&ANSWERED[5..]).unwrap();
        thread::sleep(Duration::from_millis(20));
        assert_eq!(bob.receive().unwrap().len(), 1);
        assert_eq!((bob.undelivered(), bob.took.len()), (vec![], 1));
    }

    /// A round of the caller does not wait for the other party, whose own
    /// rounds can take long. It makes no second call meanwhile, and after a while
    /// takes the first for lost.
    #[test]
    fn a_call_waits_without_holding_up_a_round() {
        let (listener, address) = listener();
        listener.set_nonblocking(true).unwrap();
        let mut bob = caller(Role::Bob, &address);
        bob.receive().unwrap();
        let first = listener.accept().unwrap();
        let started = Instant::now();
        for _ in 0..20 {
            bob.receive().unwrap();
        }
        assert!(started.elapsed() < SLACK, "{:?}", started.elapsed());
        assert!(listener.accept().is_err());
        has_no_problem(&mut bob);

        bob.calling.as_mut().unwrap().since -= CALL_FOR;
        bob.receive().unwrap();
        let problems = bob.take_problems();
        assert_eq!(
            problems,
            [format!("no answer from {address} for 20 s, calling again")]
        );
        assert!(listener.accept().is_ok());
        drop(first);
    }

    /// An unreachable party costs a caller one attempt in a while, too, and it
    /// says so without a message that waits.
    #[test]
    fn a_caller_pauses_after_a_failure() {
        let (reserved, address) = listener();
        drop(reserved);
        let mut bob = caller(Role::Bob, &address);
        for _ in 0..5 {
            bob.receive().unwrap();
        }
        let problems = bob.take_problems();
        assert_eq!(problems.len(), 1, "{problems:?}");
        let reached = format!("could not reach the peer at {address}: ");
        assert!(problems[0].starts_with(&reached));
        assert!(problems[0].ends_with("; next try in 15 s"), "{problems:?}");
        bob.send(&messages(Role::Bob, 1)[0]).unwrap();
        bob.retry_at = None;
        bob.receive().unwrap();
        let problems = bob.take_problems();
        let waits = "; 1 message(s) wait, next try in 15 s";
        assert!(problems[0].ends_with(waits), "{problems:?}");
    }

    /// The messages tell who swaps what. Only the peer's own call is answered:
    /// no stranger's, none that is meant for another party, and no connection
    /// without one.
    #[test]
    fn only_the_peer_is_told_anything() {
        let (mut alice, address) = callee(Role::Alice);
        alice.send(&messages(Role::Alice, 1)[0]).unwrap();
        let key = |seed| ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let stranger = Line {
            own: key(0x77),
            peer: line(Role::Bob).peer,
        };
        let misdirected = Line {
            own: identity(Role::Bob),
            peer: key(0x77).verifying_key().to_bytes(),
        };
        let mut answered = |line: Option<Line>| {
            let mut stream = TcpStream::connect(&address).unwrap();
            if let Some(line) = &line {
                let call = serde_json::to_vec(&Call::sign(line, vec![])).unwrap();
                stream.write_all(&call).unwrap();
            }
            stream.write_all(b"\n").unwrap();
            stream.shutdown(std::net::Shutdown::Write).unwrap();
            thread::sleep(Duration::from_millis(20));
            alice.receive().unwrap();
            let mut answer = Vec::new();
            stream.read_to_end(&mut answer).unwrap();
            (answer.len(), alice.take_problems())
        };
        let ignored = |why| vec![format!("ignored 1 message(s), the first: {why}")];
        assert_eq!(answered(None), (0, vec![]));
        let sender = ignored("it is not from the peer");
        assert_eq!(answered(Some(stranger)), (0, sender));
        let signature = ignored("its signature does not verify");
        assert_eq!(answered(Some(misdirected)), (0, signature));
        let (length, problems) = answered(Some(line(Role::Bob)));
        assert!(length > ANSWERED.len());
        assert_eq!(problems, Vec::<String>::new());
        assert_eq!(alice.undelivered(), [0]);
    }

    /// The peer calls and reads nothing of a long answer. That holds up a round
    /// no longer than any other connection.
    #[test]
    fn a_caller_that_does_not_read_cannot_stall_a_round() {
        let (mut alice, address) = callee(Role::Alice);
        for envelope in messages(Role::Alice, 9) {
            alice.send(&envelope).unwrap();
        }
        // More than the sockets of a connection hold.
        for message in &mut alice.outbox {
            message.line = vec![b' '; 4 << 20];
        }
        let mut stream = TcpStream::connect(&address).unwrap();
        let call = Call::sign(&line(Role::Bob), vec![]);
        stream
            .write_all(&serde_json::to_vec(&call).unwrap())
            .unwrap();
        stream.write_all(b"\n").unwrap();
        thread::sleep(Duration::from_millis(20));
        let (_, took) = timed_receive(&mut alice);
        assert!(took >= CONNECTION_BUDGET / 2, "it waited for {took:?} only");
        assert!(took < CONNECTION_BUDGET + SLACK, "the round took {took:?}");
        assert_eq!(alice.undelivered().len(), 9);
    }

    /// The party that listens reads each round, also when it waits for nothing,
    /// so that its peer gets its messages. It keeps one copy of what comes.
    #[test]
    fn an_exchange_keeps_what_comes_for_later() {
        let (mut alice, address) = callee(Role::Alice);
        let mut bob = caller(Role::Bob, &address);
        let accept = messages(Role::Bob, 1);
        for _ in 0..3 {
            bob.send(&accept[0]).unwrap();
            bob.exchange().unwrap();
            thread::sleep(Duration::from_millis(20));
            alice.exchange().unwrap();
            thread::sleep(Duration::from_millis(20));
            bob.exchange().unwrap();
            assert_eq!(bob.undelivered(), Vec::<u64>::new());
        }
        assert_eq!(alice.receive().unwrap(), accept);
        assert_eq!(alice.receive().unwrap(), []);
    }

    /// The peer sends its messages again each minute, also while this party asks
    /// for none. It still says each time that it has them, so that none of them
    /// waits at the peer for good.
    #[test]
    fn a_copy_is_said_to_be_taken_too() {
        let (mut alice, address) = callee(Role::Alice);
        let mut bob = caller(Role::Bob, &address);
        let offers = messages(Role::Alice, 2);
        for _ in 0..3 {
            for offer in &offers {
                alice.send(offer).unwrap();
            }
            for _ in 0..3 {
                bob.exchange().unwrap();
                thread::sleep(Duration::from_millis(20));
                alice.exchange().unwrap();
                thread::sleep(Duration::from_millis(20));
            }
            assert_eq!(alice.undelivered(), Vec::<u64>::new());
        }
        assert_eq!(bob.receive().unwrap(), offers);
    }

    /// Both parties send, listen, call and start again in any order, and a message
    /// that is received may come again. In the end each has all of the other's
    /// messages, and neither has one left. They come in their order, unless a party
    /// starts again that has not looked at one yet: that one comes again later.
    #[test]
    fn every_message_arrives_whatever_the_order_of_rounds_and_restarts() {
        for seed in 0..32_u64 {
            // Knuth's multiplicative generator: the same schedules each time.
            let mut state = seed;
            let mut one_of = |count: u64| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                (state >> 33) % count
            };
            let addresses = [listener().1, listener().1];
            // Alice listens, or Bob does, or both.
            let listens = [seed % 3 != 1, seed % 3 != 0];
            let start = |who: usize| {
                let own = listens[who].then(|| TcpListener::bind(&addresses[who]).unwrap());
                let peer = listens[1 - who].then_some(addresses[1 - who].as_str());
                TcpTransport::new(own, peer, line([Role::Alice, Role::Bob][who]))
                    .unwrap()
                    .retry_after(Duration::ZERO)
            };
            let all = [Role::Alice, Role::Bob].map(|role| messages(role, 5));
            let (mut sent, mut restarted) = ([0; 2], [false; 2]);
            let mut parties = [Some(start(0)), Some(start(1))];
            let mut got: [Vec<Envelope>; 2] = [vec![], vec![]];
            for _ in 0..60 {
                let who = one_of(2) as usize;
                let party = parties[who].as_mut().unwrap();
                match one_of(8) {
                    0 | 1 if sent[who] < all[who].len() => {
                        party.send(&all[who][sent[who]]).unwrap();
                        sent[who] += 1;
                    }
                    2 => party.exchange().unwrap(),
                    3 => {
                        // What it had not received is lost with it.
                        restarted[who] = true;
                        parties[who] = None;
                        parties[who] = Some(start(who));
                        for message in &all[who][..sent[who]] {
                            parties[who].as_mut().unwrap().send(message).unwrap();
                        }
                    }
                    _ => got[who].extend(party.receive().unwrap()),
                }
            }
            // All goes out again each minute. The first time, the call of a party
            // that has started again since can still say that it has a message.
            for _ in 0..2 {
                for (party, messages) in parties.iter_mut().zip(&all) {
                    for message in messages {
                        party.as_mut().unwrap().send(message).unwrap();
                    }
                }
                for _ in 0..6 {
                    for (party, got) in parties.iter_mut().zip(&mut got) {
                        thread::sleep(Duration::from_millis(5));
                        got.extend(party.as_mut().unwrap().receive().unwrap());
                    }
                }
            }
            for (who, came) in got.iter().enumerate() {
                let mut first: Vec<u64> = Vec::new();
                for sequence in came.iter().map(|envelope| envelope.sequence) {
                    if !first.contains(&sequence) {
                        first.push(sequence);
                    }
                }
                if restarted[who] {
                    first.sort();
                }
                assert_eq!(first, [0, 1, 2, 3, 4], "seed {seed}");
                let left = parties[who].as_ref().unwrap().undelivered();
                assert_eq!(left, Vec::<u64>::new(), "seed {seed}");
            }
        }
    }

    /// What is taken back does not go out until it is sent again.
    #[test]
    fn a_message_taken_back_stays() {
        let (mut alice, address) = callee(Role::Alice);
        let mut bob = caller(Role::Bob, &address);
        let offers = messages(Role::Alice, 2);
        for offer in &offers {
            alice.send(offer).unwrap();
        }
        let mut alice: Box<dyn Transport> = Box::new(alice);
        assert_eq!(alice.undelivered(), [0, 1]);
        alice.take_back(1);
        let mut round = |alice: &mut Box<dyn Transport>| {
            bob.receive().unwrap();
            thread::sleep(Duration::from_millis(20));
            alice.exchange().unwrap();
            thread::sleep(Duration::from_millis(20));
            bob.receive().unwrap()
        };
        assert_eq!(round(&mut alice), offers[..1]);
        alice.send(&offers[1]).unwrap();
        assert_eq!(round(&mut alice), offers[1..]);
    }

    /// A party that is done answers until the peer has its last message, and not
    /// for ever.
    #[test]
    fn a_party_that_is_done_waits_for_its_last_message_to_be_taken() {
        let (mut alice, address) = callee(Role::Alice);
        let abort = messages(Role::Alice, 1);
        alice.send(&abort[0]).unwrap();
        let bob = thread::spawn(move || {
            let mut bob = caller(Role::Bob, &address);
            let came = receive_until(&mut bob, 1);
            thread::sleep(Duration::from_millis(100));
            bob.receive().unwrap();
            thread::sleep(Duration::from_millis(500));
            came
        });
        let mut alice: Box<dyn Transport> = Box::new(alice);
        let started = Instant::now();
        alice.finish();
        assert!(started.elapsed() < FINISH_FOR - SLACK);
        assert_eq!(alice.undelivered(), Vec::<u64>::new());
        assert_eq!(bob.join().unwrap(), abort);
        // So does one that has to call, although its last try has just failed.
        let (listener, address) = listener();
        let mut bob = caller(Role::Bob, &address);
        let abort = messages(Role::Bob, 1);
        bob.send(&abort[0]).unwrap();
        bob.retry_at = Some(Instant::now() + FINISH_FOR);
        let alice = thread::spawn(move || receive_until(&mut listening(Role::Alice, listener), 1));
        let started = Instant::now();
        bob.finish();
        assert!(started.elapsed() < FINISH_FOR - SLACK);
        assert_eq!(bob.undelivered(), Vec::<u64>::new());
        assert_eq!(alice.join().unwrap(), abort);
        // With nothing that waits, it ends at once.
        let started = Instant::now();
        bob.finish();
        assert!(started.elapsed() < SLACK);
    }

    /// Messages that wait for a call which does not come are worth a word, but
    /// not at once.
    #[test]
    fn a_peer_that_does_not_call_is_noted_after_a_while() {
        let (mut alice, address) = callee(Role::Alice);
        alice.receive().unwrap();
        assert_eq!(alice.quiet_since, None);
        alice.send(&messages(Role::Alice, 1)[0]).unwrap();
        alice.receive().unwrap();
        has_no_problem(&mut alice);
        let since = alice.quiet_since.unwrap() - QUIET_AFTER;
        alice.quiet_since = Some(since);
        alice.receive().unwrap();
        let waits = "1 message(s) wait until the peer connects to this address";
        assert_eq!(alice.take_problems(), [waits]);

        let mut bob = caller(Role::Bob, &address);
        rounds(&mut bob, &mut alice);
        has_no_problem(&mut alice);
        rounds(&mut bob, &mut alice);
        has_no_problem(&mut alice);
        assert_eq!(alice.quiet_since, None);
    }

    /// A party that listens and has an address of the peer as well still answers
    /// a peer that only calls.
    #[test]
    fn a_party_with_both_answers_calls_too() {
        let (reserved, nowhere) = listener();
        drop(reserved);
        let (listener, address) = listener();
        let line = line(Role::Alice);
        let mut alice = TcpTransport::new(Some(listener), Some(&nowhere), line).unwrap();
        let offer = messages(Role::Alice, 1);
        alice.send(&offer[0]).unwrap();
        let mut bob = caller(Role::Bob, &address);
        rounds(&mut bob, &mut alice);
        assert_eq!(rounds(&mut bob, &mut alice)[0], offer);
        assert_eq!(alice.undelivered(), Vec::<u64>::new());
    }

    #[test]
    fn a_transport_needs_an_address() {
        assert!(TcpTransport::new(None, None, line(Role::Bob)).is_err());
    }

    /// Idle connections from one address use up only that address's read
    /// budget. A genuine delivery queued behind them, even from the same
    /// address, arrives in the same round.
    #[test]
    fn idle_connections_cannot_hide_a_delivery_behind_them() {
        let (bob_listener, bob_address) = listener();
        let mut bob = listening(Role::Bob, bob_listener);
        let _idle: Vec<_> = (0..IDLE)
            .map(|_| TcpStream::connect(&bob_address).unwrap())
            .collect();
        let accept = envelope(Role::Bob, 0, Body::Accept {});
        deliver(&bob_address, &accept);
        thread::sleep(Duration::from_millis(100));
        let (received, took) = timed_receive(&mut bob);
        assert_eq!(received, [accept]);
        assert!(
            took < CONNECTION_BUDGET + REPEAT_BUDGET * IDLE as u32 + SLACK,
            "the round took {took:?}"
        );
    }
}

mod rounds {
    use crate::{
        btc::BitcoinRpcError,
        nom::client::NomError,
        runtime::{RuntimeError, attempt},
        session::{Action, Watch, journal::JournalError},
    };

    fn actions() -> Vec<Action> {
        vec![Action::Watch(Watch::Peer); 3]
    }

    #[test]
    fn a_node_error_fails_one_action_not_the_round() {
        let mut trouble = None;
        let mut calls = 0;
        let changed = attempt(actions(), false, &mut trouble, |_| {
            calls += 1;
            match calls {
                1 => Err(RuntimeError::Chain(NomError::Response)),
                2 => Ok(false),
                _ => Ok(true),
            }
        });
        assert!(changed.unwrap());
        assert_eq!(calls, 3);
        assert!(matches!(trouble, Some(RuntimeError::Chain(_))));

        // Every action still runs, and the first node error is kept.
        let mut calls = 0;
        let changed = attempt(actions(), false, &mut trouble, |_| {
            calls += 1;
            Err(RuntimeError::Bitcoin(BitcoinRpcError::Response))
        });
        assert!(!changed.unwrap());
        assert_eq!(calls, 3);
        assert!(matches!(trouble, Some(RuntimeError::Chain(_))));
    }

    /// That a node has not been checked yet says nothing by itself: any
    /// other error of the round takes its place, and none gives way to it.
    #[test]
    fn an_unchecked_node_hides_no_other_error() {
        for unchecked_first in [true, false] {
            let mut trouble = None;
            let mut calls = 0;
            let changed = attempt(actions(), false, &mut trouble, |_| {
                calls += 1;
                Err(if (calls == 1) == unchecked_first {
                    RuntimeError::Unchecked
                } else {
                    RuntimeError::Plasma
                })
            });
            assert!(!changed.unwrap());
            assert!(matches!(trouble, Some(RuntimeError::Plasma)));
        }
    }

    /// A step that cannot be built ends a run with nothing at stake. Later
    /// it must not keep the party from the step that takes its funds back.
    /// A journal that it cannot go on with, and a node that it may not use, end
    /// every run.
    #[test]
    fn any_other_error_stops_a_party_with_nothing_at_stake() {
        let mut trouble = None;
        let mut calls = 0;
        let result = attempt(actions(), false, &mut trouble, |_| {
            calls += 1;
            Err(RuntimeError::Keys)
        });
        assert!(matches!(result, Err(RuntimeError::Keys)));
        assert_eq!(calls, 1);
        assert!(trouble.is_none());

        let mut calls = 0;
        let result = attempt(actions(), true, &mut trouble, |_| {
            calls += 1;
            Err(RuntimeError::Keys)
        });
        assert!(!result.unwrap());
        assert_eq!(calls, 3);
        assert!(matches!(trouble.take(), Some(RuntimeError::Keys)));

        type Failure = fn() -> RuntimeError;
        let ends: [Failure; 5] = [
            || RuntimeError::Journal(JournalError::Full),
            || RuntimeError::Journal(JournalError::Invalid),
            || RuntimeError::ChainWatch,
            || RuntimeError::Network,
            || RuntimeError::BitcoinVersion(270_000),
        ];
        for error in ends {
            let mut calls = 0;
            let result = attempt(actions(), true, &mut trouble, |_| {
                calls += 1;
                Err(error())
            });
            assert!(result.is_err());
            assert_eq!(calls, 1);
        }
        // A full disk holds up what has to be written first. It ends a party that
        // has nothing at stake, and no other.
        fn full() -> std::io::Error {
            std::io::ErrorKind::StorageFull.into()
        }
        let passes: [Failure; 2] = [
            || RuntimeError::Journal(JournalError::Storage(full())),
            || RuntimeError::ChainWatchFile(full()),
        ];
        for error in passes {
            for at_stake in [false, true] {
                let mut trouble = None;
                let mut calls = 0;
                let result = attempt(actions(), at_stake, &mut trouble, |_| {
                    calls += 1;
                    Err(error())
                });
                assert_eq!(result.is_ok(), at_stake);
                assert_eq!(calls, if at_stake { 3 } else { 1 });
            }
        }
        assert!(!RuntimeError::Keys.is_transient());
        assert!(RuntimeError::Chain(NomError::Response).is_transient());
    }

    /// A block the account cannot pay for yet fails only its own action,
    /// like a node error, and the round reports it. Work this round did not
    /// find skips its action without an error: the next round goes on.
    #[test]
    fn a_block_without_plasma_fails_one_action() {
        for (error, reported) in [(RuntimeError::Plasma, true), (RuntimeError::Work, false)] {
            assert!(error.fails_one_action() && !error.is_transient());
            let mut trouble = None;
            let mut calls = 0;
            let mut first = Some(error);
            let changed = attempt(actions(), false, &mut trouble, |_| {
                calls += 1;
                first.take().map_or(Ok(false), Err)
            });
            assert!(!changed.unwrap());
            assert_eq!(calls, 3);
            assert_eq!(matches!(trouble, Some(RuntimeError::Plasma)), reported);
            assert_eq!(trouble.is_some(), reported);
        }
        assert!(!RuntimeError::Keys.fails_one_action());
    }
}

mod chain_clock {
    use crate::{
        runtime::chain_permits,
        session::{
            LegId, Publish, Role, Witness,
            agreement::Terms,
            tests::{
                E_LONG, E_SHORT, LONG_ID, SHORT_ID, agreement, bitcoin_swap::bitcoin_agreement,
            },
        },
    };

    #[test]
    fn reclaims_wait_for_the_chain_to_reach_the_expiry() {
        let terms = Terms::V1a(agreement());
        for (leg, id, expiry) in [
            (LegId::Long, LONG_ID, E_LONG),
            (LegId::Short, SHORT_ID, E_SHORT),
        ] {
            let reclaim = Publish::Reclaim { leg, entry_id: id };
            for role in [Role::Alice, Role::Bob] {
                assert!(!chain_permits(&terms, role, reclaim, expiry - 1));
                assert!(chain_permits(&terms, role, reclaim, expiry));
            }
        }
        let bitcoin = bitcoin_agreement();
        let expiry = bitcoin.nom.expiry;
        let terms = Terms::V1b(bitcoin);
        let reclaim = Publish::Reclaim {
            leg: LegId::Short,
            entry_id: SHORT_ID,
        };
        assert!(!chain_permits(&terms, Role::Bob, reclaim, expiry - 1));
        assert!(chain_permits(&terms, Role::Bob, reclaim, expiry));
    }

    /// Once the contract refuses each Unlock of hers, his message gives nothing away.
    /// In v1b he needs nothing of it.
    #[test]
    fn an_entry_is_out_of_her_reach_only_in_v1a_and_past_its_expiry() {
        let (v1a, v1b) = (agreement(), bitcoin_agreement());
        let over = v1a.reclaim_from(LegId::Short);
        assert!(over > v1a.short.expiry);
        let v1a = Terms::V1a(v1a);
        assert!(!crate::runtime::is_out_of_her_reach(&v1a, over - 1));
        assert!(crate::runtime::is_out_of_her_reach(&v1a, over));
        let later = v1b.reclaim_from() + 1_000;
        assert!(!crate::runtime::is_out_of_her_reach(
            &Terms::V1b(v1b),
            later
        ));
    }

    /// A Create goes out before the funder's deadline, and again from the
    /// entry's expiry on, when the contract refuses and refunds it; never
    /// in between.
    #[test]
    fn funders_create_only_before_their_deadline_or_from_the_expiry() {
        let create = |leg| Publish::Create { leg };
        let v1a = agreement();
        let (alice_by, bob_by) = (v1a.alice_fund_deadline(), v1a.bob_fund_deadline());
        let terms = Terms::V1a(v1a);
        for (role, leg, by, expiry) in [
            (Role::Alice, LegId::Long, alice_by, E_LONG),
            (Role::Bob, LegId::Short, bob_by, E_SHORT),
        ] {
            assert!(by < expiry);
            assert!(!chain_permits(&terms, role, create(leg), expiry - 1));
            assert!(chain_permits(&terms, role, create(leg), expiry));
        }
        assert!(chain_permits(
            &terms,
            Role::Alice,
            create(LegId::Long),
            alice_by - 1
        ));
        assert!(!chain_permits(
            &terms,
            Role::Alice,
            create(LegId::Long),
            alice_by
        ));
        assert!(chain_permits(
            &terms,
            Role::Bob,
            create(LegId::Short),
            bob_by - 1
        ));
        assert!(!chain_permits(
            &terms,
            Role::Bob,
            create(LegId::Short),
            bob_by
        ));

        let v1b = bitcoin_agreement();
        let (by, expiry) = (v1b.bob_fund_deadline(), v1b.nom.expiry);
        let terms = Terms::V1b(v1b);
        assert!(chain_permits(
            &terms,
            Role::Bob,
            create(LegId::Short),
            by - 1
        ));
        assert!(!chain_permits(&terms, Role::Bob, create(LegId::Short), by));
        assert!(!chain_permits(
            &terms,
            Role::Bob,
            create(LegId::Short),
            expiry - 1
        ));
        assert!(chain_permits(
            &terms,
            Role::Bob,
            create(LegId::Short),
            expiry
        ));
    }

    #[test]
    fn alice_unlocks_only_while_the_chain_is_before_her_deadline() {
        let unlock = |leg, entry_id, witness| Publish::Unlock {
            leg,
            entry_id,
            witness,
        };
        let v1a = agreement();
        let deadline = v1a.alice_unlock_deadline();
        let terms = Terms::V1a(v1a);
        let short = unlock(LegId::Short, SHORT_ID, Witness::Signature([0; 64]));
        assert!(chain_permits(&terms, Role::Alice, short, deadline - 1));
        assert!(!chain_permits(&terms, Role::Alice, short, deadline));
        // Bob's Unlock reveals nothing new: the chain's time never holds it.
        let long = unlock(LegId::Long, LONG_ID, Witness::Signature([0; 64]));
        assert!(chain_permits(&terms, Role::Bob, long, E_LONG + 1_000));

        let v1b = bitcoin_agreement();
        let deadline = v1b.alice_unlock_deadline();
        let terms = Terms::V1b(v1b);
        let nom = unlock(LegId::Short, SHORT_ID, Witness::Scalar);
        assert!(chain_permits(&terms, Role::Alice, nom, deadline - 1));
        assert!(!chain_permits(&terms, Role::Alice, nom, deadline));
    }
}

mod unlocks {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use serde_json::{json, value::to_raw_value};

    use crate::{
        nom::{
            Address, PLASMA_CONTRACT, PTLC_CONTRACT,
            abi::{self, PointType},
            client::{Confirmation, ObservedBlock},
            encode,
        },
        runtime::unlock_event,
        session::{
            Event, LegId,
            tests::{ALICE_ACCOUNT, LONG_ID, SHORT_ID},
        },
    };

    fn send(from: Address, to: Address, data: &[u8]) -> ObservedBlock {
        block(2, from, to, data)
    }

    fn block(block_type: u64, from: Address, to: Address, data: &[u8]) -> ObservedBlock {
        let block = json!({
            "blockType": block_type,
            "address": encode::address(&from),
            "toAddress": encode::address(&to),
            "amount": "0",
            "data": STANDARD.encode(data),
        });
        ObservedBlock {
            hash: [0x44; 32],
            height: 7,
            confirmation: None,
            json: to_raw_value(&block).unwrap(),
        }
    }

    fn sender(event: Option<Event>) -> Option<Address> {
        match event? {
            Event::UnlockSend { sender, .. } => Some(sender),
            _ => None,
        }
    }

    /// Bob learns `t` from an Unlock at any depth. It counts as confirmed,
    /// which holds back his Reclaim, only once no shallower reorganization
    /// can drop it.
    #[test]
    fn an_unlock_counts_as_confirmed_at_the_agreed_depth() {
        let data = abi::unlock(&SHORT_ID, PointType::Bip340, &[0x55; 64]).unwrap();
        let mut unlock = send(ALICE_ACCOUNT, PTLC_CONTRACT, &data);
        for (confirmations, expected) in [(None, None), (Some(1), None), (Some(2), Some(1_000))] {
            unlock.confirmation = confirmations.map(|confirmations| Confirmation {
                confirmations,
                momentum_height: 10,
                momentum_hash: [0x10; 32],
                momentum_timestamp: 1_000,
            });
            match unlock_event(LegId::Short, &SHORT_ID, &unlock, 2) {
                Some(Event::UnlockSend { confirmed_at, .. }) => {
                    assert_eq!(confirmed_at, expected, "{confirmations:?}");
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// A ProxyUnlock may come from any account, so the runtime reports it
    /// whoever sent it; the session decides whether it pays Alice.
    #[test]
    fn any_account_s_unlock_of_the_entry_is_reported() {
        let relayer = [
            0x00, 0x3c, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
        ];
        let witness = [0x55; 64];
        let proxy =
            abi::proxy_unlock(&SHORT_ID, &ALICE_ACCOUNT, PointType::Bip340, &witness).unwrap();
        let unlock = abi::unlock(&SHORT_ID, PointType::Bip340, &witness).unwrap();
        let event =
            |from, to, data: &[u8]| unlock_event(LegId::Short, &SHORT_ID, &send(from, to, data), 1);
        assert_eq!(sender(event(relayer, PTLC_CONTRACT, &proxy)), Some(relayer));
        assert_eq!(
            sender(event(ALICE_ACCOUNT, PTLC_CONTRACT, &proxy)),
            Some(ALICE_ACCOUNT)
        );
        assert_eq!(
            sender(event(relayer, PTLC_CONTRACT, &unlock)),
            Some(relayer)
        );
        // Another contract, another entry or another method is no unlock.
        assert!(event(relayer, PLASMA_CONTRACT, &proxy).is_none());
        let other =
            abi::proxy_unlock(&LONG_ID, &ALICE_ACCOUNT, PointType::Bip340, &witness).unwrap();
        assert!(event(relayer, PTLC_CONTRACT, &other).is_none());
        assert!(event(ALICE_ACCOUNT, PTLC_CONTRACT, &abi::reclaim(&SHORT_ID)).is_none());
        // Only a user send calls the contract: a block of another type with
        // the same fields is no unlock.
        for block_type in [1, 3, 4, 5] {
            let block = block(block_type, relayer, PTLC_CONTRACT, &proxy);
            assert!(unlock_event(LegId::Short, &SHORT_ID, &block, 1).is_none());
        }
    }
}

mod entries {
    use serde_json::value::to_raw_value;

    use crate::{
        nom::client::{Confirmation, ObservedBlock},
        runtime::deep_enough,
    };

    fn create(confirmations: Option<u64>) -> ObservedBlock {
        ObservedBlock {
            hash: [0x51; 32],
            height: 3,
            confirmation: confirmations.map(|confirmations| Confirmation {
                confirmations,
                momentum_height: 10,
                momentum_hash: [0x10; 32],
                momentum_timestamp: 1_000,
            }),
            json: to_raw_value(&serde_json::json!({})).unwrap(),
        }
    }

    /// The contract shows an entry before any momentum holds its Create.
    /// It counts only once the Create has the agreement's confirmations.
    #[test]
    fn an_entry_counts_once_its_create_is_deep_enough() {
        assert!(!deep_enough(None, 1));
        assert!(!deep_enough(Some(&create(None)), 1));
        assert!(!deep_enough(Some(&create(Some(1))), 2));
        assert!(deep_enough(Some(&create(Some(2))), 2));
        assert!(deep_enough(Some(&create(Some(9))), 2));
    }
}

mod verdicts {
    use serde_json::{Value, json, value::to_raw_value};

    use crate::{
        nom::{
            Address, PTLC_CONTRACT,
            client::{Confirmation, ObservedBlock},
            encode,
        },
        runtime::reclaim_verdict,
    };

    const FUNDER: Address = [
        0x00, 0x61, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
    ];
    const OTHER: Address = [
        0x00, 0x62, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
    ];

    fn reclaim(confirmed: bool, paired: Value) -> ObservedBlock {
        ObservedBlock {
            hash: [0x63; 32],
            height: 4,
            confirmation: confirmed.then_some(Confirmation {
                confirmations: 1,
                momentum_height: 10,
                momentum_hash: [0x10; 32],
                momentum_timestamp: 1_000,
            }),
            json: to_raw_value(&json!({
                "address": encode::address(&FUNDER),
                "toAddress": encode::address(&PTLC_CONTRACT),
                "amount": "0",
                "pairedAccountBlock": paired,
            }))
            .unwrap(),
        }
    }

    fn receive(descendants: Value) -> Value {
        json!({"blockType": 5, "descendantBlocks": descendants})
    }

    fn payout(to: Address, amount: &str) -> Value {
        json!({"toAddress": encode::address(&to), "amount": amount})
    }

    /// The contract's receive block shows whether it executed the Reclaim:
    /// only an executed Reclaim pays the funder.
    #[test]
    fn the_contract_s_receive_decides_the_reclaim() {
        let funder = encode::address(&FUNDER);
        let verdict = |block: Option<&ObservedBlock>| reclaim_verdict(block, &funder);
        let paid = receive(json!([payout(FUNDER, "100000000")]));
        assert_eq!(verdict(Some(&reclaim(true, paid))), Some(true));
        // A receive that sends nothing back refused the call.
        assert_eq!(
            verdict(Some(&reclaim(true, receive(json!([]))))),
            Some(false)
        );
        assert_eq!(
            verdict(Some(&reclaim(true, receive(json!([payout(OTHER, "5")]))))),
            Some(false)
        );
        assert_eq!(
            verdict(Some(&reclaim(true, receive(json!([payout(FUNDER, "0")]))))),
            Some(false)
        );
        // A confirmed Reclaim that the contract has not received yet.
        assert_eq!(verdict(Some(&reclaim(true, Value::Null))), None);
        // Once the entry is gone, a Reclaim that the node dropped or has not
        // confirmed can only be refused.
        assert_eq!(verdict(Some(&reclaim(false, Value::Null))), Some(false));
        assert_eq!(verdict(None), Some(false));
    }
}

mod tails {
    use serde_json::{json, value::to_raw_value};

    use crate::{
        nom::client::{Confirmation, ObservedBlock},
        runtime::{SCAN_PAGE, unconfirmed_tail},
    };

    /// A chain of `length` blocks whose first `confirmed` are confirmed.
    fn chain(length: u64, confirmed: u64) -> impl Fn(u64, u64) -> Vec<ObservedBlock> {
        move |start, count| {
            (start..(start + count).min(length + 1))
                .map(|height| ObservedBlock {
                    hash: [0x70; 32],
                    height,
                    confirmation: (height <= confirmed).then_some(Confirmation {
                        confirmations: 1,
                        momentum_height: 10,
                        momentum_hash: [0x10; 32],
                        momentum_timestamp: 1_000,
                    }),
                    json: to_raw_value(&json!({})).unwrap(),
                })
                .collect()
        }
    }

    fn tail(length: u64, confirmed: u64) -> (u64, Vec<(u64, u64)>) {
        let blocks = chain(length, confirmed);
        let mut reads = Vec::new();
        let start = unconfirmed_tail(Some(length).filter(|length| *length > 0), |start, count| {
            reads.push((start, count));
            Ok::<_, ()>(blocks(start, count))
        })
        .unwrap();
        (start, reads)
    }

    /// A restart reads only the unconfirmed top of a long chain, a page at a
    /// time from the frontier down.
    #[test]
    fn a_scan_starts_at_the_unconfirmed_top_of_the_chain() {
        // Every block confirmed: start after the frontier, with one read.
        assert_eq!(
            tail(10_000, 10_000),
            (10_001, vec![(10_000 - SCAN_PAGE + 1, SCAN_PAGE)])
        );
        // Three unconfirmed blocks on top.
        assert_eq!(tail(10_000, 9_997).0, 9_998);
        // More unconfirmed blocks than one page.
        let (start, reads) = tail(10_000, 9_900);
        assert_eq!(start, 9_901);
        assert_eq!(reads.len(), 2);
        // Nothing confirmed, or no chain at all: from the first block.
        assert_eq!(tail(100, 0).0, 1);
        assert_eq!(tail(0, 0), (1, vec![]));
        assert_eq!(tail(1, 1).0, 2);
        // An error stops the search.
        assert_eq!(
            unconfirmed_tail(Some(5), |_, _| Err::<Vec<_>, _>("down")),
            Err("down")
        );
    }
}

mod redelivery {
    use crate::runtime::{REDELIVER_AFTER, redelivery_due};

    /// Every journaled message goes out again once an interval has passed,
    /// until the session ends.
    #[test]
    fn messages_go_out_again_at_an_interval_until_the_session_ends() {
        let mut at = None;
        // The runtime delivered everything when it started.
        assert!(!redelivery_due(&mut at, 1_000, false));
        assert!(!redelivery_due(&mut at, 1_000 + REDELIVER_AFTER - 1, false));
        assert!(redelivery_due(&mut at, 1_000 + REDELIVER_AFTER, false));
        assert!(!redelivery_due(&mut at, 1_000 + REDELIVER_AFTER + 1, false));
        assert!(redelivery_due(&mut at, 1_000 + 2 * REDELIVER_AFTER, false));
        assert!(!redelivery_due(&mut at, 1_000 + 9 * REDELIVER_AFTER, true));
        // The clock was set back.
        assert!(redelivery_due(&mut at, 500, false));
        assert!(!redelivery_due(&mut at, 501, false));
    }
}

mod spends {
    use std::collections::HashMap;

    use bitcoin::{
        Amount, Block, BlockHash, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxMerkleNode,
        TxOut, Witness,
        absolute::LockTime,
        block::{Header, Version as BlockVersion},
        hashes::Hash as _,
        pow::CompactTarget,
        transaction::Version,
    };

    use crate::runtime::{SpendSearch, search_spend, spender_in_block};

    fn spending(outputs: &[OutPoint], tag: u64) -> Transaction {
        let input = |previous_output| TxIn {
            previous_output,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        };
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: outputs.iter().copied().map(input).collect(),
            output: vec![TxOut {
                value: Amount::from_sat(tag),
                script_pubkey: ScriptBuf::new(),
            }],
        }
    }

    fn block(previous: BlockHash, time: u32, spenders: &[OutPoint]) -> Block {
        let mut txdata = vec![spending(&[OutPoint::null()], u64::from(time))];
        txdata.extend(spenders.iter().map(|output| spending(&[*output], 7)));
        let mut block = Block {
            header: Header {
                version: BlockVersion::TWO,
                prev_blockhash: previous,
                merkle_root: TxMerkleNode::all_zeros(),
                time,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 0,
            },
            txdata,
        };
        block.header.merkle_root = block.compute_merkle_root().unwrap();
        block
    }

    /// The runtime names the transaction in a block that spends the funding
    /// output, by its input.
    #[test]
    fn the_spender_is_found_by_its_input() {
        let funding = OutPoint::new(bitcoin::Txid::from_byte_array([0xaa; 32]), 1);
        let other = OutPoint::new(bitcoin::Txid::from_byte_array([0xbb; 32]), 1);
        let first = spending(&[other], 1);
        let second = spending(&[other, funding], 2);
        let mut found = block(BlockHash::all_zeros(), 1, &[]);
        found.txdata.extend([first, second.clone()]);
        assert_eq!(
            spender_in_block(&found, funding),
            Some(second.compute_txid())
        );
        assert_eq!(
            spender_in_block(&found, OutPoint { vout: 0, ..funding }),
            None
        );
        found.txdata.clear();
        assert_eq!(spender_in_block(&found, funding), None);
    }

    /// A search reads each block once while it stays within the depth
    /// searched, and keeps no other. Every round used to read all of them
    /// again, in a decoded form that a full block does not fit.
    #[test]
    fn the_spend_search_reads_each_block_once() {
        let funding = OutPoint::new(bitcoin::Txid::from_byte_array([0xaa; 32]), 0);
        let unspent = OutPoint { vout: 1, ..funding };
        let mut chain = vec![block(BlockHash::all_zeros(), 0, &[])];
        for height in 1..=5 {
            let spenders = if height == 2 { vec![funding] } else { vec![] };
            chain.push(block(
                chain[height - 1].block_hash(),
                height as u32,
                &spenders,
            ));
        }
        let fork = block(chain[3].block_hash(), 99, &[]);
        let spender = chain[2].txdata[1].compute_txid();
        let blocks: HashMap<BlockHash, Block> = chain
            .iter()
            .chain([&fork])
            .map(|block| (block.block_hash(), block.clone()))
            .collect();
        let mut scanned = HashMap::new();
        let mut reads = Vec::new();
        let mut search = |output, tip: &Block, required, reads: &mut Vec<BlockHash>| {
            search_spend(&mut scanned, output, tip.block_hash(), required, |hash| {
                reads.push(*hash);
                Ok(blocks[hash].clone())
            })
            .unwrap()
        };

        assert_eq!(
            search(funding, &chain[4], 6, &mut reads),
            SpendSearch {
                spender: Some((spender, 3)),
                at_required: None,
            }
        );
        assert_eq!(reads.len(), 3);
        // A new tip: only it is read.
        reads.clear();
        assert_eq!(
            search(funding, &chain[5], 4, &mut reads),
            SpendSearch {
                spender: Some((spender, 4)),
                at_required: Some(chain[2].block_hash()),
            }
        );
        assert_eq!(reads, [chain[5].block_hash()]);
        // A reorganization: the new tip is read, the blocks it keeps are not.
        reads.clear();
        assert_eq!(
            search(funding, &fork, 6, &mut reads).spender,
            Some((spender, 3))
        );
        assert_eq!(reads, [fork.block_hash()]);
        // Another output is searched on its own, down to the first block.
        reads.clear();
        assert_eq!(
            search(unspent, &fork, 10, &mut reads),
            SpendSearch {
                spender: None,
                at_required: None,
            }
        );
        assert_eq!(reads.len(), 5);
        assert_eq!(scanned.len(), 5);
    }
}

mod reorganizations {
    use crate::{
        runtime::holds_after_reorganization,
        session::{LegId, Publish, Role, Witness},
    };

    /// A noted block or momentum stands by the chain: a Bitcoin block must
    /// stay in the active chain, and a momentum at its height. A node that
    /// does not know the block, or is behind the momentum, cannot tell, and
    /// that is not taken for a reorganization. A recheck sorts each note.
    #[test]
    fn a_recheck_sorts_each_note_by_the_chains() {
        use std::collections::HashMap;

        use crate::runtime::{ChainWatch, Placement, Recheck, RuntimeError};

        struct Chains {
            momentums: HashMap<u64, [u8; 32]>,
            confirming: HashMap<[u8; 32], [u8; 32]>,
            blocks: HashMap<String, bool>,
        }

        impl Placement for Chains {
            fn momentum_at(&self, height: u64) -> Result<Option<[u8; 32]>, RuntimeError> {
                Ok(self.momentums.get(&height).copied())
            }

            fn momentum_of(&self, hash: &[u8; 32]) -> Result<Option<[u8; 32]>, RuntimeError> {
                Ok(self.confirming.get(hash).copied())
            }

            fn block_active(&self, hash: &str) -> Result<Option<bool>, RuntimeError> {
                Ok(self.blocks.get(hash).copied())
            }
        }

        let watch: ChainWatch = serde_json::from_value(serde_json::json!({
            "blocks": [
                {"txid": "11".repeat(32), "block": "aa".repeat(32)},
                {"txid": "12".repeat(32), "block": "ab".repeat(32)},
                {"txid": "13".repeat(32), "block": "ac".repeat(32)},
            ],
            "momentums": [
                {"id": "21".repeat(32), "momentum": "31".repeat(32), "height": 10},
                {"id": "22".repeat(32), "momentum": "32".repeat(32), "height": 11},
                {"id": "23".repeat(32), "momentum": "33".repeat(32), "height": 99},
                // Written before heights were kept.
                {"id": "24".repeat(32), "momentum": "34".repeat(32)},
            ],
            "spend": "ad".repeat(32),
            "reorganized": null,
        }))
        .unwrap();
        let chains = Chains {
            momentums: HashMap::from([(10, [0x31; 32]), (11, [0x39; 32])]),
            confirming: HashMap::from([([0x24; 32], [0x34; 32])]),
            blocks: HashMap::from([
                ("aa".repeat(32), true),
                ("ab".repeat(32), false),
                ("ad".repeat(32), true),
            ]),
        };
        let report = watch.recheck(&chains).unwrap();
        assert_eq!(report.held, 4);
        assert_eq!(
            report.lost,
            [
                "momentum 323232323232 at height 11, which confirmed NoM block 222222222222, is \
                 no longer in the chain: momentum 393939393939 is at that height",
                "Bitcoin block abababababababab, which held transaction 121212121212, is no \
                 longer in the active chain",
            ]
        );
        assert_eq!(
            report.unknown,
            [
                "momentum 333333333333 at height 99, which confirmed NoM block 232323232323, \
                 cannot be checked: the NoM node has no momentum at that height",
                "Bitcoin block acacacacacacacac, which held transaction 131313131313, cannot be \
                 checked: the Bitcoin node does not know it or has not reached its height, or \
                 there is none",
            ]
        );
        assert!(!report.holds());

        // A spend block that left the chain is lost too.
        let moved = Chains {
            blocks: HashMap::from([("ad".repeat(32), false)]),
            ..chains
        };
        let only_spend: ChainWatch =
            serde_json::from_value(serde_json::json!({"blocks": [], "momentums": [],
                "spend": "ad".repeat(32), "reorganized": null}))
            .unwrap();
        assert_eq!(
            only_spend.recheck(&moved).unwrap().lost,
            [
                "Bitcoin block adadadadadadadad, at or above the funding spend, is no longer in \
                 the active chain"
            ]
        );

        // Everything in place, but the runtime saw a reorganization.
        let seen = ChainWatch {
            reorganized: Some("a reorganization".into()),
            ..ChainWatch::default()
        };
        assert_eq!(
            seen.recheck(&moved).unwrap(),
            Recheck {
                reorganized: Some("a reorganization".into()),
                ..Recheck::default()
            }
        );
        assert!(ChainWatch::default().recheck(&moved).unwrap().holds());
    }

    /// A send the node keeps refusing is replaced after 3 refusals, then
    /// after twice as many each time, so its replacements cannot fill the
    /// journal.
    #[test]
    fn replacements_back_off() {
        use crate::runtime::replace_after;
        assert_eq!(
            (0..7).map(replace_after).collect::<Vec<_>>(),
            [3, 6, 12, 24, 48, 96, 96]
        );
        assert_eq!(replace_after(100), 96);
    }

    /// Only Alice broadcasts a lost funding again, and only her own
    /// prepared funding with that txid.
    #[test]
    fn only_alice_restores_her_own_funding() {
        use crate::{
            runtime::funding_to_restore,
            session::{Intent, Role, journal::PreparedSend},
        };

        let send = |intent, hash| PreparedSend {
            intent,
            hash,
            signed: vec![hash[0]],
            confirmed: false,
            prepared_at: 0,
            earlier: Vec::new(),
        };
        let prepared = [
            send(Intent::RefundBitcoin, [1; 32]),
            send(Intent::FundBitcoin, [2; 32]),
        ];
        assert_eq!(
            funding_to_restore(Role::Alice, &prepared, &[2; 32]).map(|send| &send.signed),
            Some(&vec![2])
        );
        assert!(funding_to_restore(Role::Bob, &prepared, &[2; 32]).is_none());
        assert!(funding_to_restore(Role::Alice, &prepared, &[1; 32]).is_none());
        assert!(funding_to_restore(Role::Alice, &prepared, &[3; 32]).is_none());
    }

    /// Before a send it would hold after a reorganization, a runtime
    /// proceeds only when every note holds, holds for good when one is
    /// lost, and waits a round when a node cannot tell or the check fails.
    #[test]
    fn a_held_send_waits_for_every_note() {
        use crate::runtime::{BeforeHeldSend, Recheck, RuntimeError, before_held_send};

        let report = |lost: &[&str], unknown: &[&str]| -> Result<Recheck, RuntimeError> {
            Ok(Recheck {
                held: 3,
                lost: lost.iter().map(|line| line.to_string()).collect(),
                unknown: unknown.iter().map(|line| line.to_string()).collect(),
                reorganized: None,
            })
        };
        assert_eq!(before_held_send(report(&[], &[])), BeforeHeldSend::Proceed);
        let BeforeHeldSend::Hold(reason) = before_held_send(report(&["block gone"], &["behind"]))
        else {
            panic!("a lost note must hold the send");
        };
        assert!(reason.starts_with("block gone: a reorganization deeper"));
        assert!(reason.ends_with("sends that commit funds or reveal t are held"));
        assert_eq!(
            before_held_send(report(&[], &["behind"])),
            BeforeHeldSend::Wait("behind".into())
        );
        assert!(matches!(
            before_held_send(Err(RuntimeError::Network)),
            BeforeHeldSend::Wait(_)
        ));
    }

    /// What a runtime watches survives a restart: the blocks and momentums
    /// it noted, and a reorganization it saw, so held sends stay held. A
    /// watch file others can read is refused.
    #[test]
    fn the_chain_watch_survives_a_restart() {
        use std::os::unix::fs::PermissionsExt;

        use crate::runtime::{ChainWatch, RuntimeError};

        let folder = crate::session::tests::directory();
        assert_eq!(ChainWatch::load(&folder).unwrap(), ChainWatch::default());
        let watch: ChainWatch = serde_json::from_value(serde_json::json!({
            "blocks": [{"txid": "11".repeat(32), "block": "00aa"}],
            "momentums": [{"id": "22".repeat(32), "momentum": "33".repeat(32)}],
            "reorganized": "a reorganization deeper than bitcoin.confirmations",
        }))
        .unwrap();
        watch.save(&folder).unwrap();
        let file = folder.join("chain-watch-v1.json");
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(ChainWatch::load(&folder).unwrap(), watch);
        // Saving again replaces the file.
        ChainWatch::default().save(&folder).unwrap();
        assert_eq!(ChainWatch::load(&folder).unwrap(), ChainWatch::default());

        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            ChainWatch::load(&folder),
            Err(RuntimeError::ChainWatch)
        ));
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&file, b"{").unwrap();
        assert!(matches!(
            ChainWatch::load(&folder),
            Err(RuntimeError::ChainWatch)
        ));
        // A symbolic link is not followed, and counts as unreadable.
        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(folder.join("elsewhere.json"), &file).unwrap();
        assert!(matches!(
            ChainWatch::load(&folder),
            Err(RuntimeError::ChainWatch)
        ));
    }

    /// After one, the sends that commit funds or reveal `t` wait. The sends
    /// that protect the party go on.
    #[test]
    fn only_committing_sends_are_held_after_one() {
        let entry_id = [7; 32];
        let held = |publish, role| holds_after_reorganization(publish, role);
        assert!(held(Publish::Create { leg: LegId::Short }, Role::Bob));
        assert!(held(Publish::FundBitcoin, Role::Alice));
        let unlock = Publish::Unlock {
            leg: LegId::Short,
            entry_id,
            witness: Witness::Scalar,
        };
        assert!(held(unlock, Role::Alice));
        assert!(!held(unlock, Role::Bob));
        assert!(!held(
            Publish::Reclaim {
                leg: LegId::Short,
                entry_id
            },
            Role::Bob
        ));
        assert!(!held(
            Publish::ClaimBitcoin {
                alice_signature: [1; 64]
            },
            Role::Bob
        ));
        assert!(!held(Publish::RefundBitcoin, Role::Alice));
    }
}

mod payouts {
    use serde_json::{json, value::to_raw_value};

    use crate::{
        nom::{Address, PTLC_CONTRACT, client::ObservedBlock, encode},
        runtime::{first_payout, pays},
    };

    /// Once a session is done, only a payout of what a leg pays this party
    /// is received: a token and an amount both, so dust does not pass.
    #[test]
    fn a_payout_pays_a_leg_only_in_its_token_and_amount() {
        let token = [0x14; 10];
        let other = [0x15; 10];
        let payout = |token: &[u8; 10], amount: &str| ObservedBlock {
            hash: [1; 32],
            height: 1,
            confirmation: None,
            json: to_raw_value(&json!({
                "address": encode::address(&PTLC_CONTRACT),
                "tokenStandard": encode::token(token),
                "amount": amount,
            }))
            .unwrap(),
        };
        let proceeds = [(token, 100)];
        assert!(pays(&payout(&token, "100"), &proceeds));
        assert!(!pays(&payout(&token, "1"), &proceeds));
        assert!(!pays(&payout(&other, "100"), &proceeds));
        assert!(!pays(&payout(&token, "1e2"), &proceeds));
        assert!(!pays(&payout(&token, "100"), &[]));
    }

    fn send(from: Address, tag: u8) -> ObservedBlock {
        ObservedBlock {
            hash: [tag; 32],
            height: 1,
            confirmation: None,
            json: to_raw_value(&json!({"address": encode::address(&from)})).unwrap(),
        }
    }

    /// Dust from other accounts may fill whole pages before the payout.
    #[test]
    fn a_payout_is_found_behind_pages_of_other_sends() {
        let dust = [
            0x00, 0x77, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
        ];
        let mut read = Vec::new();
        let found = first_payout(
            |page| {
                read.push(page);
                Ok(match page {
                    0 => (0..50).map(|_| send(dust, 1)).collect(),
                    1 => vec![send(dust, 1), send(PTLC_CONTRACT, 9), send(dust, 1)],
                    _ => unreachable!("read past the payout"),
                })
            },
            |_| true,
        );
        assert_eq!(found.unwrap(), Some([9; 32]));
        assert_eq!(read, [0, 1]);

        // A short page ends the search.
        let mut read = Vec::new();
        let none = first_payout(
            |page| {
                read.push(page);
                let count = if page == 0 { 50 } else { 3 };
                Ok((0..count).map(|_| send(dust, 1)).collect())
            },
            |_| true,
        );
        assert_eq!(none.unwrap(), None);
        assert_eq!(read, [0, 1]);
    }
}

mod world;

/// Runtimes against a fake NoM node that answers their JSON-RPC calls: a
/// stream of payouts, blocks held in the pool, and the contract's chain.
mod fake_node {
    mod behind;
    mod climb;
    mod compared;
    pub(super) mod core;
    pub(super) mod damaged;
    mod dropped;
    mod funding;
    mod outage;
    mod outbid;
    mod relay;

    use std::{
        collections::HashMap,
        io::Write,
        sync::{Arc, Mutex},
        thread,
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };

    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use serde_json::{Value, json};

    use crate::{
        btc::{BitcoinClient, MIN_VERSION},
        http::Limits,
        nom::{
            PTLC_CONTRACT,
            block::Template,
            client::{NomClient, PlasmaQuote},
            encode,
        },
        runtime::{Runtime, RuntimeError, check_nodes, keystore::Keystore, mailbox::Mailbox},
        session::{
            Intent, LegEnd, LegId, Publish, Role,
            agreement::{Agreement, Leg, Party, Terms, Timing},
            journal::SessionJournal,
            tests::directory,
        },
        simulated,
    };

    const GENESIS: [u8; 32] = [0x47; 32];
    const TOKEN: [u8; 10] = [0x14, 0xe6, 0x63, 0x18, 0xc6, 0x31, 0x8c, 0x63, 0x18, 0xc6];

    type Change = Box<dyn FnOnce(&mut Node) + Send>;

    #[derive(Default)]
    struct Node {
        now: u64,
        /// How many seconds twelve momentums took, if not ten each.
        twelve_took: Option<u64>,
        /// The heights and times of its momentums, the newest first, if it shows no
        /// others.
        only: Vec<(u64, i64)>,
        blocks: HashMap<String, Value>,
        frontiers: HashMap<String, Value>,
        unreceived: HashMap<String, Vec<String>>,
        still_to_come: HashMap<String, u32>,
        next: u64,
        receives: u32,
        /// The entry an account's first send to the contract creates, by
        /// sender address.
        creates: HashMap<String, Value>,
        entries: HashMap<String, Value>,
        /// Published blocks stay in the pool: the frontier and the blocks by
        /// height show them, `getAccountBlockByHash` does not, and the node
        /// refuses to take one of them again, as go-zenon does while its
        /// acknowledgement rule cannot be read. In place of one, it takes a
        /// block that pays more, and drops those above it.
        pool_only: bool,
        pool: Vec<Value>,
        published: Vec<Value>,
        refused: u32,
        /// Blocks the pool dropped and refuses to take again.
        evicted: Vec<String>,
        /// Whether the node refuses every block.
        refuses: bool,
        /// Dropped blocks that come back from a peer, the lowest first. They
        /// reach the pool after the runtime has checked that the node does
        /// not hold them, as the replacement reads its position: at the
        /// first frontier read that follows a frontier momentum read.
        returning: Vec<Value>,
        /// Whether the returning blocks are there for such a read only, for
        /// each one until the test takes them out.
        flickers: bool,
        last_method: String,
        /// How many momentums the frontier is past height 100.
        momentum: u64,
        /// A reorganization has replaced every momentum but the first.
        forked: bool,
        /// A pause before the next answer, once.
        stall: Option<Duration>,
        /// A pause before the next answer to a call of this method, once.
        slow: Option<(&'static str, Duration)>,
        /// The contract's own chain, as its blocks by height read it.
        contract: Vec<Value>,
        /// The base plasma of every block, if not 21,000.
        base: Option<u64>,
        /// The plasma of each account's fused QSR, if not 10,000,000. Its
        /// blocks in the pool take from it.
        fused: Option<u64>,
        /// The momentum's prices for fused plasma and for proof of work.
        prices: Option<(u64, u64)>,
        /// The length of the data in the last block a quote was for.
        quoted: usize,
        /// What happens right after the next quote, once.
        after_quote: Option<Change>,
        /// What happens once the node has answered so many more calls.
        after_calls: Option<(usize, Change)>,
        /// The chain identifier the node reports, if not 69.
        chain: Option<u64>,
        /// The confirmations the node gives every block, if not one.
        depth: Option<u64>,
        /// The hashes `getAccountBlockByHash` was asked for.
        asked: Vec<String>,
        /// Whether the node answers every call with an error.
        down: bool,
        /// After how many more calls it answers a single one with an error.
        fails_after: Option<usize>,
        /// Whether the party's disk is full once the node has a block of it.
        fills_the_disk: bool,
        /// Whether the node takes each published block and loses it at once,
        /// as in a reorganization before anyone reads it back.
        loses: bool,
        /// Whether the answer to each publication is lost on its way.
        mute: bool,
        /// Whether each publication itself is.
        deaf: bool,
        /// Which answers arrive damaged, and how.
        damage: Option<damaged::Damage>,
    }

    impl Node {
        fn payout(&mut self, to: &str) {
            self.next += 1;
            let hash = format!("{:064x}", 0xfeed_0000u64 + self.next);
            self.blocks.insert(
                hash.clone(),
                json!({"hash": hash, "height": self.next, "blockType": 4,
                       "address": encode::address(&PTLC_CONTRACT), "toAddress": to,
                       "amount": "1", "confirmationDetail": self.detail()}),
            );
            self.unreceived.entry(to.to_owned()).or_default().push(hash);
        }

        fn detail(&self) -> Value {
            json!({"numConfirmations": self.depth.unwrap_or(1), "momentumHeight": 100,
                   "momentumHash": self.momentum_hash(), "momentumTimestamp": self.now})
        }

        /// A momentum takes every block in the pool.
        fn confirm_pool(&mut self) {
            for block in std::mem::take(&mut self.pool) {
                self.confirm(block);
            }
        }

        /// The newest momentum takes `block`.
        fn confirm(&mut self, mut block: Value) {
            block["confirmationDetail"] = self.detail();
            block["confirmationDetail"]["momentumHeight"] = json!(self.height());
            let hash = block["hash"].as_str().unwrap().to_owned();
            self.blocks.insert(hash, block);
        }

        fn height(&self) -> u64 {
            100 + self.momentum
        }

        /// The fused plasma left to the account's block at `height`, as of
        /// the momentum at `head`: each block below it that no momentum had
        /// by then has its own.
        fn plasma_below(&self, address: &str, height: u64, head: u64) -> u64 {
            let below = self.blocks.values().chain(&self.pool).filter(|block| {
                let taken_at = block["confirmationDetail"]["momentumHeight"].as_u64();
                block["address"] == *address
                    && block["height"].as_u64() < Some(height)
                    && taken_at.is_none_or(|taken_at| taken_at > head)
            });
            let taken: u64 = below
                .filter_map(|block| block["fusedPlasma"].as_u64())
                .sum();
            self.fused.unwrap_or(10_000_000).saturating_sub(taken)
        }

        /// What a block pays, for the comparison of two of the same size.
        fn worth(&self, block: &Value) -> u64 {
            let (fusion, work) = self.prices.unwrap_or((1_000, 1_000));
            let number = |field: &str| block[field].as_u64().unwrap();
            number("fusedPlasma") * work + number("difficulty") / 1_500 * fusion
        }

        fn momentum_hash(&self) -> String {
            encode::hex(&[if self.forked { 0xbb } else { 0xaa }; 32])
        }

        fn handle(&mut self, method: &str, params: &Value) -> Result<Value, &'static str> {
            if self.down {
                return Err("down");
            }
            match self.fails_after.take() {
                Some(0) => return Err("down"),
                Some(calls) => self.fails_after = Some(calls - 1),
                None => {}
            }
            if self.fills_the_disk && method == "ledger.publishRawTransaction" {
                crate::simulated::fill_the_disk(true);
            }
            match self.after_calls.take() {
                Some((0, then)) => then(self),
                Some((calls, then)) => self.after_calls = Some((calls - 1, then)),
                None => {}
            }
            if let Some(newest) = self.only.first() {
                let momentum = |(height, time): &(u64, i64)| {
                    json!({"chainIdentifier": 69, "hash": self.momentum_hash(),
                           "height": height, "timestamp": time})
                };
                let asked = |(height, _): &&(u64, i64)| params[0] == *height;
                let shown = self.only.iter().filter(asked).map(momentum);
                return Ok(match method {
                    "ledger.getFrontierMomentum" => momentum(newest),
                    _ => json!({"list": shown.collect::<Vec<_>>()}),
                });
            }
            Ok(match method {
                "ledger.getFrontierMomentum" => {
                    let mut head = json!({"chainIdentifier": self.chain.unwrap_or(69),
                        "hash": self.momentum_hash(), "height": self.height(),
                        "timestamp": self.now});
                    if let Some((fusion, work)) = self.prices {
                        head["nextFusionPrice"] = json!(fusion);
                        head["nextWorkPrice"] = json!(work);
                    }
                    head
                }
                "ledger.getMomentumsByHeight" => {
                    let height = params[0].as_u64().unwrap();
                    let below = self.height().saturating_sub(height);
                    let took = self.twelve_took.unwrap_or(120) * below / 12;
                    let timestamp = self.now.saturating_sub(took);
                    let hash = if height == 1 {
                        encode::hex(&GENESIS)
                    } else {
                        self.momentum_hash()
                    };
                    json!({"list": [{"chainIdentifier": self.chain.unwrap_or(69), "hash": hash,
                                     "height": height, "timestamp": timestamp}]})
                }
                "ledger.getFrontierAccountBlock" => {
                    if self.last_method == "ledger.getFrontierMomentum" {
                        if self.flickers
                            && let Some(top) = self.returning.last()
                        {
                            return Ok(top.clone());
                        }
                        for block in std::mem::take(&mut self.returning) {
                            let address = block["address"].as_str().unwrap().to_owned();
                            self.evicted.retain(|hash| block["hash"] != *hash);
                            self.frontiers.insert(address, block.clone());
                            self.pool.push(block);
                        }
                    }
                    self.frontiers
                        .get(params[0].as_str().unwrap())
                        .cloned()
                        .unwrap_or(Value::Null)
                }
                "ledger.getAccountBlockByHash" => {
                    let hash = params[0].as_str().unwrap();
                    self.asked.push(hash.to_owned());
                    self.blocks.get(hash).cloned().unwrap_or(Value::Null)
                }
                "ledger.getUnreceivedBlocksByAddress" => {
                    let address = params[0].as_str().unwrap();
                    let list: Vec<Value> = if params[1].as_u64() == Some(0) {
                        self.unreceived
                            .get(address)
                            .into_iter()
                            .flatten()
                            .map(|hash| self.blocks[hash].clone())
                            .collect()
                    } else {
                        Vec::new()
                    };
                    json!({"list": list, "count": list.len(), "more": false})
                }
                "ledger.getAccountBlocksByHeight" => {
                    let address = params[0].as_str().unwrap();
                    let (from, count) = (params[1].as_u64().unwrap(), params[2].as_u64().unwrap());
                    let confirmed = self
                        .blocks
                        .values()
                        .filter(|block| block["height"].is_u64());
                    let mut blocks: Vec<&Value> = if address == encode::address(&PTLC_CONTRACT) {
                        self.contract.iter().collect()
                    } else {
                        confirmed.chain(&self.pool).collect()
                    };
                    blocks.sort_by_key(|block| block["height"].as_u64());
                    let list: Vec<Value> = blocks
                        .into_iter()
                        .filter(|block| {
                            let height = block["height"].as_u64().unwrap();
                            block["address"] == address && height >= from && height < from + count
                        })
                        .cloned()
                        .collect();
                    json!({"list": list, "count": list.len()})
                }
                "ledger.publishRawTransaction" if self.refuses => return Err("refused"),
                "ledger.publishRawTransaction" if self.loses => Value::Null,
                "ledger.publishRawTransaction" if self.pool_only => {
                    let mut block = params[0].clone();
                    if self.evicted.iter().any(|hash| block["hash"] == *hash)
                        || self
                            .pool
                            .iter()
                            .any(|pooled| pooled["hash"] == block["hash"])
                    {
                        self.refused += 1;
                        return Err(
                            "momentum-acknowledged recency rule unreadable at the frontier",
                        );
                    }
                    let address = block["address"].as_str().unwrap().to_owned();
                    let height = block["height"].as_u64().unwrap();
                    block["basePlasma"] = json!(self.base.unwrap_or(21_000));
                    let mut own = self
                        .blocks
                        .values()
                        .filter(|held| held["address"] == address);
                    if own.any(|held| held["height"].as_u64() >= Some(height)) {
                        return Err("older than stable identifier");
                    }
                    let head = block["momentumAcknowledged"]["height"].as_u64().unwrap();
                    let left = self.plasma_below(&address, height, head);
                    if block["fusedPlasma"].as_u64() > Some(left) {
                        return Err("not enough fused plasma");
                    }
                    let mut own = self.pool.iter().filter(|held| held["address"] == address);
                    let rival = own.find(|held| held["height"].as_u64() == Some(height));
                    if rival.is_some_and(|rival| self.worth(&block) <= self.worth(rival)) {
                        return Err("block price is smaller for current block");
                    }
                    self.pool.retain(|held| {
                        held["address"] != address || held["height"].as_u64() < Some(height)
                    });
                    self.published.push(block.clone());
                    self.frontiers.insert(address, block.clone());
                    self.pool.push(block);
                    Value::Null
                }
                "embedded.plasma.getRequiredPoWForAccountBlock" => {
                    let base = self.base.unwrap_or(21_000);
                    let data = STANDARD.decode(params[0]["data"].as_str().unwrap());
                    self.quoted = data.unwrap().len();
                    let address = params[0]["address"].as_str().unwrap();
                    let available = self.plasma_below(address, u64::MAX, self.height());
                    let (fusion, work) = self.prices.unwrap_or((1_000, 1_000));
                    let required = (base * fusion).div_ceil(1_000);
                    let short = match available < required {
                        true => base - available * 1_000 / fusion,
                        false => 0,
                    };
                    if let Some(then) = self.after_quote.take() {
                        then(self);
                    }
                    json!({"availablePlasma": available, "basePlasma": base,
                           "requiredDifficulty": (short * work).div_ceil(1_000) * 1_500,
                           "requiredFusedPlasma": required})
                }
                "embedded.plasma.get" => {
                    let fused = self.fused.unwrap_or(10_000_000);
                    json!({"currentPlasma": 0, "maxPlasma": fused, "qsrAmount": "0"})
                }
                "embedded.ptlc.getById" => match self.entries.get(params[0].as_str().unwrap()) {
                    Some(entry) => entry.clone(),
                    None => return Err("data non existent"),
                },
                "ledger.publishRawTransaction" => {
                    let mut block = params[0].clone();
                    block["confirmationDetail"] = self.detail();
                    let hash = block["hash"].as_str().unwrap().to_owned();
                    let address = block["address"].as_str().unwrap().to_owned();
                    if block["blockType"].as_u64() == Some(2)
                        && block["toAddress"].as_str() == Some(&encode::address(&PTLC_CONTRACT))
                        && let Some(mut entry) = self.creates.remove(&address)
                    {
                        entry["id"] = json!(hash);
                        self.entries.insert(hash.clone(), entry);
                    }
                    if block["blockType"].as_u64() == Some(3) {
                        let from = block["fromBlockHash"].as_str().unwrap().to_owned();
                        let pending = self.unreceived.entry(address.clone()).or_default();
                        if let Some(index) = pending.iter().position(|hash| *hash == from) {
                            pending.remove(index);
                            self.receives += 1;
                            let left = self.still_to_come.entry(address.clone()).or_default();
                            if *left > 0 {
                                *left -= 1;
                                self.payout(&address);
                            }
                        }
                    }
                    // One it already holds stays where it is.
                    if !self.blocks.contains_key(&hash) {
                        self.frontiers.insert(address, block.clone());
                    }
                    self.blocks.insert(hash, block);
                    Value::Null
                }
                _ => return Err("unknown method"),
            })
        }
    }

    /// Run both parties at time `at` until `done`.
    fn run_until(
        (alice, bob): (&mut Runtime<Mailbox>, &mut Runtime<Mailbox>),
        at: i64,
        done: impl Fn(&Runtime<Mailbox>, &Runtime<Mailbox>) -> bool,
    ) {
        for _ in 0..30 {
            if done(alice, bob) {
                return;
            }
            let _ = bob.round(at);
            let _ = alice.round(at);
        }
        panic!("{:?} {:?}", alice.take_notes(), bob.take_notes());
    }

    fn serve(node: Arc<Mutex<Node>>) -> String {
        simulated::serve(move |body| {
            let request: Value = serde_json::from_slice(body).unwrap();
            let method = request["method"].as_str().unwrap();
            let pause = {
                let mut node = node.lock().unwrap();
                let slow = node.slow.take_if(|(slow, _)| *slow == method);
                node.stall.take().or(slow.map(|(_, pause)| pause))
            };
            if let Some(pause) = pause {
                thread::sleep(pause);
            }
            let mut node = node.lock().unwrap();
            let publishes = method == "ledger.publishRawTransaction";
            if node.deaf && publishes {
                return None;
            }
            let outcome = node.handle(method, &request["params"]);
            node.last_method = method.to_owned();
            if node.mute && publishes {
                return None;
            }
            let response = match outcome {
                Ok(result) => json!({"jsonrpc": "2.0", "id": request["id"], "result": result}),
                Err(message) => json!({"jsonrpc": "2.0", "id": request["id"],
                                       "error": {"code": -32000, "message": message}}),
            };
            Some(answer_with(&response, &mut node.damage))
        })
    }

    /// An HTTP answer that carries `response`, damaged if it is to be.
    fn answer_with(response: &Value, damage: &mut Option<damaged::Damage>) -> Vec<u8> {
        let body = match damage {
            Some(damage) => damage.of(response),
            None => response.to_string().into_bytes(),
        };
        let mut answer = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        answer.extend(body);
        answer
    }

    fn now() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    /// Alice and Bob on the node at `url`, agreed on a v1a swap. The node
    /// makes the long entry from Alice's Create, so that Bob funds his leg.
    fn parties(
        node: &Arc<Mutex<Node>>,
        url: &str,
        confirmations: u64,
    ) -> (Runtime<Mailbox>, Runtime<Mailbox>) {
        let (alice_dir, bob_dir, mail) = (directory(), directory(), directory());
        let alice_keys = Keystore::generate(&alice_dir, Role::Alice, &[0x11; 32], None).unwrap();
        let bob_keys = Keystore::generate(&bob_dir, Role::Bob, &[0x22; 32], None).unwrap();
        let (alice, bob) = (alice_keys.card(), bob_keys.card());
        let start = now();
        let agreement = Agreement {
            version: Agreement::VERSION,
            session: [0x5e; 32],
            chain_id: 69,
            genesis: GENESIS,
            confirmations,
            alice: Party {
                identity: alice.identity,
                account: alice.account,
            },
            bob: Party {
                identity: bob.identity,
                account: bob.account,
            },
            adaptor: alice.adaptor.unwrap(),
            long: Leg {
                token: TOKEN,
                amount: 100,
                lock_key: alice.lock_key,
                expiry: start + 7_200,
            },
            short: Leg {
                token: TOKEN,
                amount: 100,
                lock_key: bob.lock_key,
                expiry: start + 3_600,
            },
            timing: Timing {
                confirm: 40,
                skew: 10,
                alice_window: 90,
                bob_window: 40,
            },
        };
        let long_lock = crate::session::lock::lock(&agreement, LegId::Long).unwrap();
        let terms = Terms::V1a(agreement);
        terms.validate().unwrap();
        let alice_address = encode::address(&alice.account);
        node.lock().unwrap().creates.insert(
            alice_address.clone(),
            json!({
                "timeLocked": alice_address,
                "tokenStandard": encode::token(&TOKEN),
                "amount": "100",
                "expirationTime": start + 7_200,
                "pointType": 1,
                "pointLock": STANDARD.encode(long_lock),
                "destination": encode::address(&bob.account),
            }),
        );
        let client = || NomClient::new(url, Limits::default()).unwrap();
        let clock = node.lock().unwrap().now as i64;
        let alice_rt = Runtime::new(
            SessionJournal::create(&alice_dir, Role::Alice, terms.clone()).unwrap(),
            alice_keys,
            client(),
            None,
            Mailbox::open(&mail, Role::Alice).unwrap(),
            clock,
        )
        .unwrap();
        let bob_rt = Runtime::new(
            SessionJournal::create(&bob_dir, Role::Bob, terms).unwrap(),
            bob_keys,
            client(),
            None,
            Mailbox::open(&mail, Role::Bob).unwrap(),
            clock,
        )
        .unwrap();
        (alice_rt, bob_rt)
    }

    fn address(runtime: &Runtime<Mailbox>) -> String {
        encode::address(&runtime.keys.account().address())
    }

    /// The round in which `party` prepares its Create, with `flood` payouts
    /// streamed to its account one after another.
    fn create_round(party: Role, flood: u32) -> (usize, u32) {
        let node = Arc::new(Mutex::new(Node {
            now: now() as u64,
            ..Node::default()
        }));
        let url = serve(node.clone());
        let (mut alice_rt, mut bob_rt) = parties(&node, &url, 1);
        let flooded = match party {
            Role::Alice => address(&alice_rt),
            Role::Bob => address(&bob_rt),
        };
        if flood > 0 {
            let mut node = node.lock().unwrap();
            node.payout(&flooded);
            node.still_to_come.insert(flooded, flood - 1);
        }
        let create = match party {
            Role::Alice => Intent::CreateLong,
            Role::Bob => Intent::CreateShort,
        };
        let prepared = |runtime: &Runtime<Mailbox>| {
            runtime
                .journal
                .prepared_sends()
                .iter()
                .any(|send| send.intent == create)
        };
        for round in 1..=40 {
            let at = now();
            node.lock().unwrap().now = at as u64;
            let _ = alice_rt.round(at);
            let _ = alice_rt.take_notes();
            if prepared(&alice_rt) {
                return (round, node.lock().unwrap().receives);
            }
            let _ = bob_rt.round(at);
            let _ = bob_rt.take_notes();
            if prepared(&bob_rt) {
                return (round, node.lock().unwrap().receives);
            }
        }
        (usize::MAX, node.lock().unwrap().receives)
    }

    /// `ledger.getAccountBlockByHash` reads only confirmed blocks, and a node
    /// can refuse to take again a block it already holds in its pool. Such a
    /// block is no refusal: a replacement would be built on top of it, and
    /// both would execute. Found by an independent review, which saw Alice
    /// publish a second Create on top of her first.
    #[test]
    fn a_block_held_in_the_pool_is_not_replaced() {
        let node = Arc::new(Mutex::new(Node {
            now: now() as u64,
            pool_only: true,
            ..Node::default()
        }));
        let url = serve(node.clone());
        let (mut alice_rt, mut bob_rt) = parties(&node, &url, 1);
        for _ in 1..=30 {
            let at = now();
            node.lock().unwrap().now = at as u64;
            let _ = alice_rt.round(at);
            let _ = alice_rt.take_notes();
            let _ = bob_rt.round(at);
            let _ = bob_rt.take_notes();
        }
        let node = node.lock().unwrap();
        assert_eq!(
            creates(&node).len(),
            1,
            "the Create was published on top of itself"
        );
        assert!(node.refused > 0, "the node never refused the pooled Create");
        assert!(
            alice_rt
                .journal
                .prepared_sends()
                .iter()
                .all(|send| send.earlier.is_empty())
        );
    }

    /// Without a journal, no agreement says which chain it has to be. Mainnet
    /// it is never.
    #[test]
    fn nothing_is_taken_back_by_hand_on_mainnet() {
        use crate::runtime::reclaim::{ReclaimError, receive_by_hand, reclaim_by_hand};

        for (chain, is_mainnet) in [(1, true), (69, false)] {
            let node = Arc::new(Mutex::new(Node {
                now: now() as u64,
                chain: Some(chain),
                ..Node::default()
            }));
            let client = NomClient::new(&serve(node.clone()), Limits::default()).unwrap();
            let keys = Keystore::generate(&directory(), Role::Bob, &[3; 32], None).unwrap();
            let error = reclaim_by_hand(None, &keys, &client, &[7; 32]).unwrap_err();
            let network = matches!(error, ReclaimError::Runtime(RuntimeError::Network));
            assert_eq!(network, is_mainnet, "{error}");
            let received = receive_by_hand(None, &keys, &client, now(), &mut Vec::new());
            let refused = matches!(received, Err(ReclaimError::Runtime(RuntimeError::Network)));
            assert_eq!(refused, is_mainnet, "{received:?}");
            assert!(node.lock().unwrap().published.is_empty());
        }
    }

    /// A node at which so many sends of others, and then of the contract, wait for the
    /// account. The account has made at most one block, a call of the contract, and
    /// `shown` is what the node answers when it is asked for that. It does not take a
    /// receive of what is `refused`. What it took is in the list.
    fn waiting(
        [others, paid]: [usize; 2],
        shown: Option<Result<Value, &'static str>>,
        refused: Option<usize>,
    ) -> (NomClient, Arc<Mutex<Vec<usize>>>) {
        let published = Arc::new(Mutex::new(Vec::new()));
        let took = Arc::clone(&published);
        let id = |index: usize| format!("{:064x}", index + 1);
        let send = move |index: usize| {
            let from = if index < others {
                [9; 20]
            } else {
                PTLC_CONTRACT
            };
            json!({"hash": id(index), "height": 1, "blockType": 4,
                   "address": encode::address(&from), "amount": "5",
                   "tokenStandard": encode::token(&TOKEN)})
        };
        let call = json!({"hash": "cc".repeat(32), "height": 1, "blockType": 2,
                          "toAddress": encode::address(&PTLC_CONTRACT)});
        let url = simulated::serve(move |body| {
            let request: Value = serde_json::from_slice(body).unwrap();
            let params = &request["params"];
            let result = match request["method"].as_str().unwrap() {
                "ledger.getFrontierMomentum" => Ok(json!({"chainIdentifier": 69,
                    "hash": encode::hex(&[0xaa; 32]), "height": 100, "timestamp": now()})),
                "ledger.getMomentumsByHeight" => Ok(json!({"list": [{"chainIdentifier": 69,
                    "hash": encode::hex(&[0xaa; 32]), "height": params[0],
                    "timestamp": now() - 120}]})),
                "ledger.getFrontierAccountBlock" => Ok(match shown {
                    Some(_) => call.clone(),
                    None => Value::Null,
                }),
                "ledger.getUnreceivedBlocksByAddress" => {
                    let [page, size] = [1, 2].map(|at| params[at].as_u64().unwrap() as usize);
                    // go-zenon lists no more than these.
                    let all = (0..others + paid).take(10_000);
                    let list: Vec<Value> = all.skip(page * size).take(size).map(send).collect();
                    Ok(json!({"list": list, "count": others + paid}))
                }
                "ledger.getAccountBlockByHash" => match params[0] == "cc".repeat(32) {
                    true => shown.clone().unwrap(),
                    false => Ok(Value::Null),
                },
                "embedded.plasma.getRequiredPoWForAccountBlock" => {
                    Ok(json!({"availablePlasma": 10_000_000, "basePlasma": 21_000,
                              "requiredDifficulty": 0, "requiredFusedPlasma": 21_000}))
                }
                "ledger.publishRawTransaction" => {
                    let from = params[0]["fromBlockHash"].as_str().unwrap();
                    let from = usize::from_str_radix(from, 16).unwrap() - 1;
                    match refused == Some(from) {
                        true => Err("no"),
                        false => {
                            took.lock().unwrap().push(from);
                            Ok(Value::Null)
                        }
                    }
                }
                method => panic!("{method}"),
            };
            let mut response = json!({"jsonrpc": "2.0", "id": request["id"]});
            match result {
                Ok(result) => response["result"] = result,
                Err(message) => response["error"] = json!({"code": -32000, "message": message}),
            }
            Some(answer_with(&response, &mut None))
        });
        (NomClient::new(&url, Limits::default()).unwrap(), published)
    }

    /// Anyone can send an account as much as they like. A payment of the contract
    /// behind all that is found, and no person hears that there is none if the node
    /// did not list everything.
    #[test]
    fn what_the_contract_has_paid_is_found_behind_the_sends_of_others() {
        use crate::runtime::reclaim::{ReclaimError, Step, receive_by_hand};

        let keys = Keystore::generate(&directory(), Role::Alice, &[3; 32], None).unwrap();
        let own = encode::address(&keys.account().address());
        // Her Unlock has been paid with this send.
        let unlock = |payment: usize| {
            json!({"hash": "cc".repeat(32), "height": 1, "blockType": 2,
                   "pairedAccountBlock": {"hash": "dd".repeat(32), "height": 1,
                       "descendantBlocks": [{"hash": format!("{:064x}", payment + 1),
                                             "toAddress": own}]}})
        };
        let step = |waits, shown| {
            let (node, published) = waiting(waits, shown, None);
            let step = receive_by_hand(None, &keys, &node, now(), &mut Vec::new());
            (step, published.lock().unwrap().clone())
        };
        for others in [0, 999, 1_000, 1_200, 9_999] {
            let (first, took) = step([others, 1], None);
            assert!(matches!(first, Ok(Step::Receives(_))), "{others} {first:?}");
            assert_eq!(took, [others]);
        }
        let (all, _) = step([9_999, 0], None);
        assert!(matches!(all, Ok(Step::Done)), "{all:?}");
        for waits in [[10_000, 0], [10_000, 1]] {
            let (unlisted, took) = step(waits, None);
            assert!(
                matches!(unlisted, Err(ReclaimError::Unlisted)),
                "{unlisted:?}"
            );
            assert_eq!(took, [0; 0]);
            // Her own Unlock tells where the payment is.
            let (first, took) = step(waits, Some(Ok(unlock(10_000))));
            assert!(matches!(first, Ok(Step::Receives(_))), "{first:?}");
            assert_eq!(took, [10_000]);
        }
    }

    /// A branch that lost had paid her Unlock, and she had received that. The one that won
    /// has her Unlock too. If it came in time there, the contract pays it again. If not,
    /// it paid nothing, and she does not hear that she has it all.
    #[test]
    fn a_call_that_is_not_paid_again_leaves_nothing() {
        use crate::runtime::reclaim::{ReclaimError, Step, receive_by_hand};

        let keys = Keystore::generate(&directory(), Role::Alice, &[3; 32], None).unwrap();
        let own = encode::address(&keys.account().address());
        let unlock = |payments: &[usize]| {
            let paid = payments
                .iter()
                .map(|payment| json!({"hash": format!("{:064x}", payment + 1), "toAddress": own}));
            json!({"hash": "cc".repeat(32), "height": 1, "blockType": 2,
                   "pairedAccountBlock": {"hash": "dd".repeat(32), "height": 1,
                       "descendantBlocks": paid.collect::<Vec<_>>()}})
        };
        let mut taken = Vec::new();
        let mut step = |waits, shown| {
            let (node, published) = waiting(waits, Some(Ok(shown)), None);
            let step = receive_by_hand(None, &keys, &node, now(), &mut taken);
            (step, published.lock().unwrap().clone())
        };
        let (first, took) = step([0, 1], unlock(&[0]));
        assert!(matches!(first, Ok(Step::Receives(_))), "{first:?}");
        assert_eq!(took, [0]);
        let (refused, _) = step([0, 0], unlock(&[]));
        assert!(matches!(refused, Err(ReclaimError::Dropped)), "{refused:?}");
        let (again, took) = step([0, 0], unlock(&[1]));
        assert!(matches!(again, Ok(Step::Receives(_))), "{again:?}");
        assert_eq!(took, [1]);
    }

    /// What goes wrong with one payment does not keep the others from the account. It
    /// is told once the others are there, and not that all is.
    #[test]
    fn a_payment_that_fails_does_not_hold_up_the_others() {
        use crate::runtime::reclaim::{Step, receive_by_hand};

        let keys = Keystore::generate(&directory(), Role::Alice, &[3; 32], None).unwrap();
        for (paid, shown, refused, took) in [
            (2, None, Some(0), &[1][..]),
            (2, None, Some(1), &[0]),
            (1, None, Some(0), &[]),
            // The node cannot say what became of her last call.
            (1, Some(Err("no")), None, &[0]),
            (0, Some(Err("no")), None, &[]),
        ] {
            let (node, published) = waiting([0, paid], shown, refused);
            let step = receive_by_hand(None, &keys, &node, now(), &mut Vec::new());
            assert_eq!(*published.lock().unwrap(), took);
            match took.is_empty() {
                true => assert!(step.unwrap_err().to_string().ends_with("no")),
                false => assert!(matches!(step, Ok(Step::Receives(_))), "{step:?}"),
            }
        }
    }

    /// Two processes run from copies of one directory. Each looked for a lock
    /// when it started, and there was none. The one that comes second to lock
    /// looks again, and ends.
    #[test]
    fn a_lock_of_another_process_is_seen_before_the_next_one() {
        let node = Arc::new(Mutex::new(Node {
            now: now() as u64,
            pool_only: true,
            ..Node::default()
        }));
        let url = serve(node.clone());
        let (mut alice_rt, mut bob_rt) = parties(&node, &url, 1);
        assert!(alice_rt.round(now()).is_ok());
        assert!(alice_rt.look.done);
        let create = Publish::Create { leg: LegId::Long };
        let (block, signed) = alice_rt.build_block(create).unwrap();
        alice_rt.republish(&signed);
        assert_eq!(creates(&node.lock().unwrap()).len(), 1);
        for _ in 1..=20 {
            let at = now();
            node.lock().unwrap().now = at as u64;
            let _ = bob_rt.round(at);
            if let Err(error) = alice_rt.round(at) {
                assert!(!alice_rt.goes_on_after(&error));
                let send = format!("block {}", encode::hex(&block.hash()));
                assert!(matches!(&error, RuntimeError::OlderCopy(other) if *other == send));
                assert_eq!(creates(&node.lock().unwrap()).len(), 1);
                return;
            }
        }
        panic!("Alice went on: {:?}", alice_rt.take_notes());
    }

    /// The Creates a fake node was given.
    fn creates(node: &Node) -> Vec<Value> {
        node.published
            .iter()
            .filter(|block| {
                block["blockType"] == 2 && block["toAddress"] == encode::address(&PTLC_CONTRACT)
            })
            .cloned()
            .collect()
    }

    /// The Creates published once Alice's first Create is dropped from the
    /// pool, which refuses it from then on, with the frontier momentum moving
    /// on each round or not at all, and whether any round failed.
    fn after_a_dropped_create(momentums: bool) -> (Vec<Value>, bool) {
        after_a_dropped_create_that(momentums, false)
    }

    /// As [`after_a_dropped_create`]; with `comes_back`, the dropped Create
    /// returns to the pool while its replacement is being built.
    fn after_a_dropped_create_that(momentums: bool, comes_back: bool) -> (Vec<Value>, bool) {
        let node = Arc::new(Mutex::new(Node {
            now: now() as u64,
            pool_only: true,
            ..Node::default()
        }));
        let url = serve(node.clone());
        let (mut alice_rt, mut bob_rt) = parties(&node, &url, 1);
        let alice = address(&alice_rt);
        let (mut evicted, mut failed) = (false, false);
        let mut back = 0;
        for _ in 1..=40 {
            let at = now();
            {
                let mut node = node.lock().unwrap();
                node.now = at as u64;
                node.momentum += u64::from(momentums);
            }
            failed |= alice_rt.round(at).is_err();
            let _ = alice_rt.take_notes();
            let _ = bob_rt.round(at);
            let _ = bob_rt.take_notes();
            let mut node = node.lock().unwrap();
            if !evicted && let Some(create) = creates(&node).first().cloned() {
                node.pool.retain(|block| block["hash"] != create["hash"]);
                node.frontiers.remove(&alice);
                node.evicted
                    .push(create["hash"].as_str().unwrap().to_owned());
                node.returning.extend(comes_back.then_some(create));
                evicted = true;
            }
            // Once it is back, two more rounds are enough: a momentum later
            // it could be time to pay more for it.
            back += u32::from(comes_back && evicted && node.returning.is_empty());
            if creates(&node).len() >= 2 || back > 2 {
                break;
            }
        }
        let creates = creates(&node.lock().unwrap());
        (creates, failed)
    }

    /// A block the node no longer holds, here one its pool dropped, is
    /// replaced, at the height it had: a held block is not replaced, but one
    /// the node does not hold must be.
    #[test]
    fn a_block_the_pool_dropped_is_replaced_at_its_height() {
        let (creates, failed) = after_a_dropped_create(true);
        assert!(!failed);
        assert_eq!(creates.len(), 2, "the dropped Create was not replaced");
        assert_eq!(creates[1]["height"], creates[0]["height"]);
        assert_eq!(creates[1]["previousHash"], creates[0]["previousHash"]);
        assert_ne!(
            creates[1]["momentumAcknowledged"],
            creates[0]["momentumAcknowledged"]
        );
    }

    /// A block prepared late in a round is timed by when it was ready: what
    /// the round waited for before it counts, not only the block's build.
    #[test]
    fn a_block_is_timed_from_the_start_of_its_round() {
        let node = Arc::new(Mutex::new(Node {
            now: now() as u64,
            ..Node::default()
        }));
        let url = serve(node.clone());
        let (mut alice_rt, mut bob_rt) = parties(&node, &url, 1);
        for _ in 0..20 {
            let at = now();
            {
                let mut node = node.lock().unwrap();
                node.now = at as u64;
                // Each of Alice's rounds waits on the node before anything
                // else, until her Create is prepared.
                node.stall = Some(Duration::from_millis(2_100));
            }
            let _ = alice_rt.round(at);
            if let Some(prepared) = alice_rt.journal.prepared_sends().first() {
                assert!(
                    prepared.prepared_at >= at + 2,
                    "{} {at}",
                    prepared.prepared_at
                );
                return;
            }
            node.lock().unwrap().stall = None;
            let _ = bob_rt.round(at);
        }
        panic!("Alice never prepared her Create");
    }

    /// A dropped block can reach the node again, from a peer, after the
    /// runtime read that the node does not hold it. A replacement built on
    /// top of it would execute too, so the runtime takes it as accepted.
    #[test]
    fn a_dropped_block_that_comes_back_is_not_replaced() {
        let (creates, failed) = after_a_dropped_create_that(true, true);
        assert!(!failed);
        let stacked = creates.iter().any(|create| {
            creates
                .iter()
                .any(|other| create["previousHash"] == other["hash"])
        });
        assert!(
            !stacked,
            "a replacement was built on its original: {creates:?}"
        );
        assert_eq!(creates.len(), 1);
    }

    /// On the same frontier and momentum, a replacement would be the same
    /// block again, which the session refuses as a conflict, and `run` used
    /// to stop on it. Now the runtime waits for a new momentum.
    #[test]
    fn a_replacement_waits_for_a_new_momentum() {
        let (creates, failed) = after_a_dropped_create(false);
        assert!(!failed, "a round failed");
        assert_eq!(creates.len(), 1);
    }

    /// A Create the pool dropped is not published again between the
    /// funder's deadline and the entry's expiry, although the session still
    /// asks for it. From the expiry on it goes out again: the contract
    /// refuses a Create confirmed then and refunds it, and the leg ends. The
    /// session used to ask for the Create until the process stopped.
    #[test]
    fn a_create_dropped_past_its_deadline_goes_out_again_from_the_expiry() {
        let node = Arc::new(Mutex::new(Node {
            now: now() as u64,
            pool_only: true,
            ..Node::default()
        }));
        let url = serve(node.clone());
        let (mut alice_rt, mut bob_rt) = parties(&node, &url, 1);
        let alice = address(&alice_rt);
        let Terms::V1a(agreement) = alice_rt.terms.clone() else {
            unreachable!()
        };
        let expiry = agreement.long.expiry;
        assert!(agreement.alice_fund_deadline() < expiry - 1);
        // Alice prepares her Create, and the pool drops it.
        for _ in 0..20 {
            let at = now();
            node.lock().unwrap().now = at as u64;
            let _ = alice_rt.round(at);
            let _ = alice_rt.take_notes();
            let _ = bob_rt.round(at);
            let _ = bob_rt.take_notes();
            if !creates(&node.lock().unwrap()).is_empty() {
                break;
            }
        }
        {
            let mut node = node.lock().unwrap();
            let create = creates(&node).first().cloned().expect("no Create");
            node.pool.retain(|block| block["hash"] != create["hash"]);
            node.frontiers.remove(&alice);
            node.evicted
                .push(create["hash"].as_str().unwrap().to_owned());
        }
        // Past her deadline and before the expiry, the Create is held.
        let late = expiry + 10_000;
        for round in 0..3 {
            {
                let mut node = node.lock().unwrap();
                node.now = (expiry - 1) as u64;
                node.momentum += 1;
            }
            let _ = alice_rt.round(late + round);
            let notes = alice_rt.take_notes();
            assert!(
                notes
                    .iter()
                    .any(|note| note.starts_with("holding CreateLong")),
                "{notes:?}"
            );
        }
        assert_eq!(creates(&node.lock().unwrap()).len(), 1);
        // From the expiry on, the node takes the Create and a momentum
        // confirms it, and the contract makes no entry of it.
        {
            let mut node = node.lock().unwrap();
            node.now = expiry as u64;
            node.pool_only = false;
            node.creates.clear();
        }
        for round in 3..10 {
            node.lock().unwrap().momentum += 1;
            let _ = alice_rt.round(late + round);
            let _ = alice_rt.take_notes();
            if alice_rt.session().summary().done {
                break;
            }
        }
        let summary = alice_rt.session().summary();
        assert!(summary.done, "{summary:?}");
        assert_eq!(summary.long, LegEnd::NotFunded);
    }

    /// Once a block is built, which can take a proof-of-work search, the
    /// chain's clock is read again before a Create is kept. A Create is
    /// permitted before the deadline and from the expiry on, but not in
    /// between, so that it would be permitted at the end of time proves
    /// nothing.
    #[test]
    fn a_built_create_is_checked_against_the_chain_again() {
        let node = Arc::new(Mutex::new(Node {
            now: now() as u64,
            ..Node::default()
        }));
        let url = serve(node.clone());
        let (alice_rt, _) = parties(&node, &url, 1);
        let Terms::V1a(agreement) = alice_rt.terms.clone() else {
            unreachable!()
        };
        let create = Publish::Create { leg: LegId::Long };
        for (chain_time, permitted) in [
            (agreement.alice_fund_deadline() - 1, true),
            (agreement.alice_fund_deadline(), false),
            (agreement.long.expiry - 1, false),
            (agreement.long.expiry, true),
        ] {
            node.lock().unwrap().now = chain_time as u64;
            let objection = alice_rt.chain_objects(create, chain_time).unwrap();
            assert_eq!(objection.is_none(), permitted, "at {chain_time}");
        }
    }

    /// A round searches for proof of work for its budget in all, however
    /// many searches it starts: once the budget is spent, a further search
    /// in the round fails at once, and the next round has the whole budget
    /// again. A round can try an action once on each pass over the
    /// session's actions, and each try used to search for the full budget.
    #[test]
    fn a_round_searches_for_proof_of_work_for_its_budget_in_all() {
        let node = Arc::new(Mutex::new(Node {
            now: now() as u64,
            // Twice this is just within the engine's limit.
            base: Some(333_333),
            fused: Some(0),
            ..Node::default()
        }));
        let url = serve(node.clone());
        let (mut alice_rt, _) = parties(&node, &url, 1);
        alice_rt.work_budget = Duration::from_millis(600);
        alice_rt.work_left = alice_rt.work_budget;
        let receive = |position| Template::receive(position, [0x5a; 32]);
        let started = Instant::now();
        // A search may find a nonce by chance and spend only part of the
        // budget; the next one goes on with what is left.
        loop {
            match alice_rt.sign(receive, PlasmaQuote::with_margin, None) {
                Err(RuntimeError::Work) => break,
                Ok(_) => {}
                Err(error) => panic!("{error:?}"),
            }
        }
        assert!(started.elapsed() >= alice_rt.work_budget);
        assert!(alice_rt.work_left.is_zero());
        let again = Instant::now();
        assert!(matches!(
            alice_rt.sign(receive, PlasmaQuote::with_margin, None),
            Err(RuntimeError::Work)
        ));
        assert!(again.elapsed() < alice_rt.work_budget / 2);
        let _ = alice_rt.round(now());
        assert_eq!(alice_rt.work_left, alice_rt.work_budget);
    }

    /// A reorganization can put a different contract receive, such as a
    /// third party's ProxyUnlock, at a height the scan read before. So the
    /// scan reads again from the first block not yet deep enough to stay,
    /// as the unlocker's own chain is read again until confirmed. It used
    /// to resume after the last block it read.
    #[test]
    fn the_contract_scan_reads_shallow_blocks_again() {
        let node = Arc::new(Mutex::new(Node {
            now: now() as u64,
            ..Node::default()
        }));
        let url = serve(node.clone());
        let (_, mut bob_rt) = parties(&node, &url, 2);
        let entry = [0x3e; 32];
        {
            let mut node = node.lock().unwrap();
            let detail = node.detail();
            node.blocks.insert(
                encode::hex(&entry),
                json!({"hash": encode::hex(&entry), "height": 1, "blockType": 2,
                       "pairedAccountBlock": {"height": 5}, "confirmationDetail": detail}),
            );
            let deep = json!({"numConfirmations": 2, "momentumHeight": 100,
                              "momentumHash": encode::hex(&[0xaa; 32]),
                              "momentumTimestamp": node.now});
            for height in 5..=8u64 {
                let from = format!("{:064x}", 0xf000 + height);
                node.blocks.insert(
                    from.clone(),
                    json!({"hash": from, "height": 1, "blockType": 2, "data": null,
                           "toAddress": encode::address(&PTLC_CONTRACT)}),
                );
                // The agreement asks for two confirmations. Block 7 has one,
                // and block 8 none yet.
                let confirmation = match height {
                    5 | 6 => deep.clone(),
                    7 => detail.clone(),
                    _ => Value::Null,
                };
                node.contract.push(json!({
                    "hash": format!("{:064x}", 0xc000 + height), "height": height,
                    "blockType": 5, "fromBlockHash": from,
                    "address": encode::address(&PTLC_CONTRACT),
                    "confirmationDetail": confirmation,
                }));
            }
        }
        bob_rt.scan_contract(LegId::Short, entry, now()).unwrap();
        assert_eq!(bob_rt.contract_scan.map(|scan| scan.next), Some(7));
        // Once deep enough, the scan moves past them.
        {
            let mut node = node.lock().unwrap();
            for block in &mut node.contract {
                block["confirmationDetail"]["numConfirmations"] = json!(2);
                block["confirmationDetail"]["momentumHash"] = json!(encode::hex(&[0xaa; 32]));
                block["confirmationDetail"]["momentumHeight"] = json!(100);
                block["confirmationDetail"]["momentumTimestamp"] = json!(0);
            }
        }
        bob_rt.scan_contract(LegId::Short, entry, now()).unwrap();
        assert_eq!(bob_rt.contract_scan.map(|scan| scan.next), Some(9));
    }

    /// The node shows each receive of the contract with its send. The scan asks
    /// for a send only if it is not shown whole, so that others who keep the
    /// contract busy cost Bob no call for each of theirs.
    #[test]
    fn the_contract_scan_asks_for_no_send_that_the_node_shows() {
        let node = Arc::new(Mutex::new(Node {
            now: now() as u64,
            ..Node::default()
        }));
        let url = serve(node.clone());
        let (_, mut bob_rt) = parties(&node, &url, 2);
        let entry = [0x3e; 32];
        let hash = |height: u64| format!("{:064x}", 0xf000 + height);
        {
            let mut node = node.lock().unwrap();
            let detail = node.detail();
            node.blocks.insert(
                encode::hex(&entry),
                json!({"hash": encode::hex(&entry), "height": 1, "blockType": 2,
                       "pairedAccountBlock": {"height": 5}, "confirmationDetail": detail}),
            );
            for height in 5..=40u64 {
                let mut send = json!({"hash": hash(height), "height": 1, "blockType": 2,
                    "data": null, "toAddress": encode::address(&PTLC_CONTRACT),
                    "confirmationDetail": detail});
                match height {
                    // No momentum, another send, and none at all.
                    38 => send["confirmationDetail"] = Value::Null,
                    39 => send["hash"] = json!(hash(1)),
                    40 => send = Value::Null,
                    _ => {}
                }
                node.contract.push(json!({
                    "hash": format!("{:064x}", 0xc000 + height), "height": height,
                    "blockType": 5, "fromBlockHash": hash(height),
                    "address": encode::address(&PTLC_CONTRACT),
                    "confirmationDetail": detail, "pairedAccountBlock": send,
                }));
            }
        }
        for _ in 0..3 {
            node.lock().unwrap().asked.clear();
            bob_rt.scan_contract(LegId::Short, entry, now()).unwrap();
            let asked = node.lock().unwrap().asked.clone();
            assert_eq!(asked, [encode::hex(&entry), hash(38), hash(39), hash(40)]);
        }
    }

    /// A reorganization shallower than the agreement's depth can drop
    /// receives before the one that created the entry, and so move that
    /// receive lower, and an unlock received after it to a height below
    /// the one the scan started at. The scan reads the Create's height
    /// again until its receive is deep. It used to keep the height it
    /// first read, and so could miss a third party's ProxyUnlock received
    /// in between.
    #[test]
    fn the_contract_scan_follows_a_create_that_a_reorganization_moves_lower() {
        let node = Arc::new(Mutex::new(Node {
            now: now() as u64,
            ..Node::default()
        }));
        let url = serve(node.clone());
        let (_, mut bob_rt) = parties(&node, &url, 2);
        let entry = [0x3e; 32];
        let proxy = format!("{:064x}", 0xf009);
        let receive = |height: u64, from: &str, confirmation: &Value| {
            json!({
                "hash": format!("{:064x}", 0xc000 + height), "height": height,
                "blockType": 5, "fromBlockHash": from,
                "address": encode::address(&PTLC_CONTRACT),
                "confirmationDetail": confirmation,
            })
        };
        let created_at = |node: &mut Node, height: u64| {
            let detail = node.detail();
            node.blocks.insert(
                encode::hex(&entry),
                json!({"hash": encode::hex(&entry), "height": 1, "blockType": 2,
                       "pairedAccountBlock": {"height": height}, "confirmationDetail": detail}),
            );
        };
        {
            // Two other receives, then the Create's, none of them deep.
            let mut node = node.lock().unwrap();
            created_at(&mut node, 10);
            let detail = node.detail();
            node.contract = vec![
                receive(8, &format!("{:064x}", 0xf008), &detail),
                receive(9, &format!("{:064x}", 0xf00a), &detail),
                receive(10, &encode::hex(&entry), &detail),
            ];
        }
        bob_rt.scan_contract(LegId::Short, entry, now()).unwrap();
        assert_eq!(bob_rt.contract_scan.map(|scan| scan.next), Some(10));
        {
            // The other two are dropped: the Create's receive moves to 8,
            // and another send is received at 9. A third party's
            // ProxyUnlock of the entry could be that send: the scan must
            // read it.
            let mut node = node.lock().unwrap();
            created_at(&mut node, 8);
            node.blocks.insert(
                proxy.clone(),
                json!({"hash": proxy, "height": 3, "blockType": 2, "data": null,
                       "toAddress": encode::address(&PTLC_CONTRACT)}),
            );
            let detail = node.detail();
            node.contract = vec![
                receive(8, &encode::hex(&entry), &detail),
                receive(9, &proxy, &detail),
            ];
            node.asked.clear();
        }
        bob_rt.scan_contract(LegId::Short, entry, now()).unwrap();
        assert!(node.lock().unwrap().asked.contains(&proxy));
        assert_eq!(bob_rt.contract_scan.map(|scan| scan.next), Some(8));
        // Once the Create's receive is deep, it stays, and so does the
        // height the scan starts no lower than.
        {
            let mut node = node.lock().unwrap();
            for block in &mut node.contract {
                block["confirmationDetail"]["numConfirmations"] = json!(2);
            }
        }
        bob_rt.scan_contract(LegId::Short, entry, now()).unwrap();
        assert_eq!(
            bob_rt
                .contract_scan
                .map(|scan| (scan.next, scan.created_deep)),
            Some((10, true))
        );
        created_at(&mut node.lock().unwrap(), 1);
        node.lock().unwrap().asked.clear();
        bob_rt.scan_contract(LegId::Short, entry, now()).unwrap();
        assert_eq!(bob_rt.contract_scan.map(|scan| scan.next), Some(10));
        assert!(node.lock().unwrap().asked.is_empty());
    }

    /// A Bitcoin node that answers each method from `answers`, which a test
    /// may change between calls. It keeps the last transaction broadcast to
    /// it under `sent`. It refuses the methods named under `failing`, or
    /// every one for `all`. While `damage` is there, answers arrive damaged,
    /// and a method without one gets an error.
    fn bitcoin_node(
        answers: Arc<Mutex<HashMap<&'static str, Value>>>,
        damage: Arc<Mutex<Option<damaged::Damage>>>,
    ) -> String {
        simulated::serve(move |body| {
            let request: Value = serde_json::from_slice(body).unwrap();
            let method = request["method"].as_str().unwrap();
            let (result, error) = {
                let mut answers = answers.lock().unwrap();
                let failing = answers.get("failing").and_then(Value::as_str);
                if failing.is_some_and(|calls| {
                    calls == "all" || calls.split(' ').any(|call| call == method)
                }) {
                    (Value::Null, json!({"code": -28, "message": "Loading"}))
                } else if method == "getrawtransaction"
                    && let Some(only) = answers.get("only transaction")
                    && request["params"][0] != *only
                {
                    (Value::Null, json!({"code": -5, "message": "unknown"}))
                } else {
                    if method == "sendrawtransaction" {
                        answers.insert("sent", request["params"][0].clone());
                    }
                    if method == "submitpackage" {
                        answers.insert("package", request["params"][0].clone());
                    }
                    match answers.get(method) {
                        Some(answer) => (answer.clone(), Value::Null),
                        None if method == "signrawtransactionwithwallet" => {
                            (wallet_signed(&request["params"][0]), Value::Null)
                        }
                        None if damage.lock().unwrap().is_some() => {
                            (Value::Null, json!({"code": -5, "message": "nothing"}))
                        }
                        None => panic!("no answer for {method}"),
                    }
                }
            };
            let response = json!({"result": result, "error": error, "id": request["id"]});
            Some(answer_with(&response, &mut damage.lock().unwrap()))
        })
    }

    /// The wallet's answer: the transaction with a signature of the right
    /// size in each input.
    fn wallet_signed(unsigned: &Value) -> Value {
        use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};

        let mut transaction: bitcoin::Transaction =
            deserialize_hex(unsigned.as_str().unwrap()).unwrap();
        for input in &mut transaction.input {
            input.witness = bitcoin::Witness::from_slice(&[[0x01; 64]]);
        }
        json!({"complete": true, "hex": serialize_hex(&transaction)})
    }

    /// Before it signs anything, a runtime refuses nodes off the agreed
    /// chains: NoM mainnet even when the agreement names it, another NoM
    /// chain or genesis, and for v1b a missing Bitcoin node, another
    /// Bitcoin network or genesis, a transaction index still syncing, or a
    /// release older than [`MIN_VERSION`]. A recheck needs no index, so it
    /// asks for neither the index nor the release.
    #[test]
    fn nodes_off_the_agreed_chains_are_refused() {
        use std::{fs::OpenOptions, os::unix::fs::OpenOptionsExt};

        use crate::session::{
            agreement::BitcoinNetwork,
            tests::{agreement, bitcoin_swap::bitcoin_agreement},
        };

        let node = Arc::new(Mutex::new(Node::default()));
        let nom = NomClient::new(&serve(node.clone()), Limits::default()).unwrap();
        let refused =
            |result: Result<(), RuntimeError>| matches!(result, Err(RuntimeError::Network));

        let mut pair = agreement();
        pair.chain_id = 69;
        pair.genesis = GENESIS;
        let v1a = Terms::V1a(pair.clone());
        assert!(check_nodes(&v1a, &nom, None, true).is_ok());
        let mut other_genesis = pair.clone();
        other_genesis.genesis = [0x48; 32];
        assert!(refused(check_nodes(
            &Terms::V1a(other_genesis),
            &nom,
            None,
            true
        )));
        node.lock().unwrap().chain = Some(70);
        assert!(refused(check_nodes(&v1a, &nom, None, true)));
        // Chain 1 is mainnet: refused even when node and agreement agree.
        node.lock().unwrap().chain = Some(1);
        let mut mainnet = pair;
        mainnet.chain_id = 1;
        assert!(refused(check_nodes(&Terms::V1a(mainnet), &nom, None, true)));
        node.lock().unwrap().chain = None;

        let mut swap = bitcoin_agreement();
        swap.chain_id = 69;
        swap.genesis = GENESIS;
        let v1b = Terms::V1b(swap.clone());
        let answers = Arc::new(Mutex::new(HashMap::from([
            (
                "getblockchaininfo",
                json!({"chain": "regtest", "blocks": 200, "mediantime": 1_000}),
            ),
            ("getblockhash", json!(encode::hex(&swap.bitcoin.genesis))),
            (
                "getindexinfo",
                json!({"txindex": {"synced": true, "best_block_height": 200}}),
            ),
            ("getnetworkinfo", json!({"version": MIN_VERSION})),
        ])));
        let cookie = directory().join(".cookie");
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&cookie)
            .unwrap()
            .write_all(b"__cookie__:node")
            .unwrap();
        let bitcoin = BitcoinClient::new(
            &bitcoin_node(answers.clone(), Arc::default()),
            &cookie,
            None,
        )
        .unwrap();
        let check = |index| check_nodes(&v1b, &nom, Some(&bitcoin), index);
        assert!(check(true).is_ok());
        assert!(refused(check_nodes(&v1b, &nom, None, true)));
        let answer = |method, value| {
            answers.lock().unwrap().insert(method, value);
        };
        answer(
            "getblockchaininfo",
            json!({"chain": "main", "blocks": 200, "mediantime": 1_000}),
        );
        assert!(refused(check(false)));
        answer(
            "getblockchaininfo",
            json!({"chain": "regtest", "blocks": 200, "mediantime": 1_000}),
        );
        answer("getblockhash", json!(encode::hex(&[0x10; 32])));
        assert!(refused(check(false)));
        answer("getblockhash", json!(encode::hex(&swap.bitcoin.genesis)));
        answer(
            "getindexinfo",
            json!({"txindex": {"synced": false, "best_block_height": 100}}),
        );
        assert!(matches!(check(true), Err(RuntimeError::BitcoinIndex)));
        assert!(check(false).is_ok());
        answer(
            "getindexinfo",
            json!({"txindex": {"synced": true, "best_block_height": 200}}),
        );
        answer("getnetworkinfo", json!({"version": MIN_VERSION - 1}));
        assert!(matches!(
            check(true),
            Err(RuntimeError::BitcoinVersion(version)) if version == MIN_VERSION - 1
        ));
        assert!(check(false).is_ok());
        answer("getnetworkinfo", json!({"version": MIN_VERSION}));

        let mut signet = swap;
        signet.bitcoin.network = BitcoinNetwork::Signet;
        let signet = Terms::V1b(signet);
        let check_signet = |index| check_nodes(&signet, &nom, Some(&bitcoin), index);
        assert!(refused(check_signet(true)));
        answer(
            "getblockchaininfo",
            json!({"chain": "signet", "blocks": 200, "mediantime": 1_000}),
        );
        assert!(check_signet(true).is_ok());
        assert!(refused(check(true)));
    }

    /// An own send counts as confirmed only at the agreement's depth: here
    /// two momentums, while the node shows Alice's Create under one.
    #[test]
    fn an_own_send_waits_for_the_agreed_confirmations() {
        let node = Arc::new(Mutex::new(Node {
            now: now() as u64,
            ..Node::default()
        }));
        let url = serve(node.clone());
        let (mut alice_rt, mut bob_rt) = parties(&node, &url, 2);
        let published = || {
            node.lock()
                .unwrap()
                .blocks
                .values()
                .any(|block| block["toAddress"] == encode::address(&PTLC_CONTRACT))
        };
        let round = |alice_rt: &mut Runtime<Mailbox>, bob_rt: &mut Runtime<Mailbox>| {
            let at = now();
            node.lock().unwrap().now = at as u64;
            let _ = alice_rt.round(at);
            let _ = bob_rt.round(at);
            let _ = bob_rt.take_notes();
            alice_rt
                .take_notes()
                .iter()
                .any(|note| note == "CreateLong confirmed")
        };
        let mut since = 0;
        for _ in 0..40 {
            assert!(
                !round(&mut alice_rt, &mut bob_rt),
                "Alice's Create confirmed under one momentum"
            );
            if published() {
                since += 1;
                if since == 3 {
                    break;
                }
            }
        }
        assert!(published(), "Alice never published her Create");
        // Alice publishes her Create again while it is unconfirmed, and the
        // node answers with the depth it gives every block.
        node.lock().unwrap().depth = Some(2);
        assert!(
            round(&mut alice_rt, &mut bob_rt),
            "Alice's Create was not confirmed under two momentums"
        );
    }

    /// Without the fix, eight streamed payouts held a party's Create back
    /// for eight rounds. No receive is signed while a send waits to be
    /// prepared, a receive the node holds does not hold up a send, and before
    /// its Unlock is confirmed, a party takes no payout but its own.
    #[test]
    fn a_stream_of_payouts_does_not_hold_back_a_send() {
        for party in [Role::Alice, Role::Bob] {
            let (quiet, _) = create_round(party, 0);
            let (flooded, _) = create_round(party, 8);
            assert_ne!(quiet, usize::MAX, "{party:?}'s Create was never prepared");
            assert!(
                flooded <= quiet,
                "{party:?}'s Create prepared in round {flooded}, {quiet} without payouts"
            );
        }
    }
}
