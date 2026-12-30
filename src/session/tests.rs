//! Synthetic fixtures for the session tests. Every key and account here is a
//! test value.

mod agreement;
pub(crate) mod bitcoin_swap;
mod expectation;
mod hostile;
mod journal;
mod lock;
mod machine;
mod peer_vectors;
mod scenarios;
mod sim;
pub(crate) use sim::Rng;
mod sim_v1b;
mod status;

use std::{
    cell::RefCell,
    env,
    fs::{self, DirBuilder},
    io,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    process,
    sync::atomic::{AtomicUsize, Ordering},
};

use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use ptlc_crypto_core::{CompletionSecret, signing::SigningKey};

use super::{
    EntryView, LegId, Role,
    agreement::{Agreement, Leg, Party, Terms, Timing},
    lock::lock,
    v1a,
};
use crate::nom::{Address, Hash, QSR, ZNN, amount_from_u128};

pub(crate) const E_SHORT: i64 = 50_000;
pub(crate) const E_LONG: i64 = 100_000;
pub(crate) const LONG_ID: Hash = [0x51; 32];
pub(crate) const SHORT_ID: Hash = [0x52; 32];

const ALICE_LOCK: [u8; 32] = [0x31; 32];
const BOB_LOCK: [u8; 32] = [0x32; 32];
const SECRET: [u8; 32] = [0x41; 32];

const fn account(tag: u8) -> Address {
    let mut account = [tag; 20];
    account[0] = 0;
    account
}

pub(crate) const ALICE_ACCOUNT: Address = account(0xa1);
pub(crate) const BOB_ACCOUNT: Address = account(0xb2);

pub(crate) fn identity(role: Role) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&match role {
        Role::Alice => [0x11; 32],
        Role::Bob => [0x22; 32],
    })
}

pub(crate) fn lock_secret(role: Role) -> [u8; 32] {
    match role {
        Role::Alice => ALICE_LOCK,
        Role::Bob => BOB_LOCK,
    }
}

pub(crate) fn lock_key(role: Role) -> SigningKey {
    SigningKey::from_mut_bytes(&mut lock_secret(role)).unwrap()
}

pub(crate) fn secret() -> CompletionSecret {
    CompletionSecret::from_mut_bytes(&mut SECRET.clone()).unwrap()
}

fn adaptor() -> [u8; 33] {
    let secret = SecretKey::from_slice(&SECRET).unwrap();
    PublicKey::from_secret_key(&Secp256k1::signing_only(), &secret).serialize()
}

pub(crate) fn agreement() -> Agreement {
    Agreement {
        version: Agreement::VERSION,
        session: [0x05; 32],
        chain_id: 3,
        genesis: [0x07; 32],
        confirmations: 2,
        alice: Party {
            identity: identity(Role::Alice).verifying_key().to_bytes(),
            account: ALICE_ACCOUNT,
        },
        bob: Party {
            identity: identity(Role::Bob).verifying_key().to_bytes(),
            account: BOB_ACCOUNT,
        },
        adaptor: adaptor(),
        long: Leg {
            token: ZNN,
            amount: 150_000_000,
            lock_key: lock_key(Role::Alice).verification_key().to_bytes(),
            expiry: E_LONG,
        },
        short: Leg {
            token: QSR,
            amount: 2_000_000_000,
            lock_key: lock_key(Role::Bob).verification_key().to_bytes(),
            expiry: E_SHORT,
        },
        timing: Timing {
            confirm: 60,
            skew: 30,
            alice_window: 600,
            bob_window: 300,
        },
    }
}

/// The fixture agreement as session terms.
pub(crate) fn terms() -> Terms {
    Terms::V1a(agreement())
}

/// The funder's pre-signature for this leg and entry.
pub(crate) fn pre_signature(leg: LegId, entry_id: &Hash) -> [u8; 65] {
    let funder = match leg {
        LegId::Long => Role::Alice,
        LegId::Short => Role::Bob,
    };
    v1a::pre_sign(
        &agreement(),
        leg,
        entry_id,
        &lock_secret(funder),
        &[0xaa; 32],
    )
    .unwrap()
}

/// The entry the contract holds for this leg when the funder followed the
/// agreement.
pub(crate) fn entry(leg: LegId, id: Hash) -> EntryView {
    let agreement = agreement();
    let terms = agreement.leg(leg);
    let (creator, destination) = match leg {
        LegId::Long => (ALICE_ACCOUNT, BOB_ACCOUNT),
        LegId::Short => (BOB_ACCOUNT, ALICE_ACCOUNT),
    };
    EntryView {
        id,
        creator,
        token: terms.token,
        amount: amount_from_u128(terms.amount),
        expiration_time: terms.expiry,
        point_type: 1,
        point_lock: lock(&agreement, leg).unwrap().to_vec(),
        destination,
    }
}

/// The directories that this thread has made. Each test has a thread of its own,
/// so they go with it, also if it fails. A run of all tests would otherwise
/// leave thousands behind, and a full disk fails tests that have no fault. With
/// `PTLC_KEEP_FOLDERS` set they stay, for a look at a journal.
struct Made(Vec<PathBuf>);

impl Drop for Made {
    fn drop(&mut self) {
        if env::var_os("PTLC_KEEP_FOLDERS").is_none() {
            for path in &self.0 {
                // Most tests that make many have removed them.
                let _ = fs::remove_dir_all(path);
            }
        }
    }
}

thread_local! {
    static MADE: RefCell<Made> = const { RefCell::new(Made(Vec::new())) };
}

/// A fresh private directory for one journal, until the thread ends.
pub(crate) fn directory() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    fresh_directory("ptlc-session", &NEXT)
}

/// A new private directory in the temporary directory, named
/// `{prefix}-{process id}-{index}` with the first free index from `next`.
/// The name is predictable, so a directory that exists is never used: an
/// earlier run whose process had the same id may have left it behind.
pub(crate) fn fresh_directory(prefix: &str, next: &AtomicUsize) -> PathBuf {
    loop {
        let index = next.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!("{prefix}-{}-{index}", process::id()));
        match DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => {
                MADE.with_borrow_mut(|made| made.0.push(path.clone()));
                return path;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("cannot create {}: {error}", path.display()),
        }
    }
}

#[test]
fn a_test_leaves_no_directory_behind() {
    let make = || {
        let path = directory();
        fs::write(path.join("journal"), b"a test's").unwrap();
        path
    };
    let own = make();
    let other = std::thread::spawn(make).join().unwrap();
    assert!(own.exists() && !other.exists());
}

#[test]
fn a_directory_an_earlier_run_left_behind_is_skipped() {
    let prefix = "ptlc-fresh-test";
    let left = env::temp_dir().join(format!("{prefix}-{}-0", process::id()));
    fs::create_dir_all(&left).unwrap();
    fs::write(left.join("journal"), b"another run's").unwrap();
    let next = AtomicUsize::new(0);
    let fresh = fresh_directory(prefix, &next);
    assert_ne!(fresh, left);
    assert_eq!(fs::read_dir(&fresh).unwrap().count(), 0);
    assert!(left.join("journal").exists());
    for path in [fresh, left] {
        fs::remove_dir_all(path).unwrap();
    }
}
