//! Live acceptance of the NoM client against a local go-zenon devnet (MVP M0).
//!
//! Ignored by default. Start a devnet with upstream go-zenon
//! `test/devnet/up.sh all-on`, then run:
//!
//! ```text
//! PTLC_DEVNET_RPC=http://127.0.0.1:35997 \
//! PTLC_DEVNET_FUNDER_SEED=<hex> PTLC_DEVNET_RECIPIENT_SEED=<hex> \
//! cargo test --test devnet_nom -- --ignored --nocapture
//! ```
//!
//! The seeds are 32-byte Ed25519 seeds of devnet test accounts. The funder
//! needs ZNN and fused plasma; the recipient needs fused plasma. Neither may
//! be a pillar's producing address, such as devnet account 0: the pillar's
//! node sends contract updates from it on its own, and a block of the test
//! that loses its height to one of them is never confirmed. The test
//! refuses chain identifier 1.
//!
//! It publishes, on the live chain:
//! - a BIP340 Create, and an Unlock whose signature completes an adaptor
//!   pre-signature; the Unlock send then yields the adaptor secret;
//! - a `PointTypeSecp256k1Point` Create and the Unlock that reveals its scalar;
//! - a Create that expires and its Reclaim;
//! - the receive block for each payout and refund.

use std::{
    env,
    thread::sleep,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use ptlc_crypto_core::{
    AdaptorPoint, CompletionSecret, PreSignature,
    nom_unlock::{FixedUnlock, UnlockCall},
    signing::SigningKey,
};
use ptlc_swap_engine::{
    http::Limits,
    nom::{
        Address, Hash, PTLC_CONTRACT, ZNN,
        abi::{self, PointType},
        amount_from_u128,
        block::{Account, Position, SignedBlock, Template},
        client::{NomClient, ObservedBlock, PtlcEntry},
    },
};
use serde_json::Value;

const ONE_ZNN: u128 = 100_000_000;
const WAIT: Duration = Duration::from_secs(180);
const POLL: Duration = Duration::from_secs(1);

fn seed(name: &str) -> [u8; 32] {
    let text = env::var(name).unwrap_or_else(|_| panic!("set {name}"));
    let bytes: Vec<u8> = (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect();
    bytes.try_into().expect("a 32-byte hex seed")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

struct Devnet {
    client: NomClient,
    chain_id: u64,
}

impl Devnet {
    fn connect() -> Self {
        let url = env::var("PTLC_DEVNET_RPC").expect("set PTLC_DEVNET_RPC");
        let client = NomClient::new(&url, Limits::default()).unwrap();
        let chain_id = client.frontier_momentum().unwrap().chain_id;
        assert_ne!(chain_id, 1, "refusing a mainnet chain identifier");
        Self { client, chain_id }
    }

    fn now(&self) -> i64 {
        self.client.frontier_momentum().unwrap().timestamp as i64
    }

    fn wait<T>(&self, what: &str, mut probe: impl FnMut() -> Option<T>) -> T {
        let start = Instant::now();
        loop {
            if let Some(value) = probe() {
                return value;
            }
            assert!(start.elapsed() < WAIT, "timed out waiting for {what}");
            sleep(POLL);
        }
    }

    /// Fill, sign and publish one block paid with fused plasma, then wait
    /// until a momentum confirms it.
    fn publish(
        &self,
        account: &Account,
        template: impl Fn(Position) -> Template,
    ) -> (SignedBlock, ObservedBlock) {
        let address = account.address();
        let position = self.client.next_position(self.chain_id, &address).unwrap();
        let unpaid = template(position);
        let quote = self
            .client
            .plasma_quote(
                &address,
                unpaid.block_type,
                &unpaid.to_address,
                &unpaid.data,
            )
            .unwrap();
        let signed = account
            .sign(
                unpaid.with_fused_plasma(
                    quote
                        .fused_with_margin()
                        .expect("the block would need PoW or more plasma"),
                ),
            )
            .unwrap();
        assert_eq!(
            signed.hash(),
            signed.template().hash_for(&address),
            "signed hash"
        );
        self.client.publish(&signed).unwrap();
        let observed = self.confirmed(&signed.hash());
        (signed, observed)
    }

    fn confirmed(&self, hash: &Hash) -> ObservedBlock {
        self.wait("a confirmation", || {
            self.client
                .account_block(hash)
                .unwrap()
                .filter(|block| block.confirmation.is_some())
        })
    }

    fn send(&self, account: &Account, amount: u128, data: Vec<u8>) -> (SignedBlock, ObservedBlock) {
        self.publish(account, |position| {
            Template::send(
                position,
                PTLC_CONTRACT,
                amount_from_u128(amount),
                ZNN,
                data.clone(),
            )
        })
    }

    /// Receive the contract's send to `account` for which `matches` holds.
    fn receive_from_contract(&self, account: &Account, matches: impl Fn(&Value) -> bool) -> Value {
        let address = account.address();
        let pending = self.wait("a contract payout", || {
            self.client
                .unreceived_blocks(&address, 0, 50)
                .unwrap()
                .into_iter()
                .map(|block| (block.hash, json(&block)))
                .find(|(_, json)| matches(json))
        });
        self.publish(account, |position| Template::receive(position, pending.0));
        pending.1
    }

    fn entry(&self, id: &Hash, present: bool) -> Option<PtlcEntry> {
        self.wait(
            if present {
                "an entry"
            } else {
                "the entry to close"
            },
            || {
                let entry = self.client.ptlc_entry(id).unwrap();
                (entry.is_some() == present).then_some(entry)
            },
        )
    }
}

fn json(block: &ObservedBlock) -> Value {
    serde_json::from_str(block.json.get()).unwrap()
}

fn contract_payout(amount: u128) -> impl Fn(&Value) -> bool {
    move |block| {
        block["address"] == "z1qxemdeddedxptlcxxxxxxxxxxxxxxxxx6lqady"
            && block["amount"] == amount.to_string()
            && block["tokenStandard"] == "zts1znnxxxxxxxxxxxxx9z4ulx"
    }
}

/// The entry the contract should hold for a ZNN Create.
fn expected(
    id: Hash,
    parties: (Address, Address),
    amount: u128,
    expiry: i64,
    lock: (PointType, &[u8]),
) -> PtlcEntry {
    PtlcEntry {
        id,
        creator: parties.0,
        token: ZNN,
        amount: amount_from_u128(amount),
        expiration_time: expiry,
        point_type: lock.0 as u8,
        point_lock: lock.1.to_vec(),
        destination: parties.1,
    }
}

#[test]
#[ignore = "needs a local go-zenon devnet; see the module documentation"]
fn create_unlock_reclaim_and_receive_on_a_devnet() {
    let devnet = Devnet::connect();
    let funder = Account::from_seed(&mut seed("PTLC_DEVNET_FUNDER_SEED"));
    let recipient = Account::from_seed(&mut seed("PTLC_DEVNET_RECIPIENT_SEED"));
    let (alice, bob) = (funder.address(), recipient.address());
    let secp = Secp256k1::new();
    println!(
        "chain {} alice {} bob {}",
        devnet.chain_id,
        hex(&alice),
        hex(&bob)
    );

    // Synthetic secrets: the adaptor scalar `t` and a BIP340 lock key.
    let mut lock_secret = [0x5a; 32];
    let lock = SigningKey::from_mut_bytes(&mut lock_secret).unwrap();
    let lock_key = lock.verification_key().to_bytes();
    let t = [0x3c; 32];
    let adaptor_bytes =
        PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&t).unwrap()).serialize();
    let adaptor = AdaptorPoint::from_bytes(adaptor_bytes).unwrap();

    // 1. BIP340 Create, completed adaptor Unlock, extraction, payout.
    let expiry = devnet.now() + 3_600;
    let create = abi::create(expiry, PointType::Bip340, &lock_key, &bob).unwrap();
    let (created, _) = devnet.send(&funder, ONE_ZNN, create);
    let id = created.hash();
    assert_eq!(
        devnet.entry(&id, true).unwrap(),
        expected(
            id,
            (alice, bob),
            ONE_ZNN,
            expiry,
            (PointType::Bip340, &lock_key)
        )
    );
    println!("bip340 entry {}", hex(&id));

    let fixed = FixedUnlock::new(devnet.chain_id, id, bob).unwrap();
    let pre = lock
        .pre_sign(&adaptor, fixed.message(), &[0x11; 32])
        .unwrap();
    let pre = PreSignature::from_bytes(&pre.to_bytes()).unwrap();
    let verification_key = lock.verification_key();
    let verified = pre
        .verify(&verification_key, &adaptor, fixed.message())
        .unwrap();
    let signature = verified
        .complete(&CompletionSecret::from_mut_bytes(&mut t.clone()).unwrap())
        .unwrap();
    let unlock = abi::unlock(&id, PointType::Bip340, &signature).unwrap();
    let (unlocked, observed) = devnet.send(&recipient, 0, unlock);
    devnet.entry(&id, false);
    let sent = json(&observed);
    let data = STANDARD.decode(sent["data"].as_str().unwrap()).unwrap();
    let extracted = fixed
        .extract_from_call(
            &verification_key,
            &adaptor,
            &pre,
            &UnlockCall {
                chain_id: devnet.chain_id,
                contract: PTLC_CONTRACT,
                sender: bob,
                data: &data,
            },
        )
        .unwrap();
    // The extracted secret completes the same signature again.
    assert_eq!(verified.complete(&extracted).unwrap(), signature);
    devnet.receive_from_contract(&recipient, contract_payout(ONE_ZNN));
    println!("bip340 unlock {} paid out", hex(&unlocked.hash()));

    // 2. Secp256k1 point Create; its Unlock reveals the scalar.
    let expiry = devnet.now() + 3_600;
    let create = abi::create(expiry, PointType::Secp256k1Point, &adaptor_bytes, &bob).unwrap();
    let (created, _) = devnet.send(&funder, 2 * ONE_ZNN, create);
    let id = created.hash();
    assert_eq!(
        devnet.entry(&id, true).unwrap(),
        expected(
            id,
            (alice, bob),
            2 * ONE_ZNN,
            expiry,
            (PointType::Secp256k1Point, &adaptor_bytes)
        )
    );
    let unlock = abi::unlock(&id, PointType::Secp256k1Point, &t).unwrap();
    let (unlocked, _) = devnet.send(&recipient, 0, unlock);
    devnet.entry(&id, false);
    devnet.receive_from_contract(&recipient, contract_payout(2 * ONE_ZNN));
    println!("point unlock {} paid out", hex(&unlocked.hash()));

    // 3. A Create that expires; the Reclaim after expiry refunds the funder.
    let expiry = devnet.now() + 30;
    let create = abi::create(expiry, PointType::Bip340, &lock_key, &bob).unwrap();
    let (created, _) = devnet.send(&funder, 3 * ONE_ZNN, create);
    let id = created.hash();
    devnet.entry(&id, true);
    devnet.wait("the expiry", || (devnet.now() > expiry + 5).then_some(()));
    let (reclaimed, _) = devnet.send(&funder, 0, abi::reclaim(&id));
    devnet.entry(&id, false);
    devnet.receive_from_contract(&funder, contract_payout(3 * ONE_ZNN));
    println!("reclaim {} refunded", hex(&reclaimed.hash()));
}
