//! An Unlock of Alice's that a reorganization drops before it has the
//! agreement's confirmations.

use super::{
    outage::{Swap, noted},
    *,
};
use crate::{
    nom::{abi, amount_from_u128},
    session::{EntryView, Event, message::Body, tests::bitcoin_swap::bitcoin_agreement, v1b},
};

const ENTRY: [u8; 32] = [0x77; 32];

/// A v1b swap whose NoM sends need two confirmations.
pub(super) fn swap() -> Swap {
    let mut agreement = bitcoin_agreement();
    agreement.confirmations = 2;
    let swap = Swap::new(agreement);
    swap.node.lock().unwrap().depth = Some(2);
    swap
}

/// Alice funded, and Bob's entry is live for her: she asks for her Unlock.
/// From now on, the node confirms a block it takes once.
pub(super) fn alice_may_unlock(swap: &Swap) {
    let at = swap.alice_funds() + 60;
    let alice = Keystore::open(&swap.folders[Role::Alice as usize]).unwrap();
    let (vout, template, pre_signature) =
        v1b::pre_sign_claim(&swap.agreement, &swap.funding, alice.bitcoin(), &[0xaa; 32]).unwrap();
    let nom = &swap.agreement.nom;
    let entry = EntryView {
        id: ENTRY,
        creator: swap.agreement.bob.account,
        token: nom.token,
        amount: amount_from_u128(nom.amount),
        expiration_time: nom.expiry,
        point_type: 2,
        point_lock: swap.agreement.adaptor.to_vec(),
        destination: swap.agreement.alice.account,
    };
    swap.journal(
        Role::Alice,
        at,
        [
            Event::BitcoinTx {
                intent: Intent::FundBitcoin,
                confirmations: Some(2),
            },
            Event::Sent {
                body: Body::BtcFunded {
                    funding: swap.funding.clone(),
                    vout,
                    template,
                    pre_signature,
                },
            },
            Event::Received {
                body: Body::NomFunded { entry_id: ENTRY },
            },
            Event::Entry {
                leg: LegId::Short,
                id: ENTRY,
                entry: Some(entry),
            },
        ],
    );
    swap.entry_exists(ENTRY, at);
    swap.answer(
        "getrawtransaction",
        json!({"confirmations": 5, "blockhash": "ab".repeat(32)}),
    );
    swap.answer("getblockheader", json!({"confirmations": 5, "height": 196}));
    swap.answer("gettxout", json!({"value": 0.001}));
    swap.node.lock().unwrap().depth = Some(1);
}

/// One of Alice's rounds, with the chain's clock at `now` too.
fn round(swap: &Swap, alice: &mut Runtime<Mailbox>, now: i64) {
    {
        let mut node = swap.node.lock().unwrap();
        node.now = now as u64;
        node.momentum += 1;
    }
    alice.round(now).unwrap();
}

/// Alice's Unlock, prepared and journaled before her deadline by a process
/// that then stopped. Whether the node took it is left to the caller.
pub(super) fn prepared_unlock(swap: &Swap) -> Vec<u8> {
    let before = swap.agreement.alice_unlock_deadline() - 1;
    swap.node.lock().unwrap().now = before as u64;
    let mut alice = swap.start(Role::Alice).unwrap();
    let unlock = Publish::Unlock {
        leg: LegId::Short,
        entry_id: ENTRY,
        witness: crate::session::Witness::Scalar,
    };
    let (block, signed) = alice.build_block(unlock).unwrap();
    let event = Event::Prepared {
        intent: Intent::UnlockShort,
        hash: block.hash(),
        signed: signed.clone(),
    };
    assert!(alice.record(event, before).unwrap());
    signed
}

/// Forget every block of Alice's, as go-zenon does when it rolls back a
/// momentum that holds them, or that they acknowledge. Returns how many of
/// them called the contract.
pub(super) fn forget(swap: &Swap) -> usize {
    let alice = encode::address(&swap.agreement.alice.account);
    let mut node = swap.node.lock().unwrap();
    let node = &mut *node;
    let sent = |block: &Value| block["address"] == *alice && block["blockType"] == 2;
    let held = node
        .blocks
        .values()
        .chain(&node.pool)
        .filter(|block| sent(block));
    let held = held.count();
    node.blocks.retain(|_, block| !sent(block));
    node.pool.retain(|block| !sent(block));
    node.frontiers.remove(&alice);
    held
}

/// Alice's node took her Unlock in time, and a reorganization drops it past
/// her deadline. `t` is out, so she publishes it again, after a restart too,
/// until the chain reaches the expiry.
#[test]
fn an_unlock_the_node_took_goes_out_again_until_the_expiry() {
    for (pool_only, restart) in [(false, false), (false, true), (true, false), (true, true)] {
        let swap = swap();
        alice_may_unlock(&swap);
        swap.node.lock().unwrap().pool_only = pool_only;
        let (deadline, expiry) = (
            swap.agreement.alice_unlock_deadline(),
            swap.agreement.nom.expiry,
        );
        let mut alice = swap.start(Role::Alice).unwrap();
        round(&swap, &mut alice, deadline - 1);
        assert!(alice.session().revealed());
        for (now, again) in [(deadline, 1), (expiry - 1, 1), (expiry, 0)] {
            assert_eq!(forget(&swap), 1, "{now}");
            if restart {
                drop(alice);
                alice = swap.start(Role::Alice).unwrap();
            }
            round(&swap, &mut alice, now);
            let context = format!("{now}: {:?}", alice.take_notes());
            assert_eq!(forget(&swap), again, "{context}");
            assert_eq!(
                context.contains("holding UnlockShort"),
                again == 0,
                "{context}"
            );
            // The next step starts with the Unlock on the node.
            if again == 1 {
                round(&swap, &mut alice, now);
            }
        }
    }
}

/// The node's answer is enough: a reorganization can drop the Unlock before
/// Alice reads it back.
#[test]
fn an_unlock_counts_as_out_once_the_node_took_it() {
    for journaled in [false, true] {
        let swap = swap();
        alice_may_unlock(&swap);
        if journaled {
            prepared_unlock(&swap);
        }
        let deadline = swap.agreement.alice_unlock_deadline();
        let mut alice = swap.start(Role::Alice).unwrap();
        swap.node.lock().unwrap().loses = true;
        round(&swap, &mut alice, deadline - 1);
        assert!(alice.session().revealed(), "journaled before: {journaled}");
        swap.node.lock().unwrap().loses = false;
        round(&swap, &mut alice, deadline);
        assert_eq!(forget(&swap), 1, "{:?}", alice.take_notes());
    }
}

/// The dropped Unlock acknowledges a momentum that is gone, so the node
/// refuses it. Alice signs a replacement, past her deadline too.
#[test]
fn a_dropped_unlock_is_replaced_past_the_deadline() {
    let swap = swap();
    alice_may_unlock(&swap);
    swap.node.lock().unwrap().pool_only = true;
    let deadline = swap.agreement.alice_unlock_deadline();
    let mut alice = swap.start(Role::Alice).unwrap();
    round(&swap, &mut alice, deadline - 1);
    let hash = |node: &Node, index: usize| -> String {
        node.published[index]["hash"].as_str().unwrap().to_owned()
    };
    {
        let mut node = swap.node.lock().unwrap();
        let first = hash(&node, 0);
        node.evicted.push(first);
    }
    assert_eq!(forget(&swap), 1);
    for second in 0..4 {
        round(&swap, &mut alice, deadline + second);
    }
    let node = swap.node.lock().unwrap();
    assert_eq!(node.published.len(), 2, "{:?}", alice.take_notes());
    assert_ne!(hash(&node, 0), hash(&node, 1));
    assert_eq!(node.published[0]["height"], node.published[1]["height"]);
    assert_eq!(node.published[0]["data"], node.published[1]["data"]);
}

/// An Unlock that was journaled and that the node never took has revealed
/// nothing. Past the deadline it stays here, whether the node is asked for
/// the first time or refused it before.
#[test]
fn an_unlock_the_node_never_took_stays_back_past_the_deadline() {
    let deadline = swap().agreement.alice_unlock_deadline();
    for refused in [false, true] {
        let swap = swap();
        alice_may_unlock(&swap);
        let signed = prepared_unlock(&swap);
        let mut alice = swap.start(Role::Alice).unwrap();
        if refused {
            let block: Value = serde_json::from_slice(&signed).unwrap();
            {
                let mut node = swap.node.lock().unwrap();
                node.pool_only = true;
                node.evicted
                    .push(block["hash"].as_str().unwrap().to_owned());
            }
            round(&swap, &mut alice, deadline - 1);
            assert!(noted(&mut alice, "publish refused"));
        }
        for second in 0..5 {
            round(&swap, &mut alice, deadline + second);
        }
        assert!(!alice.session().revealed());
        assert_eq!(forget(&swap), 0, "{:?}", alice.take_notes());
    }
}

/// The process stopped, or lost the answer, right after the node took the
/// Unlock, so that is not journaled. A process that starts past the deadline
/// finds the Unlock on the node, in a momentum or in the pool.
#[test]
fn a_restart_finds_that_the_node_took_the_unlock() {
    for pool_only in [false, true] {
        let swap = swap();
        alice_may_unlock(&swap);
        let signed = prepared_unlock(&swap);
        swap.node.lock().unwrap().pool_only = pool_only;
        swap.nom().publish_raw(&signed).unwrap();
        let deadline = swap.agreement.alice_unlock_deadline();
        let mut alice = swap.start(Role::Alice).unwrap();
        assert!(!alice.session().revealed());
        round(&swap, &mut alice, deadline);
        assert!(alice.session().revealed(), "pool only: {pool_only}");
        assert_eq!(forget(&swap), 1);
        round(&swap, &mut alice, deadline + 1);
        assert_eq!(forget(&swap), 1, "{:?}", alice.take_notes());
    }
}

/// Bob first sees Alice's Unlock under fewer confirmations than agreed. He
/// learns `t` from it and claims. A reorganization then drops it for good:
/// it must not hold back his Reclaim.
#[test]
fn a_shallow_unlock_dropped_for_good_does_not_hold_back_the_reclaim() {
    let swap = swap();
    let at = swap.early();
    let id = swap.bob_creates(at);
    swap.entry_is_live(id, at + 1, at + 1);
    let alice = Keystore::open(&swap.folders[Role::Alice as usize]).unwrap();
    let scalar = alice.adaptor_scalar().unwrap();
    let data = abi::unlock(&id, abi::PointType::Secp256k1Point, &*scalar).unwrap();
    let unlock = encode::hex(&[0x55; 32]);
    {
        let mut node = swap.node.lock().unwrap();
        node.now = (at + 2) as u64;
        node.depth = Some(1);
        let detail = node.detail();
        let contract = encode::address(&PTLC_CONTRACT);
        node.blocks.insert(
            unlock.clone(),
            json!({"hash": unlock, "height": 1, "blockType": 2,
                "address": encode::address(&swap.agreement.alice.account),
                "toAddress": contract, "amount": "0", "data": STANDARD.encode(data),
                "confirmationDetail": detail}),
        );
        node.contract = vec![json!({"hash": encode::hex(&[0x56; 32]), "height": 6,
            "blockType": 5, "address": contract, "toAddress": contract, "amount": "0",
            "fromBlockHash": unlock, "confirmationDetail": detail})];
    }
    let mut bob = swap.start(Role::Bob).unwrap();
    let _ = bob.round(at + 3);
    assert_eq!(swap.spend_sent(), Some(0), "{:?}", bob.take_notes());
    {
        let mut node = swap.node.lock().unwrap();
        node.blocks.remove(&unlock);
        node.contract.clear();
        node.now = swap.late() as u64;
    }
    let before = swap.contract_sends();
    let _ = bob.round(swap.late());
    assert_eq!(swap.contract_sends(), before + 1, "{:?}", bob.take_notes());
}
