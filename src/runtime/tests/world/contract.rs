//! The PTLC contract, as go-zenon runs it at e4d3b59
//! (`vm/embedded/implementation/ptlc.go`).
//!
//! `replayed.rs` holds it against the contract of a real devnet.

use std::collections::BTreeMap;

use bitcoin::secp256k1::{
    Keypair, Message, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey, schnorr,
};
use ed25519_dalek::Signer as _;
use sha3::{Digest, Sha3_256};

use super::nom::{Block, CHAIN};
use crate::nom::{
    Address, Hash, PTLC_CONTRACT, TokenStandard,
    abi::{self, DecodedUnlock},
};

/// `CreateWithReclaimLock(int64,uint8,bytes,address,uint8,bytes)`: the creator
/// takes the tokens back only with a signature of the key in the last two.
pub(super) const CREATE_LOCKED: [u8; 4] = [0x58, 0x9d, 0x76, 0x0a];
/// `ReclaimWithSignature(hash,bytes)`
pub(super) const RECLAIM_SIGNED: [u8; 4] = [0x98, 0x5e, 0x59, 0x4e];

/// A key or a point, with its type in the contract: Ed25519, BIP340 or a point
/// of secp256k1.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Lock {
    pub(super) kind: u8,
    pub(super) point: Vec<u8>,
}

impl Lock {
    pub(super) fn is_valid(&self) -> bool {
        match (self.kind, self.point.as_slice()) {
            (0, point) => point.try_into().is_ok_and(|point: &[u8; 32]| {
                let key = ed25519_dalek::VerifyingKey::from_bytes(point);
                key.is_ok_and(|key| !key.is_weak())
            }),
            (1, point) => XOnlyPublicKey::from_slice(point).is_ok(),
            (2, [2 | 3, ..]) => {
                self.point.len() == 33 && PublicKey::from_slice(&self.point).is_ok()
            }
            _ => false,
        }
    }

    /// Whether `witness` is the lock's signature of `message`, or the scalar of
    /// its point.
    fn opens(&self, message: [u8; 32], witness: &[u8]) -> bool {
        let opens = || match self.kind {
            0 => {
                let key = ed25519_dalek::VerifyingKey::from_bytes(self.point[..].try_into().ok()?);
                let signature = ed25519_dalek::Signature::from_slice(witness).ok()?;
                let valid = ed25519_dalek::Verifier::verify(&key.ok()?, &message, &signature);
                valid.is_ok().then_some(())
            }
            1 => {
                let key = XOnlyPublicKey::from_slice(&self.point).ok()?;
                let signature = schnorr::Signature::from_slice(witness).ok()?;
                Secp256k1::verification_only()
                    .verify_schnorr(&signature, &Message::from_digest(message), &key)
                    .ok()
            }
            _ => {
                let secret = SecretKey::from_slice(witness).ok()?;
                let point = PublicKey::from_secret_key(&Secp256k1::signing_only(), &secret);
                (point.serialize()[..] == self.point[..]).then_some(())
            }
        };
        opens().is_some()
    }
}

/// The key of a lock, from which its point and its witnesses come.
#[derive(Clone, Copy, Debug)]
pub(super) struct Key {
    pub(super) kind: u8,
    pub(super) secret: [u8; 32],
}

impl Key {
    pub(super) fn lock(self) -> Lock {
        let secp = Secp256k1::new();
        let pair = || Keypair::from_seckey_slice(&secp, &self.secret).unwrap();
        let point = match self.kind {
            0 => {
                let key = ed25519_dalek::SigningKey::from_bytes(&self.secret);
                key.verifying_key().to_bytes().to_vec()
            }
            1 => pair().x_only_public_key().0.serialize().to_vec(),
            _ => pair().public_key().serialize().to_vec(),
        };
        Lock {
            kind: self.kind,
            point,
        }
    }

    pub(super) fn witness(self, message: [u8; 32]) -> Vec<u8> {
        let secp = Secp256k1::new();
        match self.kind {
            0 => {
                let key = ed25519_dalek::SigningKey::from_bytes(&self.secret);
                key.sign(&message).to_bytes().to_vec()
            }
            1 => {
                let pair =
                    Keypair::from_secret_key(&secp, &SecretKey::from_slice(&self.secret).unwrap());
                let message = Message::from_digest(message);
                let signature = secp.sign_schnorr_with_aux_rand(&message, &pair, &[0xaa; 32]);
                signature.as_ref().to_vec()
            }
            _ => self.secret.to_vec(),
        }
    }
}

/// What a signature that unlocks an entry signs.
pub(super) fn unlock_message(chain: u64, kind: u8, id: &Hash, paid: &Address) -> [u8; 32] {
    let mut hash = Sha3_256::new();
    hash.update(b"zenon-ptlc-unlock:v1");
    hash.update(chain.to_be_bytes());
    hash.update(PTLC_CONTRACT);
    hash.update([kind]);
    hash.update(id);
    hash.update(paid);
    hash.finalize().into()
}

/// What a signature that reclaims an entry signs. It names the terms of the
/// entry, and not its id.
pub(super) fn reclaim_message(chain: u64, kind: u8, entry: &Entry) -> [u8; 32] {
    let mut hash = Sha3_256::new();
    hash.update(b"zenon-ptlc-reclaim:v1");
    hash.update(chain.to_be_bytes());
    hash.update(PTLC_CONTRACT);
    hash.update([kind]);
    hash.update(entry.creator);
    hash.update(entry.destination);
    hash.update(entry.token);
    hash.update(entry.amount);
    hash.update(entry.expiry.to_be_bytes());
    hash.update([entry.lock.kind]);
    hash.update(&entry.lock.point);
    hash.finalize().into()
}

/// A call that a node takes into a block.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Call {
    Create {
        expiry: i64,
        lock: Lock,
        destination: Address,
        reclaim: Option<Lock>,
    },
    Reclaim {
        id: Hash,
        signature: Option<Vec<u8>>,
    },
    Unlock(DecodedUnlock),
}

/// Whether the contract can pay this account: it is a user's.
fn is_payable(account: &Address) -> bool {
    account[0] == 0 && *account != [0; 20]
}

fn number(value: i64) -> [u8; 32] {
    let mut word = [if value < 0 { 0xff } else { 0 }; 32];
    word[24..].copy_from_slice(&value.to_be_bytes());
    word
}

fn padded(account: &Address) -> [u8; 32] {
    let mut word = [0; 32];
    word[12..].copy_from_slice(account);
    word
}

/// The arguments of a call: its words, and after them each value of bytes, for
/// which a word says where it is.
fn packed(selector: [u8; 4], words: &[Result<[u8; 32], &[u8]>]) -> Vec<u8> {
    let (mut head, mut tail) = (selector.to_vec(), Vec::new());
    for word in words {
        match word {
            Ok(word) => head.extend(word),
            Err(bytes) => {
                head.extend(number((32 * words.len() + tail.len()) as i64));
                tail.extend(number(bytes.len() as i64));
                tail.extend(*bytes);
                tail.resize(tail.len().next_multiple_of(32), 0);
            }
        }
    }
    [head, tail].concat()
}

impl Call {
    /// The call's data in the one form that a node takes.
    pub(super) fn data(&self) -> Vec<u8> {
        match self {
            Self::Create {
                expiry,
                lock,
                destination,
                reclaim,
            } => {
                let mut words = vec![
                    Ok(number(*expiry)),
                    Ok(number(lock.kind.into())),
                    Err(lock.point.as_slice()),
                    Ok(padded(destination)),
                ];
                if let Some(reclaim) = reclaim {
                    words.extend([
                        Ok(number(reclaim.kind.into())),
                        Err(reclaim.point.as_slice()),
                    ]);
                }
                let selector = [abi::CREATE, CREATE_LOCKED][usize::from(reclaim.is_some())];
                packed(selector, &words)
            }
            Self::Reclaim { id, signature } => match signature {
                None => packed(abi::RECLAIM, &[Ok(*id)]),
                Some(signature) => packed(RECLAIM_SIGNED, &[Ok(*id), Err(signature)]),
            },
            Self::Unlock(unlock) => match &unlock.destination {
                None => packed(abi::UNLOCK, &[Ok(unlock.id), Err(&unlock.witness)]),
                Some(paid) => packed(
                    abi::PROXY_UNLOCK,
                    &[Ok(unlock.id), Ok(padded(paid)), Err(&unlock.witness)],
                ),
            },
        }
    }

    fn parse(data: &[u8]) -> Option<Self> {
        let (selector, args) = data.split_at_checked(4)?;
        let word = |index: usize| -> Option<[u8; 32]> {
            args.get(32 * index..32 * index + 32)?.try_into().ok()
        };
        let size = |word: [u8; 32]| usize::try_from(u64::from_be_bytes(*word.last_chunk()?)).ok();
        let bytes = |index: usize| {
            let at = size(word(index)?)?;
            let length = size(args.get(at..at.checked_add(32)?)?.try_into().ok()?)?;
            Some(args.get(at + 32..(at + 32).checked_add(length)?)?.to_vec())
        };
        let lock = |kind: usize, point: usize| {
            Some(Lock {
                kind: *word(kind)?.last()?,
                point: bytes(point)?,
            })
        };
        let selector: [u8; 4] = selector.try_into().ok()?;
        Some(match selector {
            abi::CREATE | CREATE_LOCKED => Self::Create {
                expiry: i64::from_be_bytes(*word(0)?.last_chunk()?),
                lock: lock(1, 2)?,
                destination: *word(3)?.last_chunk()?,
                reclaim: match selector {
                    CREATE_LOCKED => Some(lock(4, 5)?),
                    _ => None,
                },
            },
            abi::RECLAIM | RECLAIM_SIGNED => Self::Reclaim {
                id: word(0)?,
                signature: match selector {
                    RECLAIM_SIGNED => Some(bytes(1)?),
                    _ => None,
                },
            },
            _ => Self::Unlock(abi::decode_unlock(data)?),
        })
    }

    /// Read a call that a node takes into a block (`ValidateSendBlock`). It
    /// refuses any other form of the same call, since it packs it anew.
    pub(super) fn read(data: &[u8], amount: &[u8; 32]) -> Option<Self> {
        let call = Self::parse(data).filter(|call| call.data() == data)?;
        let pays = *amount != [0; 32];
        let is_valid = match &call {
            Self::Create {
                lock,
                destination,
                reclaim,
                ..
            } => {
                let to_anyone = *destination == [0; 20] && lock.kind != 2;
                let signs = |lock: &Lock| lock.kind < 2 && lock.is_valid();
                pays && lock.is_valid()
                    && (to_anyone || is_payable(destination))
                    && reclaim.as_ref().is_none_or(signs)
            }
            Self::Reclaim { signature, .. } => {
                !pays && signature.as_ref().is_none_or(|bytes| bytes.len() == 64)
            }
            Self::Unlock(unlock) => {
                !pays
                    && matches!(unlock.witness.len(), 32 | 64)
                    && unlock.destination.as_ref().is_none_or(is_payable)
            }
        };
        is_valid.then_some(call)
    }
}

#[derive(Clone, Debug)]
pub(super) struct Entry {
    pub(super) creator: Address,
    pub(super) token: TokenStandard,
    pub(super) amount: [u8; 32],
    pub(super) expiry: i64,
    pub(super) lock: Lock,
    pub(super) destination: Address,
    /// The key without whose signature the creator takes nothing back.
    pub(super) reclaim: Option<Lock>,
}

/// How an entry ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum End {
    Unlocked,
    Reclaimed,
}

#[derive(Clone)]
pub(super) struct Contract {
    pub(super) chain: u64,
    pub(super) entries: BTreeMap<Hash, Entry>,
    /// Every entry that it had, with its end.
    pub(super) ended: BTreeMap<Hash, (Entry, End)>,
    /// How many calls it has received.
    pub(super) received: usize,
}

impl Default for Contract {
    fn default() -> Self {
        Self {
            chain: CHAIN,
            entries: BTreeMap::new(),
            ended: BTreeMap::new(),
            received: 0,
        }
    }
}

type Payout = (Address, TokenStandard, [u8; 32]);

impl Contract {
    /// Receive `call`, which a momentum from `time` confirmed. Returns what
    /// the contract pays then. A call that fails gets back what it sent.
    pub(super) fn receive(&mut self, call: &Block, time: i64) -> Option<Payout> {
        self.received += 1;
        let done = Call::read(&call.data, &call.amount).and_then(|read| match read {
            Call::Create {
                expiry,
                lock,
                destination,
                reclaim,
            } => (time < expiry).then(|| {
                let entry = Entry {
                    creator: call.account,
                    token: call.token,
                    amount: call.amount,
                    expiry,
                    lock,
                    destination,
                    reclaim,
                };
                self.entries.insert(call.hash, entry);
                None
            }),
            Call::Reclaim { id, signature } => self
                .reclaims(&id, call.account, signature.as_deref(), time)
                .then(|| Some(self.end(id, call.account, End::Reclaimed))),
            Call::Unlock(unlock) => {
                let paid = unlock.paid(&call.account);
                self.unlocks(&unlock, paid, time)
                    .then(|| Some(self.end(unlock.id, paid, End::Unlocked)))
            }
        });
        match done {
            Some(payout) => payout,
            None if call.amount == [0; 32] => None,
            None => Some((call.account, call.token, call.amount)),
        }
    }

    fn reclaims(&self, id: &Hash, by: Address, signature: Option<&[u8]>, time: i64) -> bool {
        self.entries.get(id).is_some_and(|entry| {
            let signed = match (&entry.reclaim, signature) {
                (None, None) => true,
                (Some(lock), Some(signature)) => {
                    lock.opens(reclaim_message(self.chain, lock.kind, entry), signature)
                }
                _ => false,
            };
            entry.creator == by && time >= entry.expiry && signed
        })
    }

    fn unlocks(&self, unlock: &DecodedUnlock, paid: Address, time: i64) -> bool {
        self.entries.get(&unlock.id).is_some_and(|entry| {
            let message = unlock_message(self.chain, entry.lock.kind, &unlock.id, &paid);
            (entry.destination == [0; 20] || entry.destination == paid)
                && time < entry.expiry
                && entry.lock.opens(message, &unlock.witness)
        })
    }

    fn end(&mut self, id: Hash, to: Address, end: End) -> Payout {
        let entry = self.entries.remove(&id).unwrap();
        let payout = (to, entry.token, entry.amount);
        self.ended.insert(id, (entry, end));
        payout
    }
}

/// The contract's own encoder and the engine's say the same, and no other form
/// of a call is read.
#[test]
fn a_call_is_read_in_one_form_only() {
    let (id, to) = (
        [7; 32],
        [0, 9, 8, 7, 6, 5, 4, 3, 2, 1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
    );
    let secret = SecretKey::from_slice(&[7; 32]).unwrap();
    let point = PublicKey::from_secret_key(&Secp256k1::signing_only(), &secret).serialize();
    let pays = |amount: u8| crate::nom::amount_from_u128(amount.into());
    let engine = [
        abi::create(1_800_000_000, abi::PointType::Secp256k1Point, &point, &to).unwrap(),
        abi::create(-5, abi::PointType::Bip340, &point[1..], &to).unwrap(),
        abi::unlock(&id, abi::PointType::Secp256k1Point, &[7; 32]).unwrap(),
        abi::proxy_unlock(&id, &to, abi::PointType::Bip340, &[7; 64]).unwrap(),
        abi::reclaim(&id),
    ];
    for (index, data) in engine.into_iter().enumerate() {
        let amount = pays(u8::from(index < 2));
        let call = Call::read(&data, &amount).unwrap();
        assert_eq!(call.data(), data);
        assert_eq!(Call::read(&data, &pays(u8::from(index >= 2))), None);
        for other in [
            [&data[..], &[0; 32]].concat(),
            data[..data.len() - 1].to_vec(),
        ] {
            assert_eq!(Call::read(&other, &amount), None, "{index}");
        }
    }
    let to_nobody = abi::create(5, abi::PointType::Secp256k1Point, &point, &[0; 20]).unwrap();
    assert_eq!(Call::read(&to_nobody, &pays(1)), None);
    let to_a_contract = abi::create(5, abi::PointType::Bip340, &point[1..], &PTLC_CONTRACT);
    assert_eq!(Call::read(&to_a_contract.unwrap(), &pays(1)), None);
}
