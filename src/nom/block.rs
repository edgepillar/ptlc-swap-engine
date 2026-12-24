//! Construction and signing of NoM user account blocks.
//!
//! The block hash comes from `ptlc_crypto_core::nom_send`, the same code the
//! engine uses to verify observed blocks. Each signed block is checked with
//! that verifier before it is returned.

use std::fmt;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signer as _, SigningKey};
use ptlc_crypto_core::nom_send::{AccountBlock, SendError};
use serde_json::{Map, Value, json};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroize;

use super::{Address, Hash, TokenStandard, encode};

pub const USER_SEND: u64 = 2;
pub const USER_RECEIVE: u64 = 3;
/// go-zenon's `BlockTypeContractReceive`: an embedded contract receiving a send.
pub const CONTRACT_RECEIVE: u64 = 5;
/// Largest call data the core verifier accepts.
pub const MAX_DATA: usize = 4096;

/// The user address of an Ed25519 account key: class byte zero and the first
/// 19 bytes of the key's SHA3-256 digest.
pub fn address_of(public_key: &[u8; 32]) -> Address {
    let digest = Sha3_256::digest(public_key);
    let mut address = [0; 20];
    address[1..].copy_from_slice(&digest[..19]);
    address
}

/// A user block that a node shows, in the form in which its sender published it
/// ([`SignedBlock::rpc_json`]).
pub fn signed_form(shown: &str) -> Option<Vec<u8>> {
    let mut block: Map<String, Value> = serde_json::from_str(shown).ok()?;
    for added in ["token", "confirmationDetail", "pairedAccountBlock"] {
        block.remove(added);
    }
    // What the node has filled in.
    block.insert("descendantBlocks".into(), json!([]));
    block.insert("basePlasma".into(), json!(0));
    block.insert("usedPlasma".into(), json!(0));
    block.insert("changesHash".into(), json!(encode::hex(&[0; 32])));
    serde_json::to_vec(&block).ok()
}

/// An account key for synthetic devnet use. It is not a wallet: the MVP keeps
/// keys in its session directory and never handles real funds.
pub struct Account {
    key: SigningKey,
    public_key: [u8; 32],
    address: Address,
}

impl Account {
    /// Take an Ed25519 seed and clear the caller's copy.
    pub fn from_seed(seed: &mut [u8; 32]) -> Self {
        let key = SigningKey::from_bytes(seed);
        seed.zeroize();
        let public_key = key.verifying_key().to_bytes();
        Self {
            address: address_of(&public_key),
            key,
            public_key,
        }
    }

    pub fn address(&self) -> Address {
        self.address
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.public_key
    }

    /// Hash and sign `template` as this account, then verify the result.
    pub fn sign(&self, template: Template) -> Result<SignedBlock, BlockError> {
        template.check()?;
        let hash = template.hash_for(&self.address);
        let signature = self.key.sign(&hash).to_bytes();
        let block = SignedBlock {
            template,
            sender: self.address,
            hash,
            public_key: self.public_key,
            signature,
        };
        block.verify()?;
        Ok(block)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlockError {
    /// The fields do not form a user send or user receive.
    Profile,
    /// The core verifier refused the signed block.
    Verification(SendError),
}

impl fmt::Display for BlockError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Profile => out.write_str("the fields form no block of a user"),
            Self::Verification(error) => write!(out, "the signed block is refused ({error:?})"),
        }
    }
}

/// The account position and momentum a new block builds on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Position {
    pub chain_id: u64,
    /// Hash of the account's frontier block, or zero for a new account.
    pub previous_hash: Hash,
    /// Height of the new block: frontier height plus one.
    pub height: u64,
    pub momentum_hash: Hash,
    pub momentum_height: u64,
}

/// Hash-bearing fields of a user block before signing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Template {
    pub position: Position,
    pub block_type: u64,
    pub to_address: Address,
    /// Unsigned 256-bit big-endian amount.
    pub amount: [u8; 32],
    pub token: TokenStandard,
    pub from_block_hash: Hash,
    pub data: Vec<u8>,
    pub fused_plasma: u64,
    pub difficulty: u64,
    pub nonce: [u8; 8],
}

impl Template {
    /// A send of `amount` of `token` to `to_address` with call `data`.
    pub fn send(
        position: Position,
        to_address: Address,
        amount: [u8; 32],
        token: TokenStandard,
        data: Vec<u8>,
    ) -> Self {
        Self {
            position,
            block_type: USER_SEND,
            to_address,
            amount,
            token,
            from_block_hash: [0; 32],
            data,
            fused_plasma: 0,
            difficulty: 0,
            nonce: [0; 8],
        }
    }

    /// A receive of the send `from_block_hash`, which credits its amount.
    pub fn receive(position: Position, from_block_hash: Hash) -> Self {
        Self {
            position,
            block_type: USER_RECEIVE,
            to_address: [0; 20],
            amount: [0; 32],
            token: [0; 10],
            from_block_hash,
            data: Vec::new(),
            fused_plasma: 0,
            difficulty: 0,
            nonce: [0; 8],
        }
    }

    /// Pay with fused plasma only.
    pub fn with_fused_plasma(mut self, plasma: u64) -> Self {
        self.fused_plasma = plasma;
        self.difficulty = 0;
        self.nonce = [0; 8];
        self
    }

    /// Pay with `fused` plasma plus proof of work: a `nonce` that meets
    /// `difficulty` on this block's position; see [`super::pow`].
    pub fn with_work(mut self, fused: u64, difficulty: u64, nonce: [u8; 8]) -> Self {
        self.fused_plasma = fused;
        self.difficulty = difficulty;
        self.nonce = nonce;
        self
    }

    fn check(&self) -> Result<(), BlockError> {
        let position = &self.position;
        let common = position.height > 0
            && (position.height == 1) == (position.previous_hash == [0; 32])
            && self.data.len() <= MAX_DATA;
        let shape = match self.block_type {
            USER_SEND => self.from_block_hash == [0; 32],
            USER_RECEIVE => {
                self.from_block_hash != [0; 32]
                    && self.data.is_empty()
                    && self.amount == [0; 32]
                    && self.token == [0; 10]
                    && self.to_address == [0; 20]
            }
            _ => false,
        };
        if common && shape {
            Ok(())
        } else {
            Err(BlockError::Profile)
        }
    }

    /// The block hash this template has when `sender` signs it.
    pub fn hash_for(&self, sender: &Address) -> Hash {
        self.fields(sender).computed_hash()
    }

    fn fields<'a>(&'a self, sender: &Address) -> AccountBlock<'a> {
        AccountBlock {
            version: 1,
            chain_id: self.position.chain_id,
            block_type: self.block_type,
            previous_hash: self.position.previous_hash,
            height: self.position.height,
            momentum_hash: self.position.momentum_hash,
            momentum_height: self.position.momentum_height,
            sender: *sender,
            destination: self.to_address,
            amount: self.amount,
            token: self.token,
            from_block_hash: self.from_block_hash,
            descendant_hashes: &[],
            data: &self.data,
            fused_plasma: self.fused_plasma,
            difficulty: self.difficulty,
            nonce: self.nonce,
        }
    }
}

/// A signed user block ready for `ledger.publishRawTransaction`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedBlock {
    template: Template,
    sender: Address,
    hash: Hash,
    public_key: [u8; 32],
    signature: [u8; 64],
}

impl SignedBlock {
    pub fn hash(&self) -> Hash {
        self.hash
    }

    pub fn sender(&self) -> Address {
        self.sender
    }

    pub fn template(&self) -> &Template {
        &self.template
    }

    pub fn signature(&self) -> [u8; 64] {
        self.signature
    }

    fn verify(&self) -> Result<(), BlockError> {
        let fields = self.template.fields(&self.sender);
        let result = match self.template.block_type {
            USER_SEND => fields
                .verify(&self.hash, &self.hash, &self.public_key, &self.signature)
                .map(|_| ()),
            _ => fields.verify_receive(&self.hash, &self.hash, &self.public_key, &self.signature),
        };
        result.map_err(BlockError::Verification)
    }

    /// The block in go-zenon's JSON wire form. Plasma totals and the changes
    /// hash are outside the block hash and are left for the node to fill.
    pub fn rpc_json(&self) -> Value {
        let template = &self.template;
        let position = &template.position;
        json!({
            "version": 1,
            "chainIdentifier": position.chain_id,
            "blockType": template.block_type,
            "hash": encode::hex(&self.hash),
            "previousHash": encode::hex(&position.previous_hash),
            "height": position.height,
            "momentumAcknowledged": {
                "hash": encode::hex(&position.momentum_hash),
                "height": position.momentum_height,
            },
            "address": encode::address(&self.sender),
            "toAddress": encode::address(&template.to_address),
            "amount": encode::amount(&template.amount),
            "tokenStandard": encode::token(&template.token),
            "fromBlockHash": encode::hex(&template.from_block_hash),
            "descendantBlocks": [],
            "data": if template.data.is_empty() { Value::Null } else { STANDARD.encode(&template.data).into() },
            "fusedPlasma": template.fused_plasma,
            "difficulty": template.difficulty,
            "nonce": encode::hex(&template.nonce),
            "basePlasma": 0,
            "usedPlasma": 0,
            "changesHash": encode::hex(&[0; 32]),
            "publicKey": STANDARD.encode(self.public_key),
            "signature": STANDARD.encode(self.signature),
        })
    }
}
