//! Signed envelopes for peer messages.
//!
//! An envelope names the protocol version, the session, the agreement digest,
//! a per-sender sequence number and the sender's identity key. Its Ed25519
//! signature covers all of them and the canonical message body, so a message
//! cannot be moved to another session, agreement or sender.

use std::fmt;

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::{
    nom::Hash,
    session::{Role, agreement::Terms, message::Body, wire::hex},
};

/// The envelope format version.
pub const VERSION: u8 = 1;
/// The largest encoded envelope accepted. It holds a `BtcFunded` with a
/// funding transaction of `v1b::MAX_FUNDING_BYTES`.
pub const MAX_ENVELOPE: usize = 64 * 1024;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub version: u8,
    #[serde(with = "hex")]
    pub session: Hash,
    #[serde(with = "hex")]
    pub agreement: Hash,
    /// Counts the sender's messages in this session from zero.
    pub sequence: u64,
    #[serde(with = "hex")]
    pub sender: [u8; 32],
    pub body: Body,
    #[serde(with = "hex")]
    pub signature: [u8; 64],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnvelopeError {
    Encoding,
    Size,
    Version,
    Session,
    Agreement,
    Sender,
    Signature,
    /// An Offer that does not carry this agreement, or does not come from Alice.
    Offer,
}

impl fmt::Display for EnvelopeError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::Encoding => "it is not well formed",
            Self::Size => "it is too large",
            Self::Version => "it has another version",
            Self::Session => "it is for another session",
            Self::Agreement => "it is for other terms",
            Self::Sender => "it is not from the peer",
            Self::Signature => "its signature does not verify",
            Self::Offer => "it offers other terms, or is not from Alice",
        })
    }
}

fn signed_bytes(
    version: u8,
    session: &Hash,
    agreement: &Hash,
    sequence: u64,
    sender: &[u8; 32],
    body: &Body,
) -> Vec<u8> {
    let mut bytes = Vec::from(&b"Zenon/PTLC/swap/envelope/v1\0"[..]);
    bytes.push(version);
    bytes.extend(session);
    bytes.extend(agreement);
    bytes.extend(sequence.to_be_bytes());
    bytes.extend(sender);
    bytes.extend(body.canonical());
    bytes
}

fn check_offer(body: &Body, agreement: &Terms, from: Role) -> Result<(), EnvelopeError> {
    match body {
        Body::Offer { agreement: offered } if **offered != *agreement || from != Role::Alice => {
            Err(EnvelopeError::Offer)
        }
        _ => Ok(()),
    }
}

impl Envelope {
    /// Sign a message from `role` in the session of `agreement`.
    pub fn seal(
        identity: &SigningKey,
        agreement: &Terms,
        role: Role,
        sequence: u64,
        body: Body,
    ) -> Result<Self, EnvelopeError> {
        let sender = identity.verifying_key().to_bytes();
        if sender != agreement.party(role).identity {
            return Err(EnvelopeError::Sender);
        }
        check_offer(&body, agreement, role)?;
        let digest = agreement.digest();
        let bytes = signed_bytes(
            VERSION,
            agreement.session(),
            &digest,
            sequence,
            &sender,
            &body,
        );
        Ok(Self {
            version: VERSION,
            session: *agreement.session(),
            agreement: digest,
            sequence,
            sender,
            body,
            signature: identity.sign(&bytes).to_bytes(),
        })
    }

    /// Verify a message from `from` in the session of `agreement` and return
    /// its body.
    pub fn open(&self, agreement: &Terms, from: Role) -> Result<&Body, EnvelopeError> {
        if self.version != VERSION {
            return Err(EnvelopeError::Version);
        }
        if self.session != *agreement.session() {
            return Err(EnvelopeError::Session);
        }
        if self.agreement != agreement.digest() {
            return Err(EnvelopeError::Agreement);
        }
        if self.sender != agreement.party(from).identity {
            return Err(EnvelopeError::Sender);
        }
        check_offer(&self.body, agreement, from)?;
        let key = VerifyingKey::from_bytes(&self.sender).map_err(|_| EnvelopeError::Sender)?;
        let bytes = signed_bytes(
            self.version,
            &self.session,
            &self.agreement,
            self.sequence,
            &self.sender,
            &self.body,
        );
        key.verify_strict(&bytes, &Signature::from_bytes(&self.signature))
            .map_err(|_| EnvelopeError::Signature)?;
        Ok(&self.body)
    }

    /// Verify an Offer that would start a new session and return its
    /// agreement. The caller still checks the agreement against its own keys
    /// and policy before it accepts.
    pub fn open_offer(&self) -> Result<&Terms, EnvelopeError> {
        let Body::Offer { agreement } = &self.body else {
            return Err(EnvelopeError::Offer);
        };
        agreement.validate().map_err(|_| EnvelopeError::Offer)?;
        self.open(agreement, Role::Alice)?;
        Ok(agreement)
    }

    pub fn to_json(&self) -> Result<Vec<u8>, EnvelopeError> {
        let bytes = serde_json::to_vec(self).map_err(|_| EnvelopeError::Encoding)?;
        if bytes.len() > MAX_ENVELOPE {
            return Err(EnvelopeError::Size);
        }
        Ok(bytes)
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, EnvelopeError> {
        if bytes.len() > MAX_ENVELOPE {
            return Err(EnvelopeError::Size);
        }
        serde_json::from_slice(bytes).map_err(|_| EnvelopeError::Encoding)
    }
}

#[cfg(test)]
mod tests;
