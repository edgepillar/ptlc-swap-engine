//! The line with which a party that cannot be reached asks for its messages.
//!
//! Only one of the parties needs an address that the other can connect to. The
//! other one calls: it connects, gives its own messages, and ends with a
//! [`Call`]. What waits for it comes back over the same connection. The messages
//! tell who swaps what with whom, so the call is signed, and nobody but the peer
//! is given them.

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use super::envelope::{EnvelopeError, VERSION};
use crate::session::wire::hex;

/// The two parties of a swap, as one of them needs them to make a call or to
/// answer one: its own identity key, and the peer's identity.
pub struct Line {
    pub own: SigningKey,
    pub peer: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Call {
    version: u8,
    #[serde(with = "hex")]
    caller: [u8; 32],
    /// The sequence numbers of the peer's messages that have come with earlier
    /// calls. They need not come again.
    took: Vec<u64>,
    #[serde(with = "hex")]
    signature: [u8; 64],
}

fn signed_bytes(version: u8, caller: &[u8; 32], callee: &[u8; 32], took: &[u64]) -> Vec<u8> {
    let mut bytes = Vec::from(&b"Zenon/PTLC/swap/call/v1\0"[..]);
    bytes.push(version);
    bytes.extend(caller);
    bytes.extend(callee);
    bytes.extend((took.len() as u64).to_be_bytes());
    bytes.extend(took.iter().flat_map(|sequence| sequence.to_be_bytes()));
    bytes
}

impl Call {
    /// A call from the party that has `line`.
    pub fn sign(line: &Line, took: Vec<u64>) -> Self {
        let caller = line.own.verifying_key().to_bytes();
        let bytes = signed_bytes(VERSION, &caller, &line.peer, &took);
        Self {
            version: VERSION,
            caller,
            took,
            signature: line.own.sign(&bytes).to_bytes(),
        }
    }

    /// What the caller has already, if it is the peer of the party that has
    /// `line`, and calls that party.
    pub fn open(&self, line: &Line) -> Result<&[u64], EnvelopeError> {
        if self.version != VERSION {
            return Err(EnvelopeError::Version);
        }
        if self.caller != line.peer {
            return Err(EnvelopeError::Sender);
        }
        let key = VerifyingKey::from_bytes(&self.caller).map_err(|_| EnvelopeError::Sender)?;
        let callee = line.own.verifying_key().to_bytes();
        let bytes = signed_bytes(self.version, &self.caller, &callee, &self.took);
        key.verify_strict(&bytes, &Signature::from_bytes(&self.signature))
            .map_err(|_| EnvelopeError::Signature)?;
        Ok(&self.took)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(own: u8, peer: u8) -> Line {
        let key = |seed| SigningKey::from_bytes(&[seed; 32]);
        Line {
            own: key(own),
            peer: key(peer).verifying_key().to_bytes(),
        }
    }

    /// Only the peer's own call to this very party opens, as it was signed.
    #[test]
    fn only_the_peer_s_call_to_this_party_opens() {
        let (alice, bob, carol) = (1, 2, 3);
        let call = Call::sign(&line(bob, alice), vec![0, 2]);
        assert_eq!(call.open(&line(alice, bob)), Ok(&[0, 2][..]));
        // From somebody else, and to somebody else.
        let hers = Call::sign(&line(carol, alice), vec![]);
        assert_eq!(hers.open(&line(alice, bob)), Err(EnvelopeError::Sender));
        assert_eq!(call.open(&line(carol, bob)), Err(EnvelopeError::Signature));

        let refused = |change: fn(&mut Call), why| {
            let mut other = call.clone();
            change(&mut other);
            assert_eq!(other.open(&line(alice, bob)), Err(why));
        };
        refused(|call| call.version = 2, EnvelopeError::Version);
        refused(|call| call.took = vec![0], EnvelopeError::Signature);
        refused(|call| call.took = vec![0, 2, 3], EnvelopeError::Signature);
        refused(|call| call.signature[0] ^= 1, EnvelopeError::Signature);
        let named = |call: &mut Call| {
            call.caller = SigningKey::from_bytes(&[3; 32]).verifying_key().to_bytes();
        };
        refused(named, EnvelopeError::Sender);
    }

    /// A call is one line, and no envelope is taken for one or the other way
    /// round.
    #[test]
    fn a_call_is_one_line_of_its_own_kind() {
        let call = Call::sign(&line(2, 1), vec![7]);
        let text = serde_json::to_string(&call).unwrap();
        assert!(!text.contains('\n'));
        assert_eq!(serde_json::from_str::<Call>(&text).unwrap(), call);
        let read = crate::peer::envelope::Envelope::from_json(text.as_bytes());
        assert_eq!(read, Err(EnvelopeError::Encoding));
        let more = text.replacen('{', "{\"more\":1,", 1);
        assert!(serde_json::from_str::<Call>(&more).is_err());
    }
}
