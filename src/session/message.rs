//! Peer message bodies. Envelopes, signatures and transports live in
//! [`crate::peer`].

use serde::{Deserialize, Serialize};

use super::{agreement::Terms, wire::hex};
use crate::nom::Hash;

/// Why a party stops before it commits funds, or announces that it will not
/// continue.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AbortReason {
    /// Local policy refused the offer.
    Declined,
    /// Too little time is left for the next step.
    Timing,
    /// An entry on chain does not match the agreement.
    InvalidEntry,
    /// A pre-signature does not verify for its entry.
    InvalidPreSignature,
    /// The peer sent two different values for one step.
    Conflict,
}

impl std::fmt::Display for AbortReason {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(match self {
            Self::Declined => "this party does not want the offer",
            Self::Timing => "too little time is left for the next step",
            Self::InvalidEntry => "an entry on the chain is not what was agreed",
            Self::InvalidPreSignature => "a signature of the peer does not fit its entry",
            Self::Conflict => "the peer said two different things about one step",
        })
    }
}

impl AbortReason {
    fn code(self) -> u8 {
        match self {
            Self::Declined => 1,
            Self::Timing => 2,
            Self::InvalidEntry => 3,
            Self::InvalidPreSignature => 4,
            Self::Conflict => 5,
        }
    }
}

/// The content of one peer message.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Body {
    /// Alice proposes the complete agreement.
    Offer { agreement: Box<Terms> },
    /// Bob accepts the agreement named by the envelope digest. It has braces
    /// because serde would take unknown fields in a variant without them.
    Accept {},
    /// Alice funded the long leg: its entry identifier and her pre-signature
    /// over Bob's fixed-recipient Unlock message, adapted with `T`.
    LongFunded {
        #[serde(with = "hex")]
        entry_id: Hash,
        #[serde(with = "hex")]
        pre_signature: [u8; 65],
    },
    /// Bob funded the short leg: its entry identifier and his pre-signature
    /// over Alice's fixed-recipient Unlock message, adapted with `T`.
    ShortFunded {
        #[serde(with = "hex")]
        entry_id: Hash,
        #[serde(with = "hex")]
        pre_signature: [u8; 65],
    },
    /// The sender stops or will not continue.
    Abort { reason: AbortReason },
    /// v1b: Alice funded the Bitcoin output. She sends the whole funding
    /// transaction, the output index, the unsigned claim transaction and
    /// her pre-signature over its claim-leaf digest, adapted with `T`.
    BtcFunded {
        #[serde(with = "hex")]
        funding: Vec<u8>,
        vout: u32,
        #[serde(with = "hex")]
        template: Vec<u8>,
        #[serde(with = "hex")]
        pre_signature: [u8; 65],
    },
    /// v1b: Bob funded the NoM entry locked to `T`.
    NomFunded {
        #[serde(with = "hex")]
        entry_id: Hash,
    },
}

impl Body {
    /// The kind byte that leads the canonical encoding.
    pub fn kind(&self) -> u8 {
        match self {
            Self::Offer { .. } => 1,
            Self::Accept {} => 2,
            Self::LongFunded { .. } => 3,
            Self::ShortFunded { .. } => 4,
            Self::Abort { .. } => 5,
            Self::BtcFunded { .. } => 6,
            Self::NomFunded { .. } => 7,
        }
    }

    /// The canonical byte encoding that envelope signatures cover.
    pub fn canonical(&self) -> Vec<u8> {
        let mut bytes = vec![self.kind()];
        match self {
            Self::Offer { agreement } => bytes.extend(agreement.canonical()),
            Self::Accept {} => {}
            Self::LongFunded {
                entry_id,
                pre_signature,
            }
            | Self::ShortFunded {
                entry_id,
                pre_signature,
            } => {
                bytes.extend(entry_id);
                bytes.extend(pre_signature);
            }
            Self::Abort { reason } => bytes.push(reason.code()),
            Self::BtcFunded {
                funding,
                vout,
                template,
                pre_signature,
            } => {
                for part in [funding, template] {
                    bytes.extend((part.len() as u32).to_be_bytes());
                    bytes.extend(part);
                }
                bytes.extend(vout.to_be_bytes());
                bytes.extend(pre_signature);
            }
            Self::NomFunded { entry_id } => bytes.extend(entry_id),
        }
        bytes
    }
}
