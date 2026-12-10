//! Peer message bodies. Envelopes, signatures and transports live in
//! [`crate::peer`].

use serde::{Deserialize, Serialize};

use super::{agreement::Agreement, wire::hex};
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
    Offer { agreement: Box<Agreement> },
    /// Bob accepts the agreement named by the envelope digest.
    Accept,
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
}

impl Body {
    /// The kind byte that leads the canonical encoding.
    pub fn kind(&self) -> u8 {
        match self {
            Self::Offer { .. } => 1,
            Self::Accept => 2,
            Self::LongFunded { .. } => 3,
            Self::ShortFunded { .. } => 4,
            Self::Abort { .. } => 5,
        }
    }

    /// The canonical byte encoding that envelope signatures cover.
    pub fn canonical(&self) -> Vec<u8> {
        let mut bytes = vec![self.kind()];
        match self {
            Self::Offer { agreement } => bytes.extend(agreement.canonical()),
            Self::Accept => {}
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
        }
        bytes
    }
}
