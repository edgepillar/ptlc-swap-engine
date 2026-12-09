//! The terms both parties sign before any funds move.
//!
//! An agreement fixes the chain, both accounts and identity keys, the adaptor
//! point `T`, both legs and the timing margins. Its digest binds every later
//! message of the session.

use ed25519_dalek::VerifyingKey;
use ptlc_crypto_core::{AdaptorPoint, VerificationKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    LegId, Role,
    wire::{decimal, hex},
};
use crate::nom::{Address, Hash, TokenStandard};

/// The agreement format version.
pub const VERSION: u8 = 1;

/// The largest expiry accepted, in Unix seconds (about year 36812).
const MAX_EXPIRY: i64 = 1 << 40;
/// The largest single timing margin accepted: 365 days.
const MAX_MARGIN: u64 = 365 * 24 * 60 * 60;

/// The swap profile. Only v1a (NoM to NoM) is implemented so far.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Profile {
    #[serde(rename = "v1a")]
    V1a,
}

/// One party's public identity and NoM account.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Party {
    /// Ed25519 key that signs this party's peer messages.
    #[serde(with = "hex")]
    pub identity: [u8; 32],
    /// The NoM account that funds this party's leg and receives the other.
    #[serde(with = "hex")]
    pub account: Address,
}

/// One PTLC entry: token, amount, BIP340 lock key and expiry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Leg {
    #[serde(with = "hex")]
    pub token: TokenStandard,
    #[serde(with = "decimal")]
    pub amount: u128,
    /// The funder's BIP340 x-only lock key for this entry.
    #[serde(with = "hex")]
    pub lock_key: [u8; 32],
    /// Entry expiry in Unix seconds, compared with momentum timestamps.
    pub expiry: i64,
}

/// Timing margins in seconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timing {
    /// Worst-case time for a published send to reach the required confirmations.
    pub confirm: u64,
    /// Bound on the difference between local clocks and momentum timestamps.
    pub skew: u64,
    /// Time Alice needs between the short entry becoming visible and the short
    /// expiry. It covers her own confirmation and skew margins.
    pub alice_window: u64,
    /// Time Bob needs between seeing Alice's short Unlock and getting his long
    /// Unlock confirmed, beyond one confirmation margin. It covers skew.
    pub bob_window: u64,
}

/// The complete v1a agreement.
///
/// Alice knows `t` with `T = tG`. She funds the long leg to Bob; Bob funds the
/// short leg to Alice. Both legs use `PointTypeBIP340` with a fixed recipient.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Agreement {
    pub version: u8,
    pub profile: Profile,
    /// Random session identifier chosen by Alice.
    #[serde(with = "hex")]
    pub session: Hash,
    pub chain_id: u64,
    /// The genesis momentum hash of the selected network.
    #[serde(with = "hex")]
    pub genesis: Hash,
    /// Momentum confirmations required before a send counts as confirmed.
    pub confirmations: u64,
    pub alice: Party,
    pub bob: Party,
    /// The adaptor point `T` in SEC1 compressed form.
    #[serde(with = "hex")]
    pub adaptor: [u8; 33],
    /// Funded by Alice, paid to Bob.
    pub long: Leg,
    /// Funded by Bob, paid to Alice.
    pub short: Leg,
    pub timing: Timing,
}

/// The first rule an agreement breaks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AgreementError {
    Version,
    Session,
    Network,
    Confirmations,
    Account,
    Identity,
    Adaptor,
    LockKey,
    Token,
    Amount,
    Expiry,
    Timing,
}

fn valid_account(account: &Address) -> bool {
    account[0] == 0 && account != &[0; 20]
}

fn valid_identity(identity: &[u8; 32]) -> bool {
    VerifyingKey::from_bytes(identity).is_ok_and(|key| !key.is_weak())
}

impl Agreement {
    /// Check every rule that does not depend on the current time.
    pub fn validate(&self) -> Result<(), AgreementError> {
        use AgreementError as E;
        if self.version != VERSION {
            return Err(E::Version);
        }
        if self.session == [0; 32] {
            return Err(E::Session);
        }
        if self.chain_id == 0 || self.genesis == [0; 32] {
            return Err(E::Network);
        }
        if self.confirmations == 0 || self.confirmations > 1000 {
            return Err(E::Confirmations);
        }
        if !valid_account(&self.alice.account)
            || !valid_account(&self.bob.account)
            || self.alice.account == self.bob.account
        {
            return Err(E::Account);
        }
        if !valid_identity(&self.alice.identity)
            || !valid_identity(&self.bob.identity)
            || self.alice.identity == self.bob.identity
        {
            return Err(E::Identity);
        }
        AdaptorPoint::from_bytes(self.adaptor).map_err(|_| E::Adaptor)?;
        for leg in [&self.long, &self.short] {
            VerificationKey::from_bytes(leg.lock_key).map_err(|_| E::LockKey)?;
            if leg.token == [0; 10] {
                return Err(E::Token);
            }
            if leg.amount == 0 {
                return Err(E::Amount);
            }
            if leg.expiry <= 0 || leg.expiry > MAX_EXPIRY {
                return Err(E::Expiry);
            }
        }
        if self.long.lock_key == self.short.lock_key {
            return Err(E::LockKey);
        }
        let Timing {
            confirm,
            skew,
            alice_window,
            bob_window,
        } = self.timing;
        if [confirm, skew, alice_window, bob_window]
            .iter()
            .any(|margin| *margin > MAX_MARGIN)
            || confirm == 0
            || alice_window <= confirm + skew
            || bob_window <= skew
        {
            return Err(E::Timing);
        }
        // Bob must be able to answer a short Unlock confirmed just before the
        // short expiry with a long Unlock confirmed before the long expiry.
        if self.short.expiry + seconds(confirm) + seconds(bob_window) > self.long.expiry {
            return Err(E::Expiry);
        }
        Ok(())
    }

    /// The canonical byte encoding that the digest and signatures cover.
    pub fn canonical(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(400);
        bytes.push(self.version);
        bytes.push(match self.profile {
            Profile::V1a => 1,
        });
        bytes.extend(self.session);
        bytes.extend(self.chain_id.to_be_bytes());
        bytes.extend(self.genesis);
        bytes.extend(self.confirmations.to_be_bytes());
        for party in [&self.alice, &self.bob] {
            bytes.extend(party.identity);
            bytes.extend(party.account);
        }
        bytes.extend(self.adaptor);
        for leg in [&self.long, &self.short] {
            bytes.extend(leg.token);
            bytes.extend(leg.amount.to_be_bytes());
            bytes.extend(leg.lock_key);
            bytes.extend(leg.expiry.to_be_bytes());
        }
        for margin in [
            self.timing.confirm,
            self.timing.skew,
            self.timing.alice_window,
            self.timing.bob_window,
        ] {
            bytes.extend(margin.to_be_bytes());
        }
        bytes
    }

    /// The digest that binds every message and journal of this session.
    pub fn digest(&self) -> Hash {
        let mut hash = Sha256::new();
        hash.update(b"Zenon/PTLC/swap/agreement/v1\0");
        hash.update(self.canonical());
        hash.finalize().into()
    }

    pub fn party(&self, role: Role) -> &Party {
        match role {
            Role::Alice => &self.alice,
            Role::Bob => &self.bob,
        }
    }

    pub fn leg(&self, leg: LegId) -> &Leg {
        match leg {
            LegId::Long => &self.long,
            LegId::Short => &self.short,
        }
    }

    /// Alice funds the long leg only before this time. Her Create must leave
    /// Bob's own funding check passing once it is confirmed.
    pub fn alice_fund_deadline(&self) -> i64 {
        self.short.expiry - 2 * seconds(self.timing.confirm) - seconds(self.timing.alice_window)
    }

    /// Bob funds the short leg only before this time:
    /// `now + confirm + alice_window < E_short`.
    pub fn bob_fund_deadline(&self) -> i64 {
        self.short.expiry - seconds(self.timing.confirm) - seconds(self.timing.alice_window)
    }

    /// Alice publishes the short Unlock only before this time:
    /// `now < E_short - confirm - skew`.
    pub fn alice_unlock_deadline(&self) -> i64 {
        self.short.expiry - seconds(self.timing.confirm) - seconds(self.timing.skew)
    }

    /// A funder publishes a Reclaim only from this time on, so the momentum
    /// that confirms it is at or after the expiry.
    pub fn reclaim_from(&self, leg: LegId) -> i64 {
        self.leg(leg).expiry + seconds(self.timing.skew)
    }

    /// Bob stops publishing the long Unlock from this time on, when the
    /// contract would refuse it.
    pub fn bob_unlock_until(&self) -> i64 {
        self.long.expiry + seconds(self.timing.skew)
    }
}

/// Margins are bounded by `MAX_MARGIN`, so the conversion is exact.
fn seconds(margin: u64) -> i64 {
    margin as i64
}
