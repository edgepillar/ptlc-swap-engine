//! The terms both parties sign before any funds move.
//!
//! An agreement fixes the chain, both accounts and identity keys, the adaptor
//! point `T`, both legs and the timing margins. Its digest binds every later
//! message of the session. [`Terms`] holds the agreement of either profile:
//! [`Agreement`] for v1a (NoM to NoM) and [`BitcoinAgreement`] for v1b (NoM
//! to Bitcoin).

use std::fmt;

use ed25519_dalek::VerifyingKey;
use ptlc_crypto_core::{AdaptorPoint, VerificationKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    LegId, Role,
    lock::lock,
    wire::{decimal, hex},
};
use crate::nom::{Address, Hash, TokenStandard};

/// The largest expiry accepted, in Unix seconds (about year 36812).
const MAX_EXPIRY: i64 = 1 << 40;
/// The largest single timing margin accepted: 365 days.
const MAX_MARGIN: u64 = 365 * 24 * 60 * 60;
/// The longest that a node's newest momentum may lie behind, whatever `confirm`
/// is. A momentum comes about every ten seconds. After five minutes without
/// one, the node is cut off or the chain stands still.
const MOST_LAG: u64 = 5 * 60;
/// How much of an agreement's `skew` counts there. The other party can write
/// any, and a clock that is off by more than a minute is no reason to trust a
/// node that is behind.
const MOST_SKEW: u64 = 60;
/// The most that [`Terms::momentum_lag`] can be, for whoever has no terms.
pub const MOST_MOMENTUM_LAG: i64 = (MOST_LAG + MOST_SKEW).cast_signed();
/// How old a node's newest momentum may be while the momentums still count that
/// pass a block over. That is a matter between a party and its own node. So it
/// does not go by the margins of the agreement, which the other party may have
/// written: the least of them would leave no second for a clock that is ahead.
pub(crate) const COUNTS_FOR: i64 = (MOST_LAG + MOST_SKEW) as i64;
/// Seconds from one momentum to the next.
pub(crate) const MOMENTUM: u64 = 10;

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
    /// The funder's BIP340 x-only key, from its card. The entry's lock is made
    /// from it and the whole agreement ([`lock`](super::lock::lock)).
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
    /// The Bitcoin leg: keys, amount, fee, locktime or network.
    Bitcoin,
    /// `confirm` is too short for the `confirmations`.
    Confirm,
    /// A party's Bitcoin address is the output that the swap locks.
    Address,
}

/// The rule in words, with the names that the terms give the values.
impl fmt::Display for AgreementError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Version => out.write_str(
                "the version is not one with which this engine begins a swap: both parties need \
                 the same release",
            ),
            Self::Session => out.write_str("the session identifier is zero"),
            Self::Network => out.write_str("the NoM chain identifier or genesis is zero"),
            Self::Confirmations => out.write_str("`confirmations` has to be from 1 to 1000"),
            Self::Account => out.write_str("the parties need two different user accounts"),
            Self::Identity => out.write_str("the parties need two different, valid identities"),
            Self::Adaptor => out.write_str("the adaptor point is not valid"),
            Self::LockKey => out.write_str("the legs need two different, valid lock keys"),
            Self::Token => out.write_str("a token is zero"),
            Self::Amount => out.write_str("an amount is zero"),
            Self::Expiry => out.write_str(
                "the expiries leave Bob too little time to answer: in v1a, the long one has to be \
                 at least `confirm + bob_window` after the short one, and in v1b, the locktime at \
                 least `confirm + btc_window` after the expiry, and on signet 7200 s more",
            ),
            Self::Timing => out.write_str(
                "the margins do not fit: `alice_window` has to be longer than `confirm + skew`, \
                 and `bob_window` or `btc_window` longer than `skew`; `confirm` and `btc_confirm` \
                 cannot be zero, and none can be more than a year",
            ),
            Self::Bitcoin => write!(
                out,
                "the Bitcoin leg does not fit: `locktime` has to be a Unix time, `fee_sat` more \
                 than zero, what is left of `amount_sat` at least {MIN_OUTPUT_SAT} sat, \
                 `confirmations` from 1 to 100, and the genesis and the keys valid"
            ),
            Self::Confirm => write!(
                out,
                "`confirm` has to be at least {MOMENTUM} s for each of the `confirmations`"
            ),
            Self::Address => {
                out.write_str("a party's Bitcoin address is the output of the swap itself")
            }
        }
    }
}

fn valid_account(account: &Address) -> bool {
    account[0] == 0 && account != &[0; 20]
}

fn valid_identity(identity: &[u8; 32]) -> bool {
    VerifyingKey::from_bytes(identity).is_ok_and(|key| !key.is_weak())
}

/// The fields both profiles share.
struct Common<'a> {
    session: &'a Hash,
    chain_id: u64,
    genesis: &'a Hash,
    confirmations: u64,
    alice: &'a Party,
    bob: &'a Party,
    adaptor: &'a [u8; 33],
}

fn check_common(common: Common<'_>) -> Result<(), AgreementError> {
    use AgreementError as E;
    if common.session == &[0; 32] {
        return Err(E::Session);
    }
    if common.chain_id == 0 || common.genesis == &[0; 32] {
        return Err(E::Network);
    }
    if common.confirmations == 0 || common.confirmations > 1000 {
        return Err(E::Confirmations);
    }
    if !valid_account(&common.alice.account)
        || !valid_account(&common.bob.account)
        || common.alice.account == common.bob.account
    {
        return Err(E::Account);
    }
    if !valid_identity(&common.alice.identity)
        || !valid_identity(&common.bob.identity)
        || common.alice.identity == common.bob.identity
    {
        return Err(E::Identity);
    }
    AdaptorPoint::from_bytes(*common.adaptor).map_err(|_| E::Adaptor)?;
    Ok(())
}

fn check_nom_leg(token: &TokenStandard, amount: u128, expiry: i64) -> Result<(), AgreementError> {
    if token == &[0; 10] {
        return Err(AgreementError::Token);
    }
    if amount == 0 {
        return Err(AgreementError::Amount);
    }
    if expiry <= 0 || expiry > MAX_EXPIRY {
        return Err(AgreementError::Expiry);
    }
    Ok(())
}

fn agreement_digest(canonical: &[u8]) -> Hash {
    let mut hash = Sha256::new();
    hash.update(b"Zenon/PTLC/swap/agreement/v1\0");
    hash.update(canonical);
    hash.finalize().into()
}

impl Agreement {
    /// The version of a new agreement. In version 1, an entry's lock did not say
    /// which swap it was for. A session that began with it is carried to its
    /// end.
    pub const VERSION: u8 = 2;

    /// Check every rule that does not depend on the current time.
    pub fn validate(&self) -> Result<(), AgreementError> {
        use AgreementError as E;
        if !matches!(self.version, 1 | Self::VERSION) {
            return Err(E::Version);
        }
        check_common(Common {
            session: &self.session,
            chain_id: self.chain_id,
            genesis: &self.genesis,
            confirmations: self.confirmations,
            alice: &self.alice,
            bob: &self.bob,
            adaptor: &self.adaptor,
        })?;
        for leg in [&self.long, &self.short] {
            VerificationKey::from_bytes(leg.lock_key).map_err(|_| E::LockKey)?;
            check_nom_leg(&leg.token, leg.amount, leg.expiry)?;
        }
        if self.long.lock_key == self.short.lock_key
            || [LegId::Long, LegId::Short]
                .iter()
                .any(|leg| lock(self, *leg).is_none())
        {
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
        bytes.push(1);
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
        agreement_digest(&self.canonical())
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

    /// An Unlock confirmed before `E_short` has removed the short entry by
    /// this time. If the entry is still there, a reorganization took that
    /// Unlock away, and Bob reclaims.
    pub fn bob_reclaims_anyway_from(&self) -> i64 {
        self.reclaim_from(LegId::Short) + seconds(self.timing.confirm)
    }

    /// Bob stops publishing the long Unlock from this time on, when the
    /// contract would refuse it. Alice writes `skew`, and with none of it a
    /// clock of his that is ahead would take from the time that he has to
    /// answer. So the clocks may differ by a minute here, whatever she writes.
    /// An Unlock that comes too late costs nothing.
    pub fn bob_unlock_until(&self) -> i64 {
        self.long.expiry + seconds(self.timing.skew.max(MOST_SKEW))
    }
}

/// Margins are bounded by `MAX_MARGIN`, so the conversion is exact.
fn seconds(margin: u64) -> i64 {
    margin as i64
}

/// The Bitcoin networks the engine accepts: never mainnet.
///
/// Each network names its address encoding, the chain name a node reports
/// and how far its median time past may lead the clocks. The runtime takes
/// them from the agreement, so supporting another network means adding a
/// variant here.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BitcoinNetwork {
    /// A private chain of the parties' own, for development.
    #[default]
    Regtest,
    /// A test chain whose blocks its signers must sign. Every signet, public
    /// or private, has the same genesis block and address encoding, so an
    /// agreement does not say which one it is for. Parties whose nodes are
    /// on different signets never see each other's transactions.
    Signet,
}

/// Bitcoin Core accepts a block whose timestamp is at most this many seconds
/// ahead of its own clock (`MAX_FUTURE_BLOCK_TIME`).
const MAX_FUTURE_BLOCK_TIME: i64 = 7_200;

impl BitcoinNetwork {
    /// Every network the engine accepts.
    pub const ALL: [Self; 2] = [Self::Regtest, Self::Signet];

    /// The `bitcoin` crate's network, for address encoding.
    pub fn network(self) -> ::bitcoin::Network {
        match self {
            Self::Regtest => ::bitcoin::Network::Regtest,
            Self::Signet => ::bitcoin::Network::Signet,
        }
    }

    /// The chain name a node on this network reports in `getblockchaininfo`.
    pub fn chain(self) -> &'static str {
        match self {
            Self::Regtest => "regtest",
            Self::Signet => "signet",
        }
    }

    /// How far the median time past may run ahead of the clocks, in seconds.
    /// Whoever sets most of the last eleven block timestamps can push it as
    /// far ahead as nodes accept a block. On regtest the parties mine the
    /// blocks themselves, and their fixtures keep shorter windows.
    pub fn median_time_lead(self) -> i64 {
        match self {
            Self::Regtest => 0,
            Self::Signet => MAX_FUTURE_BLOCK_TIME,
        }
    }

    /// For serde: regtest is the default, and left out where it is optional.
    pub(crate) fn is_regtest(&self) -> bool {
        *self == Self::Regtest
    }
}

/// The NoM leg of v1b: funded by Bob to Alice and locked to `T` with
/// `PointTypeSecp256k1Point`, so Alice's Unlock publishes `t`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NomLeg {
    #[serde(with = "hex")]
    pub token: TokenStandard,
    #[serde(with = "decimal")]
    pub amount: u128,
    /// Entry expiry `E` in Unix seconds, compared with momentum timestamps.
    pub expiry: i64,
}

/// The Bitcoin leg of v1b: Alice funds a BIP341 output with the NUMS internal
/// key and two leaves. The claim leaf needs Alice's and Bob's signatures; the
/// refund leaf needs Alice's signature once the median time past passes `L`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BitcoinLeg {
    pub network: BitcoinNetwork,
    /// The genesis block hash, as `getblockhash 0` prints it.
    #[serde(with = "hex")]
    pub genesis: [u8; 32],
    /// Alice's x-only key in both leaves.
    #[serde(with = "hex")]
    pub alice_key: [u8; 32],
    /// Bob's x-only key in the claim leaf.
    #[serde(with = "hex")]
    pub bob_key: [u8; 32],
    pub amount_sat: u64,
    /// The refund locktime `L` in Unix seconds, compared with median time past.
    pub locktime: u32,
    /// The P2TR output key that receives Bob's claim.
    #[serde(with = "hex")]
    pub bob_output_key: [u8; 32],
    /// The P2TR output key that receives Alice's refund.
    #[serde(with = "hex")]
    pub alice_output_key: [u8; 32],
    /// The fee of the claim and of the refund.
    pub fee_sat: u64,
    /// Confirmations of the funding transaction before Bob relies on it.
    pub confirmations: u32,
}

/// Timing margins of v1b in seconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BitcoinTiming {
    /// Worst-case time for a NoM send to reach the required confirmations.
    pub confirm: u64,
    /// Bound on the difference between local clocks and chain timestamps.
    pub skew: u64,
    /// Time Alice needs between the NoM entry becoming visible and `E`.
    pub alice_window: u64,
    /// Worst-case time for the funding to reach its confirmations.
    pub btc_confirm: u64,
    /// Time Bob needs, beyond one NoM confirmation margin after `E`, to get
    /// his claim confirmed before Alice's refund can become valid
    /// ([`BitcoinAgreement::earliest_refund`]). It covers skew. The
    /// agreement checks that it exceeds `skew` and fits before that time,
    /// not that it is enough: Alice chooses it, and Bob's `answer_at_least`
    /// decides whether it leaves him enough.
    pub btc_window: u64,
}

/// The complete v1b agreement.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BitcoinAgreement {
    pub version: u8,
    #[serde(with = "hex")]
    pub session: Hash,
    pub chain_id: u64,
    #[serde(with = "hex")]
    pub genesis: Hash,
    pub confirmations: u64,
    pub alice: Party,
    pub bob: Party,
    #[serde(with = "hex")]
    pub adaptor: [u8; 33],
    pub nom: NomLeg,
    pub bitcoin: BitcoinLeg,
    pub timing: BitcoinTiming,
}

/// The smallest claim or refund output: the P2TR dust limit.
const MIN_OUTPUT_SAT: u64 = 330;
/// Locktimes from this value on are Unix times (BIP65).
const LOCKTIME_THRESHOLD: u32 = 500_000_000;

impl BitcoinAgreement {
    /// The version of every agreement of this profile.
    pub const VERSION: u8 = 1;

    pub fn validate(&self) -> Result<(), AgreementError> {
        use AgreementError as E;
        if self.version != Self::VERSION {
            return Err(E::Version);
        }
        check_common(Common {
            session: &self.session,
            chain_id: self.chain_id,
            genesis: &self.genesis,
            confirmations: self.confirmations,
            alice: &self.alice,
            bob: &self.bob,
            adaptor: &self.adaptor,
        })?;
        check_nom_leg(&self.nom.token, self.nom.amount, self.nom.expiry)?;
        let leg = &self.bitcoin;
        crate::bitcoin::Contract::new(leg.alice_key, leg.bob_key, leg.locktime, leg.amount_sat)
            .map_err(|_| E::Bitcoin)?;
        let keys_valid = [leg.bob_output_key, leg.alice_output_key]
            .into_iter()
            .all(|key| VerificationKey::from_bytes(key).is_ok());
        let outputs_valid = leg.fee_sat > 0
            && leg
                .amount_sat
                .checked_sub(leg.fee_sat)
                .is_some_and(|output| output >= MIN_OUTPUT_SAT);
        if leg.genesis == [0; 32]
            || leg.locktime < LOCKTIME_THRESHOLD
            || !keys_valid
            || !outputs_valid
            || leg.confirmations == 0
            || leg.confirmations > 100
        {
            return Err(E::Bitcoin);
        }
        let BitcoinTiming {
            confirm,
            skew,
            alice_window,
            btc_confirm,
            btc_window,
        } = self.timing;
        if [confirm, skew, alice_window, btc_confirm, btc_window]
            .iter()
            .any(|margin| *margin > MAX_MARGIN)
            || confirm == 0
            || btc_confirm == 0
            || alice_window <= confirm + skew
            || btc_window <= skew
        {
            return Err(E::Timing);
        }
        // Bob must be able to answer a NoM Unlock confirmed just before `E`
        // with a claim confirmed before Alice's refund becomes valid.
        if self.nom.expiry + seconds(confirm) + seconds(btc_window) > self.earliest_refund() {
            return Err(E::Expiry);
        }
        Ok(())
    }

    pub fn canonical(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(500);
        bytes.push(self.version);
        bytes.push(2);
        bytes.extend(self.session);
        bytes.extend(self.chain_id.to_be_bytes());
        bytes.extend(self.genesis);
        bytes.extend(self.confirmations.to_be_bytes());
        for party in [&self.alice, &self.bob] {
            bytes.extend(party.identity);
            bytes.extend(party.account);
        }
        bytes.extend(self.adaptor);
        bytes.extend(self.nom.token);
        bytes.extend(self.nom.amount.to_be_bytes());
        bytes.extend(self.nom.expiry.to_be_bytes());
        let leg = &self.bitcoin;
        bytes.push(match leg.network {
            BitcoinNetwork::Regtest => 1,
            BitcoinNetwork::Signet => 2,
        });
        bytes.extend(leg.genesis);
        bytes.extend(leg.alice_key);
        bytes.extend(leg.bob_key);
        bytes.extend(leg.amount_sat.to_be_bytes());
        bytes.extend(leg.locktime.to_be_bytes());
        bytes.extend(leg.bob_output_key);
        bytes.extend(leg.alice_output_key);
        bytes.extend(leg.fee_sat.to_be_bytes());
        bytes.extend(leg.confirmations.to_be_bytes());
        for margin in [
            self.timing.confirm,
            self.timing.skew,
            self.timing.alice_window,
            self.timing.btc_confirm,
            self.timing.btc_window,
        ] {
            bytes.extend(margin.to_be_bytes());
        }
        bytes
    }

    pub fn digest(&self) -> Hash {
        agreement_digest(&self.canonical())
    }

    pub fn party(&self, role: Role) -> &Party {
        match role {
            Role::Alice => &self.alice,
            Role::Bob => &self.bob,
        }
    }

    /// The Bitcoin contract both leaves commit to.
    pub fn contract(&self) -> crate::bitcoin::Contract {
        let leg = &self.bitcoin;
        crate::bitcoin::Contract::new(leg.alice_key, leg.bob_key, leg.locktime, leg.amount_sat)
            .expect("a validated Bitcoin leg")
    }

    /// The earliest time, by the clocks, at which Alice's refund can become
    /// valid: once the median time past exceeds `L`, less the time it may
    /// run ahead.
    pub fn earliest_refund(&self) -> i64 {
        i64::from(self.bitcoin.locktime) - self.bitcoin.network.median_time_lead()
    }

    /// Alice funds Bitcoin only before this time: her funding must confirm
    /// and still leave Bob's own funding check passing.
    pub fn alice_fund_deadline(&self) -> i64 {
        let timing = &self.timing;
        self.nom.expiry
            - seconds(timing.btc_confirm)
            - seconds(timing.confirm)
            - seconds(timing.alice_window)
    }

    /// Bob funds the NoM leg only before `E - confirm - alice_window`.
    pub fn bob_fund_deadline(&self) -> i64 {
        self.nom.expiry - seconds(self.timing.confirm) - seconds(self.timing.alice_window)
    }

    /// Alice publishes the NoM Unlock only before `E - confirm - skew`.
    pub fn alice_unlock_deadline(&self) -> i64 {
        self.nom.expiry - seconds(self.timing.confirm) - seconds(self.timing.skew)
    }

    /// Bob reclaims the NoM leg only from `E + skew` on.
    pub fn reclaim_from(&self) -> i64 {
        self.nom.expiry + seconds(self.timing.skew)
    }

    /// As in v1a: an Unlock confirmed before `E` has removed the entry by
    /// this time, or a reorganization took it away.
    pub fn bob_reclaims_anyway_from(&self) -> i64 {
        self.reclaim_from() + seconds(self.timing.confirm)
    }
}

/// The agreement of either profile, tagged by `profile` in JSON.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "profile")]
pub enum Terms {
    /// NoM to NoM.
    #[serde(rename = "v1a")]
    V1a(Agreement),
    /// NoM to Bitcoin.
    #[serde(rename = "v1b")]
    V1b(BitcoinAgreement),
}

impl Terms {
    pub fn validate(&self) -> Result<(), AgreementError> {
        match self {
            Self::V1a(agreement) => agreement.validate(),
            Self::V1b(agreement) => agreement.validate(),
        }
    }

    /// [`validate`](Self::validate), and the rules for new agreements only.
    /// Terms that break these can cost a party its leg. A session that began
    /// before a rule was made is still carried to its end.
    pub fn validate_new(&self) -> Result<(), AgreementError> {
        self.validate()?;
        if matches!(self, Self::V1a(agreement) if agreement.version != Agreement::VERSION) {
            return Err(AgreementError::Version);
        }
        // An entry counts once its Create has all its confirmations. Bob
        // could otherwise reclaim his only long after his limits say.
        if self.confirm() < MOMENTUM * self.confirmations() {
            return Err(AgreementError::Confirm);
        }
        // Neither party's engine signs a spend that pays back into the swap.
        // With Bob's address there, Alice could not build his claim, and she
        // would have funded already.
        if let Self::V1b(agreement) = self {
            let leg = &agreement.bitcoin;
            let own = agreement.contract().commitment().script_pubkey();
            if [leg.alice_output_key, leg.bob_output_key]
                .iter()
                .any(|key| own.ends_with(key))
            {
                return Err(AgreementError::Address);
            }
        }
        Ok(())
    }

    /// The canonical encoding, which begins with the version and a profile
    /// byte, so the two profiles never share a digest.
    pub fn canonical(&self) -> Vec<u8> {
        match self {
            Self::V1a(agreement) => agreement.canonical(),
            Self::V1b(agreement) => agreement.canonical(),
        }
    }

    pub fn digest(&self) -> Hash {
        agreement_digest(&self.canonical())
    }

    pub fn session(&self) -> &Hash {
        match self {
            Self::V1a(agreement) => &agreement.session,
            Self::V1b(agreement) => &agreement.session,
        }
    }

    pub fn chain_id(&self) -> u64 {
        match self {
            Self::V1a(agreement) => agreement.chain_id,
            Self::V1b(agreement) => agreement.chain_id,
        }
    }

    pub fn genesis(&self) -> &Hash {
        match self {
            Self::V1a(agreement) => &agreement.genesis,
            Self::V1b(agreement) => &agreement.genesis,
        }
    }

    /// Until when Alice begins to fund her leg, or never.
    pub fn alice_fund_deadline(&self) -> i64 {
        match self {
            Self::V1a(agreement) => agreement.alice_fund_deadline(),
            Self::V1b(agreement) => agreement.alice_fund_deadline(),
        }
    }

    /// Until when Bob begins to fund his.
    pub fn bob_fund_deadline(&self) -> i64 {
        match self {
            Self::V1a(agreement) => agreement.bob_fund_deadline(),
            Self::V1b(agreement) => agreement.bob_fund_deadline(),
        }
    }

    /// Within how many seconds a NoM send has its confirmations.
    pub fn confirm(&self) -> u64 {
        match self {
            Self::V1a(agreement) => agreement.timing.confirm,
            Self::V1b(agreement) => agreement.timing.confirm,
        }
    }

    pub fn confirmations(&self) -> u64 {
        match self {
            Self::V1a(agreement) => agreement.confirmations,
            Self::V1b(agreement) => agreement.confirmations,
        }
    }

    /// By how much the local clock and the chain's may differ, in seconds.
    pub fn skew(&self) -> i64 {
        seconds(match self {
            Self::V1a(agreement) => agreement.timing.skew,
            Self::V1b(agreement) => agreement.timing.skew,
        })
    }

    /// How far a node's newest momentum can lie behind the local clock while
    /// the node follows its chain: a send is confirmed within `confirm`
    /// seconds, so a momentum comes at least that often, and the two clocks
    /// differ by at most `skew`. A long `confirm` leaves time for bids and not
    /// for such a node, so it counts for [`MOST_LAG`] at most, and `skew` for
    /// [`MOST_SKEW`].
    pub fn momentum_lag(&self) -> i64 {
        let (confirm, skew) = match self {
            Self::V1a(agreement) => (agreement.timing.confirm, agreement.timing.skew),
            Self::V1b(agreement) => (agreement.timing.confirm, agreement.timing.skew),
        };
        seconds(confirm.min(MOST_LAG)) + seconds(skew.min(MOST_SKEW))
    }

    pub fn party(&self, role: Role) -> &Party {
        match self {
            Self::V1a(agreement) => agreement.party(role),
            Self::V1b(agreement) => agreement.party(role),
        }
    }

    pub fn adaptor(&self) -> &[u8; 33] {
        match self {
            Self::V1a(agreement) => &agreement.adaptor,
            Self::V1b(agreement) => &agreement.adaptor,
        }
    }
}
