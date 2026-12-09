//! Public funding-output checks for the two-leaf NoM to Bitcoin profile.

use ptlc_crypto_core::{VerificationKey, taproot::TwoLeafCommitment};

pub mod claim_template;
pub mod claim_witness;
pub mod evidence_history;
pub mod funding_proof;
pub mod funding_spends;
pub mod nom_point_lock;
pub mod observe;
pub mod refund_context;
pub mod refund_witness;
pub mod spend_capture;
pub mod view_comparison;

// BIP341's published point with unknown discrete logarithm.
const NUMS_INTERNAL_KEY: [u8; 32] = [
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
    0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0,
];
const LOCKTIME_THRESHOLD: u32 = 500_000_000;
const MAX_MONEY: u64 = 21_000_000 * 100_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Key,
    DuplicateKeys,
    RefundLocktime,
    FundingAmount,
    Commitment,
    OutputEncoding,
    OutputAmount,
    OutputScript,
    ScriptPath,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RefundLocktime {
    BlockHeight(u32),
    UnixTime(u32),
}

impl RefundLocktime {
    pub(super) fn value(self) -> u32 {
        match self {
            Self::BlockHeight(value) | Self::UnixTime(value) => value,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScriptPath {
    Claim,
    Refund,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Contract {
    claim: [u8; 68],
    refund: Vec<u8>,
    alice_xonly: [u8; 32],
    bob_xonly: [u8; 32],
    amount_sat: u64,
    locktime: RefundLocktime,
    taproot: TwoLeafCommitment,
}

impl Contract {
    /// Derive the exact funding script for distinct x-only participant keys.
    ///
    /// The refund uses Alice's key from the claim leaf and the encoded BIP65
    /// locktime. Height and Unix time remain distinct scheduling domains.
    pub fn new(
        alice: [u8; 32],
        bob: [u8; 32],
        refund_locktime: u32,
        amount_sat: u64,
    ) -> Result<Self, Error> {
        VerificationKey::from_bytes(alice).map_err(|_| Error::Key)?;
        VerificationKey::from_bytes(bob).map_err(|_| Error::Key)?;
        if alice == bob {
            return Err(Error::DuplicateKeys);
        }
        if refund_locktime == 0 {
            return Err(Error::RefundLocktime);
        }
        let locktime = if refund_locktime < LOCKTIME_THRESHOLD {
            RefundLocktime::BlockHeight(refund_locktime)
        } else {
            RefundLocktime::UnixTime(refund_locktime)
        };
        if !(1..=MAX_MONEY).contains(&amount_sat) {
            return Err(Error::FundingAmount);
        }
        let claim = claim_script(alice, bob);
        let refund = refund_script(refund_locktime, alice);
        let taproot = TwoLeafCommitment::new(NUMS_INTERNAL_KEY, &claim, &refund)
            .map_err(|_| Error::Commitment)?;
        Ok(Self {
            claim,
            refund,
            alice_xonly: alice,
            bob_xonly: bob,
            amount_sat,
            locktime,
            taproot,
        })
    }

    pub fn refund_locktime(&self) -> RefundLocktime {
        self.locktime
    }

    pub fn commitment(&self) -> &TwoLeafCommitment {
        &self.taproot
    }

    pub fn script(&self, path: ScriptPath) -> &[u8] {
        match path {
            ScriptPath::Claim => &self.claim,
            ScriptPath::Refund => &self.refund,
        }
    }

    /// Match the exact consensus-serialized TxOut selected by the caller.
    pub fn verify_funding_output(&self, output: &[u8]) -> Result<(), Error> {
        if output.len() != 43 || output[8] != 34 {
            return Err(Error::OutputEncoding);
        }
        if output[..8] != self.amount_sat.to_le_bytes() {
            return Err(Error::OutputAmount);
        }
        if output[9..] != self.taproot.script_pubkey() {
            return Err(Error::OutputScript);
        }
        Ok(())
    }

    /// Identify the committed leaf for a script and control block.
    /// Transaction and witness authorization require separate checks.
    pub fn match_script_path(&self, script: &[u8], control: &[u8]) -> Result<ScriptPath, Error> {
        let [claim, refund] = self.taproot.control_blocks();
        if script == self.claim.as_slice() && control == claim.as_slice() {
            return Ok(ScriptPath::Claim);
        }
        if script == self.refund.as_slice() && control == refund.as_slice() {
            return Ok(ScriptPath::Refund);
        }
        Err(Error::ScriptPath)
    }
}

fn claim_script(alice: [u8; 32], bob: [u8; 32]) -> [u8; 68] {
    let mut script = [0; 68];
    script[0] = 32;
    script[1..33].copy_from_slice(&alice);
    script[33..35].copy_from_slice(&[0xad, 32]); // CHECKSIGVERIFY, push Bob's key.
    script[35..67].copy_from_slice(&bob);
    script[67] = 0xac; // CHECKSIG.
    script
}

fn refund_script(locktime: u32, alice: [u8; 32]) -> Vec<u8> {
    let mut script = Vec::with_capacity(42);
    if locktime <= 16 {
        script.push(0x50 + locktime as u8); // OP_1 through OP_16.
    } else {
        let mut number = locktime.to_le_bytes().to_vec();
        while number.last() == Some(&0) {
            number.pop();
        }
        if number.last().is_some_and(|byte| byte & 0x80 != 0) {
            number.push(0);
        }
        script.push(number.len() as u8);
        script.extend(number);
    }
    script.extend([0xb1, 0x75, 32]); // CHECKLOCKTIMEVERIFY, DROP, push Alice's key.
    script.extend(alice);
    script.push(0xac); // CHECKSIG.
    script
}
