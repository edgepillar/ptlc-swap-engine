//! Match a signed NoM point-lock Create to the Bitcoin claim's adaptor point.

use sha2::{Digest, Sha256};

use super::claim_template::{self, MatchedClaim, PreSignatureReview};
use crate::{
    Hash,
    funding::{self, CreatePoint, CreateSelection, Deposit},
    payout::Asset,
    rpc,
    view::{AccountHeader, MomentumId},
    view_history::{self, Checkpoint, ReviewHistory},
};

pub const MAX_CAPTURE_BYTES: usize = rpc::MAX_CAPTURE_BYTES;

/// Independently selected NoM funding terms for this Bitcoin claim.
#[derive(Clone, Copy)]
pub struct Terms {
    pub chain_id: u64,
    pub entry_id: Hash,
    pub recipient: [u8; 20],
    pub deposit: Deposit,
    pub asset: Asset,
}

pub struct Capture<'a> {
    pub bytes: &'a [u8],
    pub expected_sha256: Hash,
}

#[derive(Debug)]
pub enum Error {
    Bitcoin(claim_template::Error),
    Terms,
    CaptureSize,
    CaptureDigest,
    Create(funding::Error),
}

#[derive(Clone, Copy)]
pub struct Review {
    pub bitcoin: PreSignatureReview,
    pub create: AccountHeader,
    pub acknowledged: MomentumId,
    pub capture_sha256: Hash,
}

/// An account-signed Create matched to the same point as the Bitcoin pre-signature.
pub struct MatchedCreate {
    report: Review,
    chain_id: u64,
    expires_at: u64,
}

#[derive(Debug)]
pub enum ConfirmationError {
    History(view_history::Error),
    Head,
    Selection,
    ReceiveCapture,
    Funding(funding::Error),
}

pub struct ConfirmationReview {
    pub checkpoint: Checkpoint,
    pub producer_selection: Hash,
    pub observation: funding::Observation,
    pub receive_capture_sha256: Option<Hash>,
}

impl MatchedCreate {
    pub fn report(&self) -> Review {
        self.report
    }

    /// Review this Create and a selected receive at the independently selected
    /// current head of a producer-pinned history.
    pub fn confirm_in_history(
        &self,
        history: &ReviewHistory,
        expected_head: Hash,
        receive: Option<Capture<'_>>,
    ) -> Result<ConfirmationReview, ConfirmationError> {
        let (head, _) = history.history().latest().map_err(ConfirmationError::History)?
            .ok_or(ConfirmationError::Head)?;
        if head.digest != expected_head {
            return Err(ConfirmationError::Head);
        }
        let (checkpoint, view) = history.checked_view(&expected_head).map_err(ConfirmationError::History)?;
        if view.chain_id() != self.chain_id {
            return Err(ConfirmationError::Selection);
        }
        let producer_selection = view.producer_selection_digest().ok_or(ConfirmationError::Selection)?;
        let receive_capture_sha256 = receive.as_ref().map(|capture|
            checked_digest(capture).map_err(|_| ConfirmationError::ReceiveCapture)
        ).transpose()?;
        let observation = funding::check_confirmation(
            &view, self.chain_id, self.expires_at, self.report.create, self.report.acknowledged,
            receive.map(|capture| capture.bytes),
        ).map_err(ConfirmationError::Funding)?;
        Ok(ConfirmationReview { checkpoint, producer_selection, observation, receive_capture_sha256 })
    }
}

/// Check exact capture bytes, account authorization and a fixed recipient.
/// The account signature authenticates the Create fields within this scope.
pub fn review(
    claim: &MatchedClaim,
    expected_adaptor_point: [u8; 33],
    alice_wire: &[u8],
    nom: &Terms,
    capture: Capture<'_>,
) -> Result<Review, Error> {
    Ok(match_create(claim, expected_adaptor_point, alice_wire, nom, capture)?.report())
}

/// Match a Create and retain its exact funding context for confirmation review.
pub fn match_create(
    claim: &MatchedClaim,
    expected_adaptor_point: [u8; 33],
    alice_wire: &[u8],
    nom: &Terms,
    capture: Capture<'_>,
) -> Result<MatchedCreate, Error> {
    if nom.chain_id == 0 || nom.entry_id == [0; 32] || nom.recipient[0] != 0
        || nom.recipient == [0; 20] || nom.deposit.funder[0] != 0 || nom.deposit.funder == [0; 20]
        || !(1..=i64::MAX as u64).contains(&nom.deposit.expires_at)
        || nom.asset.amount == [0; 32] || nom.asset.amount[0] & 0x80 != 0 || nom.asset.token == [0; 10]
    {
        return Err(Error::Terms);
    }
    let capture_sha256 = checked_digest(&capture)?;
    let bitcoin = claim.verify_alice_pre_signature(expected_adaptor_point, alice_wire).map_err(Error::Bitcoin)?;
    let (create, acknowledged) = funding::verify_create_send(capture.bytes, CreateSelection {
        chain_id: nom.chain_id, entry_id: nom.entry_id, recipient: nom.recipient,
        deposit: nom.deposit, asset: nom.asset,
        point: CreatePoint::Secp256k1(&bitcoin.adaptor_point),
    }).map_err(Error::Create)?;
    Ok(MatchedCreate {
        report: Review { bitcoin, create, acknowledged, capture_sha256 },
        chain_id: nom.chain_id,
        expires_at: nom.deposit.expires_at,
    })
}

fn checked_digest(capture: &Capture<'_>) -> Result<Hash, Error> {
    if capture.bytes.is_empty() || capture.bytes.len() > MAX_CAPTURE_BYTES {
        return Err(Error::CaptureSize);
    }
    let digest = Hash::from(Sha256::digest(capture.bytes));
    if digest != capture.expected_sha256 {
        return Err(Error::CaptureDigest);
    }
    Ok(digest)
}
