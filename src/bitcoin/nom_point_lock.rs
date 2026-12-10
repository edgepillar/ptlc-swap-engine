//! Match a signed NoM point-lock Create to the Bitcoin claim's adaptor point.

use sha2::{Digest, Sha256};

use super::claim_template::{self, MatchedClaim, PreSignatureReview};
use crate::{
    Hash,
    funding::{self, CreatePoint, CreateSelection, Deposit, entry::state},
    payout::Asset,
    rpc,
    view::{AccountHeader, MomentumId, PinnedArchive, PinnedBranch, View, patch},
    view_history::{self, Checkpoint, ReviewHistory},
};

pub const MAX_CAPTURE_BYTES: usize = rpc::MAX_CAPTURE_BYTES;

pub mod reclaim;
pub mod unlock;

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
    terms: Terms,
}

#[derive(Debug)]
pub enum ConfirmationError {
    History(view_history::Error),
    Head,
    Selection,
    ReceiveCapture,
    Funding(funding::Error),
    EntryPatch(patch::Error),
    Unlock(unlock::ConfirmationError),
    Reclaim(reclaim::Error),
    ConflictingPayouts,
}

pub struct ConfirmationReview {
    pub checkpoint: Checkpoint,
    pub tip_timestamp: Option<u64>,
    pub producer_selection: Hash,
    pub observation: funding::Observation,
    pub receive_capture_sha256: Option<Hash>,
    pub entry_state: Option<state::PointLockReview>,
    pub branch: PinnedBranch,
    pub unlock: Option<unlock::SelectedReview>,
    pub reclaim: Option<reclaim::SelectedReview>,
}

pub struct ResolutionEvidence<'a> {
    pub unlock: Option<unlock::Evidence<'a>>,
    pub reclaim: Option<reclaim::Evidence<'a>>,
}

pub struct ArchivedUnlockReview {
    pub funding: funding::Observation,
    pub receive_capture_sha256: Hash,
    pub unlock: unlock::SelectedReview,
}

pub struct ArchivedResolutionReview {
    pub funding: funding::Observation,
    pub receive_capture_sha256: Hash,
    pub unlock: Option<unlock::SelectedReview>,
    pub reclaim: Option<reclaim::SelectedReview>,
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
        self.review_in_history(history, expected_head, receive, None)
    }

    /// Also review a complete signed successor patch window when supplied.
    pub fn review_in_history(
        &self,
        history: &ReviewHistory,
        expected_head: Hash,
        receive: Option<Capture<'_>>,
        entry_patches: Option<&[patch::Patch<'_>]>,
    ) -> Result<ConfirmationReview, ConfirmationError> {
        self.review_in_history_with_unlock(history, expected_head, receive, entry_patches, None)
    }

    /// Review a verified Unlock and its payout in the same checked view as the Create.
    pub fn review_in_history_with_unlock(
        &self,
        history: &ReviewHistory,
        expected_head: Hash,
        receive: Option<Capture<'_>>,
        entry_patches: Option<&[patch::Patch<'_>]>,
        unlock: Option<unlock::Evidence<'_>>,
    ) -> Result<ConfirmationReview, ConfirmationError> {
        self.review_in_history_with_resolution(
            history,
            expected_head,
            receive,
            entry_patches,
            ResolutionEvidence {
                unlock,
                reclaim: None,
            },
        )
    }

    /// Compare selected Unlock and Reclaim observations against the same Create and signed view.
    pub fn review_in_history_with_resolution(
        &self,
        history: &ReviewHistory,
        expected_head: Hash,
        receive: Option<Capture<'_>>,
        entry_patches: Option<&[patch::Patch<'_>]>,
        resolution: ResolutionEvidence<'_>,
    ) -> Result<ConfirmationReview, ConfirmationError> {
        let (head, _) = history
            .history()
            .latest()
            .map_err(ConfirmationError::History)?
            .ok_or(ConfirmationError::Head)?;
        if head.digest != expected_head {
            return Err(ConfirmationError::Head);
        }
        let (checkpoint, view) = history
            .checked_view(&expected_head)
            .map_err(ConfirmationError::History)?;
        let producer_selection = view
            .producer_selection_digest()
            .ok_or(ConfirmationError::Selection)?;
        let (observation, receive_capture_sha256) = self.checked_funding(&view, receive)?;
        let entry_state = entry_patches
            .map(|patches| {
                let receive = match observation {
                    funding::Observation::AcceptedInView {
                        receive_included_at,
                        ..
                    } => Some(receive_included_at),
                    _ => None,
                };
                let expected = state::secp256k1_value(
                    self.terms.recipient,
                    self.terms.deposit,
                    self.terms.asset,
                    &self.report.bitcoin.adaptor_point,
                );
                state::replay_point_lock(
                    &view,
                    patches,
                    self.report.create.hash,
                    expected.as_flattened(),
                    receive,
                )
                .map_err(ConfirmationError::EntryPatch)
            })
            .transpose()?;
        let branch = view
            .pinned_branch()
            .map_err(|_| ConfirmationError::Selection)?;
        let (unlock, reclaim) = self.checked_resolution(&view, observation, resolution)?;
        Ok(ConfirmationReview {
            checkpoint,
            tip_timestamp: view.tip_timestamp(),
            producer_selection,
            observation,
            receive_capture_sha256,
            entry_state,
            branch,
            unlock,
            reclaim,
        })
    }

    /// Check Create acceptance and the matched Unlock in one signed historical prefix.
    pub fn review_archived_unlock(
        &self,
        archive: &PinnedArchive,
        end: MomentumId,
        receive: Capture<'_>,
        evidence: unlock::Evidence<'_>,
    ) -> Result<ArchivedUnlockReview, ConfirmationError> {
        let review = self.review_archived_resolution(
            archive,
            end,
            receive,
            ResolutionEvidence {
                unlock: Some(evidence),
                reclaim: None,
            },
        )?;
        Ok(ArchivedUnlockReview {
            funding: review.funding,
            receive_capture_sha256: review.receive_capture_sha256,
            unlock: review.unlock.ok_or(ConfirmationError::Selection)?,
        })
    }

    /// Review Create acceptance and its selected resolutions in one signed historical prefix.
    pub fn review_archived_resolution(
        &self,
        archive: &PinnedArchive,
        end: MomentumId,
        receive: Capture<'_>,
        resolution: ResolutionEvidence<'_>,
    ) -> Result<ArchivedResolutionReview, ConfirmationError> {
        let view = archive
            .historical_prefix(end)
            .map_err(|_| ConfirmationError::Selection)?;
        let receive_capture_sha256 = receive.expected_sha256;
        let (funding, _) = self.checked_funding(&view, Some(receive))?;
        let (unlock, reclaim) = self.checked_resolution(&view, funding, resolution)?;
        Ok(ArchivedResolutionReview {
            funding,
            receive_capture_sha256,
            unlock,
            reclaim,
        })
    }

    fn checked_resolution(
        &self,
        view: &View,
        funding: funding::Observation,
        resolution: ResolutionEvidence<'_>,
    ) -> Result<
        (
            Option<unlock::SelectedReview>,
            Option<reclaim::SelectedReview>,
        ),
        ConfirmationError,
    > {
        let unlock = resolution
            .unlock
            .map(|evidence| unlock::review_selected(view, self.terms, funding, evidence))
            .transpose()
            .map_err(ConfirmationError::Unlock)?;
        let reclaim = resolution
            .reclaim
            .map(|evidence| reclaim::review_selected(view, self.terms, funding, evidence))
            .transpose()
            .map_err(ConfirmationError::Reclaim)?;
        check_resolution(
            unlock.as_ref().map(|review| review.progress),
            reclaim.as_ref().map(|review| review.progress),
        )?;
        Ok((unlock, reclaim))
    }

    fn checked_funding(
        &self,
        view: &View,
        receive: Option<Capture<'_>>,
    ) -> Result<(funding::Observation, Option<Hash>), ConfirmationError> {
        if view.chain_id() != self.terms.chain_id {
            return Err(ConfirmationError::Selection);
        }
        let digest = receive
            .as_ref()
            .map(|capture| checked_digest(capture).map_err(|_| ConfirmationError::ReceiveCapture))
            .transpose()?;
        let funding = funding::check_confirmation(
            view,
            self.terms.chain_id,
            self.terms.deposit.expires_at,
            self.report.create,
            self.report.acknowledged,
            receive.map(|capture| capture.bytes),
        )
        .map_err(ConfirmationError::Funding)?;
        Ok((funding, digest))
    }
}

fn check_resolution(
    unlock: Option<unlock::Progress>,
    reclaim: Option<crate::reclaim::Progress>,
) -> Result<(), ConfirmationError> {
    let unlock_paid = matches!(unlock, Some(unlock::Progress::InView { payout, .. }) if payout.payout().is_some());
    let reclaim_paid = matches!(reclaim, Some(crate::reclaim::Progress::InView { refund, .. }) if refund.payout().is_some());
    if unlock_paid && reclaim_paid {
        return Err(ConfirmationError::ConflictingPayouts);
    }
    Ok(())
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
    if !nom.valid() {
        return Err(Error::Terms);
    }
    let capture_sha256 = checked_digest(&capture)?;
    let bitcoin = claim
        .verify_alice_pre_signature(expected_adaptor_point, alice_wire)
        .map_err(Error::Bitcoin)?;
    let (create, acknowledged) = funding::verify_create_send(
        capture.bytes,
        CreateSelection {
            chain_id: nom.chain_id,
            entry_id: nom.entry_id,
            recipient: nom.recipient,
            deposit: nom.deposit,
            asset: nom.asset,
            point: CreatePoint::Secp256k1(&bitcoin.adaptor_point),
        },
    )
    .map_err(Error::Create)?;
    Ok(MatchedCreate {
        report: Review {
            bitcoin,
            create,
            acknowledged,
            capture_sha256,
        },
        terms: *nom,
    })
}

impl Terms {
    pub(crate) fn valid(&self) -> bool {
        self.chain_id != 0
            && self.entry_id != [0; 32]
            && self.recipient[0] == 0
            && self.recipient != [0; 20]
            && self.deposit.funder[0] == 0
            && self.deposit.funder != [0; 20]
            && (1..=i64::MAX as u64).contains(&self.deposit.expires_at)
            && self.asset.amount != [0; 32]
            && self.asset.amount[0] & 0x80 == 0
            && self.asset.token != [0; 10]
    }
}

pub(crate) fn checked_digest(capture: &Capture<'_>) -> Result<Hash, Error> {
    if capture.bytes.is_empty() || capture.bytes.len() > MAX_CAPTURE_BYTES {
        return Err(Error::CaptureSize);
    }
    let digest = Hash::from(Sha256::digest(capture.bytes));
    if digest != capture.expected_sha256 {
        return Err(Error::CaptureDigest);
    }
    Ok(digest)
}
