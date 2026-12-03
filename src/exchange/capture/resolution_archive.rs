//! Replay a combined claim and reclaim observation from exact retained RPC reads.

use sha2::{Digest, Sha256};

use crate::{Hash, RecoveryJournal, ReviewJournal, ShortEvidence, account_rpc, archive::ExchangeArchive, exchange::resolution,
    funding, payout, reclaim, view::{Leg, View}, view_history::{Checkpoint, PendingAppend, ReviewHistory, ViewHistory}};

use super::{CaptureArchive, CaptureError, Format, MAX_MANIFEST_BYTES, Manifest, NO_OBJECT, PER_LEG,
    RESOLUTION_PER_LEG, RESOLUTION_REFERENCES, RpcLegEvidence, StoredLeg, load_leg, read_rpc};

/// References for one reclaim attempt as retained by-hash RPC receipts.
pub struct ReclaimReceipts {
    pub send: Hash,
    pub contract_receive: Option<Hash>,
    pub funder_receive: Option<Hash>,
}

pub struct ResolutionRpcLegEvidence {
    pub unlock: RpcLegEvidence,
    pub reclaim: Option<ReclaimReceipts>,
}

pub struct ResolutionRpcEvidence {
    pub short: Option<ResolutionRpcLegEvidence>,
    pub long: Option<ResolutionRpcLegEvidence>,
}

#[derive(Debug)]
pub struct RetainedResolution {
    pub digest: Hash,
    pub checkpoint: Checkpoint,
    pub observation: resolution::Observation,
}

pub(in crate::exchange) struct PreparedResolution {
    binding: Hash,
    objects: [Hash; RESOLUTION_REFERENCES],
    observation: resolution::Observation,
}

fn candidate_pin(journal: &RecoveryJournal<'_>, leg: Leg) -> Hash {
    let mut digest = Sha256::new();
    digest.update(b"Zenon/PTLC/NoM/retained-candidate/v1\0");
    match leg {
        Leg::Short => {
            let Some((receipt, original)) = &journal.state.short else { return NO_OBJECT; };
            digest.update(receipt);
            match original {
                ShortEvidence::Original(original) => {
                    digest.update([1]);
                    digest.update(original.original_digest);
                    digest.update(original.block_hash);
                }
                ShortEvidence::Rpc { capture_digest, block_hash, .. } => {
                    digest.update([2]);
                    digest.update(capture_digest);
                    digest.update(block_hash);
                }
            }
        }
        Leg::Long => {
            let Some(original) = &journal.state.long else { return NO_OBJECT; };
            digest.update([3]);
            digest.update(original.original_digest);
            digest.update(original.block_hash);
        }
    }
    digest.finalize().into()
}

fn references(
    evidence: Option<ResolutionRpcLegEvidence>, journal: &RecoveryJournal<'_>, leg: Leg,
) -> Result<[Hash; RESOLUTION_PER_LEG], CaptureError> {
    let mut references = [NO_OBJECT; RESOLUTION_PER_LEG];
    let Some(evidence) = evidence else { return Ok(references); };
    let payout = evidence.unlock;
    let refund = evidence.reclaim.map(|reclaim| [Some(reclaim.send), reclaim.contract_receive, reclaim.funder_receive]);
    let selected = [Some(payout.create), payout.create_receive, payout.unlock_receive, payout.recipient_receive];
    let hashes = selected.into_iter().chain(refund.unwrap_or_default());
    for (slot, supplied) in references.iter_mut().zip(hashes) {
        if let Some(supplied) = supplied {
            if supplied == NO_OBJECT {
                return Err(CaptureError::Manifest);
            }
            *slot = supplied;
        }
    }
    references[RESOLUTION_PER_LEG - 1] = candidate_pin(journal, leg);
    Ok(references)
}

struct StoredReclaim {
    send: account_rpc::AccountCapture,
    contract_receive: Option<Vec<u8>>,
    funder_receive: Option<Vec<u8>>,
}

struct StoredResolutionLeg {
    unlock: StoredLeg,
    reclaim: Option<StoredReclaim>,
}

struct StoredResolution {
    checkpoint: Hash,
    short: Option<StoredResolutionLeg>,
    long: Option<StoredResolutionLeg>,
}

impl StoredResolutionLeg {
    fn borrow(&self) -> resolution::Evidence<'_> {
        let reclaim = self.reclaim.as_ref().map(|stored| {
            let send = reclaim::Send { block_json: &stored.send.body, capture_digest: stored.send.receipt.capture_digest,
                block_hash: stored.send.receipt.block_hash };
            reclaim::Attempt { send: Some(send), contract_receive: stored.contract_receive.as_deref(),
                funder_receive: stored.funder_receive.as_deref() }
        });
        resolution::Evidence { unlock: self.unlock.borrow(), reclaim }
    }
}

fn load_resolution_leg(
    archive: &ExchangeArchive,
    source_id: Hash,
    journal: &RecoveryJournal<'_>,
    leg: Leg,
    references: &[Hash],
) -> Result<Option<StoredResolutionLeg>, CaptureError> {
    let (unlock, reclaim) = references.split_at(PER_LEG);
    let [reclaim_send, contract_receive, funder_receive, selected_candidate] = reclaim else { return Err(CaptureError::Manifest); };
    if unlock[0] == NO_OBJECT {
        return Ok(None);
    }
    if *selected_candidate != candidate_pin(journal, leg) {
        return Err(CaptureError::CandidateSelection);
    }
    let read = |digest: &Hash| read_rpc(archive, source_id, digest);
    let reclaim = if *reclaim_send == NO_OBJECT {
        if *contract_receive != NO_OBJECT || *funder_receive != NO_OBJECT {
            return Err(CaptureError::Manifest);
        }
        None
    } else {
        let optional = |digest: &Hash| (*digest != NO_OBJECT).then(|| read(digest)).transpose();
        let send = account_rpc::load(archive, source_id, reclaim_send).map_err(CaptureError::AccountRead)?;
        Some(StoredReclaim { send, contract_receive: optional(contract_receive)?, funder_receive: optional(funder_receive)? })
    };
    let unlock = load_leg(unlock, &read)?.ok_or(CaptureError::Manifest)?;
    Ok(Some(StoredResolutionLeg { unlock, reclaim }))
}

impl CaptureArchive {
    /// Retain a resolution manifest bound to its exact RPC and journal selections.
    pub fn retain_resolution_at(
        &self,
        rpc_archive: &ExchangeArchive,
        journal: &RecoveryJournal<'_>,
        history: &ViewHistory,
        selected: &Hash,
        funding: &funding::Opening,
        assets: &payout::Opening,
        evidence: ResolutionRpcEvidence,
    ) -> Result<RetainedResolution, CaptureError> {
        let (checkpoint, view) = history.checked_view(selected).map_err(CaptureError::History)?;
        let prepared = Self::prepare_resolution(rpc_archive, journal, &view, history.source_id(), funding, assets, evidence)?;
        self.retain_prepared_resolution(checkpoint, prepared)
    }

    pub(in crate::exchange) fn prepare_resolution(
        rpc_archive: &ExchangeArchive,
        journal: &RecoveryJournal<'_>,
        view: &View,
        source_id: Hash,
        funding: &funding::Opening,
        assets: &payout::Opening,
        evidence: ResolutionRpcEvidence,
    ) -> Result<PreparedResolution, CaptureError> {
        journal.status().map_err(CaptureError::Journal)?;
        if evidence.short.is_none() && evidence.long.is_none() {
            return Err(CaptureError::Manifest);
        }
        let short = references(evidence.short, journal, Leg::Short)?;
        let long = references(evidence.long, journal, Leg::Long)?;
        let mut objects = [NO_OBJECT; RESOLUTION_REFERENCES];
        objects[..RESOLUTION_PER_LEG].copy_from_slice(&short);
        objects[RESOLUTION_PER_LEG..].copy_from_slice(&long);
        let short = load_resolution_leg(rpc_archive, source_id, journal, Leg::Short, &short)?;
        let long = load_resolution_leg(rpc_archive, source_id, journal, Leg::Long, &long)?;
        let observation = resolution::observe(journal, view, funding, assets,
            short.as_ref().map(StoredResolutionLeg::borrow), long.as_ref().map(StoredResolutionLeg::borrow))
            .map_err(CaptureError::Resolution)?;
        Ok(PreparedResolution { binding: journal.terms.binding, objects, observation })
    }

    pub(in crate::exchange) fn retain_prepared_resolution(
        &self, checkpoint: Checkpoint, prepared: PreparedResolution,
    ) -> Result<RetainedResolution, CaptureError> {
        if checkpoint.tip != prepared.observation.tip {
            return Err(CaptureError::Manifest);
        }
        let PreparedResolution { binding, objects, observation } = prepared;
        let digest = self.retain_manifest(Manifest { format: Format::ResolutionRpcReceipts, binding,
            checkpoint: checkpoint.digest, objects })?;
        Ok(RetainedResolution { digest, checkpoint, observation })
    }

    pub(in crate::exchange) fn check_pending_resolution(
        &self,
        rpc_archive: &ExchangeArchive,
        journal: &RecoveryJournal<'_>,
        pending: &PendingAppend<'_>,
        source_id: Hash,
        digest: &Hash,
        funding: &funding::Opening,
        assets: &payout::Opening,
    ) -> Result<RetainedResolution, CaptureError> {
        let stored = self.load_resolution(rpc_archive, journal, source_id, digest)?;
        let checkpoint = pending.checkpoint();
        if stored.checkpoint != checkpoint.digest {
            return Err(CaptureError::History(crate::view_history::Error::MissingCheckpoint));
        }
        let observation = resolution::observe(journal, pending.view(), funding, assets,
            stored.short.as_ref().map(StoredResolutionLeg::borrow), stored.long.as_ref().map(StoredResolutionLeg::borrow))
            .map_err(CaptureError::Resolution)?;
        Ok(RetainedResolution { digest: *digest, checkpoint, observation })
    }

    /// Compare both paths using only the objects and candidate selections named by the manifest.
    pub fn reconcile_resolution(
        &self,
        rpc_archive: &ExchangeArchive,
        journal: &RecoveryJournal<'_>,
        history: &ViewHistory,
        digest: &Hash,
        funding: &funding::Opening,
        assets: &payout::Opening,
    ) -> Result<resolution::Reconciliation, CaptureError> {
        let stored = self.load_resolution(rpc_archive, journal, history.source_id(), digest)?;
        resolution::reconcile(journal, history, &stored.checkpoint, funding, assets,
            stored.short.as_ref().map(StoredResolutionLeg::borrow), stored.long.as_ref().map(StoredResolutionLeg::borrow))
            .map_err(CaptureError::ResolutionReplay)
    }

    /// Review the archived evidence under an independently supplied head, time and depth policy.
    pub fn review_resolution(
        &self,
        rpc_archive: &ExchangeArchive,
        journal: &RecoveryJournal<'_>,
        history: &ViewHistory,
        digest: &Hash,
        policy: resolution::review::Policy,
        funding: &funding::Opening,
        assets: &payout::Opening,
    ) -> Result<resolution::review::Review, CaptureError> {
        let stored = self.load_resolution(rpc_archive, journal, history.source_id(), digest)?;
        resolution::review::evaluate(journal, history, &stored.checkpoint, policy, funding, assets,
            stored.short.as_ref().map(StoredResolutionLeg::borrow), stored.long.as_ref().map(StoredResolutionLeg::borrow))
            .map_err(CaptureError::ResolutionReview)
    }

    /// Review the selected evidence while holding shared, read-only journal and history locks.
    pub fn review_read_only(
        &self,
        rpc_archive: &ExchangeArchive,
        journal: &ReviewJournal<'_>,
        history: &ReviewHistory,
        digest: &Hash,
        policy: resolution::review::Policy,
        funding: &funding::Opening,
        assets: &payout::Opening,
    ) -> Result<resolution::review::Review, CaptureError> {
        self.review_resolution(rpc_archive, journal.journal(), history.history(), digest, policy, funding, assets)
    }

    fn load_resolution(
        &self,
        rpc_archive: &ExchangeArchive,
        journal: &RecoveryJournal<'_>,
        source_id: Hash,
        digest: &Hash,
    ) -> Result<StoredResolution, CaptureError> {
        journal.status().map_err(CaptureError::Journal)?;
        let raw = self.read_verified(digest, "nswap", MAX_MANIFEST_BYTES)?;
        let manifest = Manifest::<RESOLUTION_REFERENCES>::decode(&raw, Format::ResolutionRpcReceipts)?;
        if manifest.binding != journal.terms.binding {
            return Err(CaptureError::Agreement);
        }
        let (short, long) = manifest.objects.split_at(RESOLUTION_PER_LEG);
        let short = load_resolution_leg(rpc_archive, source_id, journal, Leg::Short, short)?;
        let long = load_resolution_leg(rpc_archive, source_id, journal, Leg::Long, long)?;
        Ok(StoredResolution { checkpoint: manifest.checkpoint, short, long })
    }
}
