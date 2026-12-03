//! Collect account evidence between the two reads of a selected momentum frontier.

use crate::{Hash, RecoveryJournal, ReviewJournal, account_rpc, archive::ExchangeArchive, funding, payout, scan::ObservationSource,
    view::{self, MomentumId}, view_history::{self, Checkpoint, PendingAppend, ViewHistory}};

use super::{CaptureArchive, CaptureError, ReclaimReceipts, ResolutionRpcEvidence, ResolutionRpcLegEvidence,
    RetainedResolution, RpcLegEvidence};

const VIEW_REQUEST_IDS: u64 = 3;
const MAX_ACCOUNT_READS: u64 = 14;

pub struct ReclaimBlocks {
    pub send: Hash,
    pub contract_receive: Option<Hash>,
    pub funder_receive: Option<Hash>,
}

pub struct LegBlocks {
    pub create: Hash,
    pub create_receive: Option<Hash>,
    pub unlock_receive: Option<Hash>,
    pub recipient_receive: Option<Hash>,
    pub reclaim: Option<ReclaimBlocks>,
}

/// Independent selections for the bounded view and by-hash reads.
pub struct CollectionPlan {
    pub expected_tip: MomentumId,
    pub first_request_id: u64,
    pub short: Option<LegBlocks>,
    pub long: Option<LegBlocks>,
}

#[derive(Debug)]
pub enum CollectionError {
    Plan,
    ProducerSelectionRequired,
    UnexpectedTip(MomentumId),
    View(view::Error),
    MissingBlock(Hash),
    Account { hash: Hash, error: account_rpc::Error },
    Evidence(CaptureError),
    History(view_history::Error),
    HistoryAfterManifest { checkpoint: Checkpoint, manifest: Hash, error: view_history::Error },
}

pub struct Collection<'a, 'terms> {
    pub journal: &'a RecoveryJournal<'terms>,
    pub history: &'a mut ViewHistory,
    pub rpc_archive: &'a ExchangeArchive,
    pub captures: &'a CaptureArchive,
}

fn read_leg(
    blocks: LegBlocks,
    read: &mut impl FnMut(Hash) -> Result<Hash, CollectionError>,
) -> Result<ResolutionRpcLegEvidence, CollectionError> {
    let unlock = RpcLegEvidence { create: read(blocks.create)?, create_receive: blocks.create_receive.map(&mut *read).transpose()?,
        unlock_receive: blocks.unlock_receive.map(&mut *read).transpose()?,
        recipient_receive: blocks.recipient_receive.map(&mut *read).transpose()? };
    let reclaim = blocks.reclaim.map(|blocks| -> Result<ReclaimReceipts, CollectionError> {
        Ok(ReclaimReceipts { send: read(blocks.send)?, contract_receive: blocks.contract_receive.map(&mut *read).transpose()?,
            funder_receive: blocks.funder_receive.map(&mut *read).transpose()? })
    }).transpose()?;
    Ok(ResolutionRpcLegEvidence { unlock, reclaim })
}

fn commit_resolution(pending: PendingAppend<'_>, retained: RetainedResolution)
    -> Result<RetainedResolution, CollectionError>
{
    pending.commit().map_err(|error| CollectionError::HistoryAfterManifest {
        checkpoint: retained.checkpoint, manifest: retained.digest, error,
    })?;
    Ok(retained)
}

impl<'a, 'terms> Collection<'a, 'terms> {
    /// Keep the journal under a shared read-only lock while the history owner can append.
    pub fn with_read_only_journal(
        journal: &'a ReviewJournal<'terms>,
        history: &'a mut ViewHistory,
        rpc_archive: &'a ExchangeArchive,
        captures: &'a CaptureArchive,
    ) -> Self {
        Self { journal: journal.journal(), history, rpc_archive, captures }
    }

    /// Collect, verify and retain an exchange against one caller-selected frontier.
    /// The source retains each by-hash exchange in the supplied RPC archive.
    pub fn observe<S: ObservationSource>(
        &mut self,
        source: &mut S,
        plan: CollectionPlan,
        funding: &funding::Opening,
        assets: &payout::Opening,
    ) -> Result<RetainedResolution, CollectionError> {
        let (pending, retained) = self.stage(source, plan, funding, assets)?;
        commit_resolution(pending, retained)
    }

    /// Complete an interrupted collection from its archived manifest.
    /// The manifest must name the exact retained snapshot.
    pub fn finish_manifest(
        &mut self,
        manifest: &Hash,
        funding: &funding::Opening,
        assets: &payout::Opening,
    ) -> Result<RetainedResolution, CollectionError> {
        self.finish(None, manifest, funding, assets)
    }

    /// Complete an interrupted collection using an explicitly selected snapshot.
    /// This also accepts earlier resolution manifests without a snapshot field.
    pub fn finish_retained(
        &mut self,
        snapshot: &Hash,
        manifest: &Hash,
        funding: &funding::Opening,
        assets: &payout::Opening,
    ) -> Result<RetainedResolution, CollectionError> {
        self.finish(Some(snapshot), manifest, funding, assets)
    }

    fn finish(
        &mut self,
        snapshot: Option<&Hash>,
        manifest: &Hash,
        funding: &funding::Opening,
        assets: &payout::Opening,
    ) -> Result<RetainedResolution, CollectionError> {
        let manifest = self.captures.read_resolution_manifest(self.journal, manifest).map_err(CollectionError::Evidence)?;
        let snapshot = manifest.select_snapshot(snapshot).map_err(CollectionError::Evidence)?;
        let (id, transcript) = self.history.retained_transcript(&snapshot).map_err(CollectionError::History)?;
        let (selection, _) = self.history.pinned_selection(id).ok_or(CollectionError::ProducerSelectionRequired)?;
        let pending = self.history.prepare_append(id, &transcript).map_err(CollectionError::History)?;
        let retained = CaptureArchive::check_pending_resolution(self.rpc_archive, self.journal, &pending,
            selection.source_id, &manifest, funding, assets).map_err(CollectionError::Evidence)?;
        commit_resolution(pending, retained)
    }

    pub(super) fn stage<S: ObservationSource>(
        &mut self,
        source: &mut S,
        plan: CollectionPlan,
        funding: &funding::Opening,
        assets: &payout::Opening,
    ) -> Result<(PendingAppend<'_>, RetainedResolution), CollectionError> {
        if plan.first_request_id == 0 || plan.first_request_id.checked_add(VIEW_REQUEST_IDS + MAX_ACCOUNT_READS).is_none()
            || plan.expected_tip.height == 0 || plan.expected_tip.hash == [0; 32]
            || (plan.short.is_none() && plan.long.is_none())
        {
            return Err(CollectionError::Plan);
        }
        let (selection, producers) = self.history.pinned_selection(plan.first_request_id)
            .ok_or(CollectionError::ProducerSelectionRequired)?;
        let pending = view::begin_pinned_read(source, selection, producers).map_err(CollectionError::View)?;
        if pending.tip != plan.expected_tip {
            return Err(CollectionError::UnexpectedTip(pending.tip));
        }

        // The view keeps its established three request IDs even when the final read is deferred.
        let mut next_id = plan.first_request_id + VIEW_REQUEST_IDS;
        let mut matched = Vec::new();
        let mut read = |hash: Hash| -> Result<Hash, CollectionError> {
            if let Some(&(_, digest)) = matched.iter().find(|(block, _)| *block == hash) {
                return Ok(digest);
            }
            let request = account_rpc::Selection { source_id: selection.source_id, request_id: next_id, block_hash: hash };
            next_id += 1;
            let capture = account_rpc::fetch(source, request).map_err(|error| CollectionError::Account { hash, error })?
                .ok_or(CollectionError::MissingBlock(hash))?;
            let digest = capture.receipt.digest();
            matched.push((hash, digest));
            Ok(digest)
        };
        let short = plan.short.map(|blocks| read_leg(blocks, &mut read)).transpose()?;
        let long = plan.long.map(|blocks| read_leg(blocks, &mut read)).transpose()?;
        let (view, transcript) = view::finish_pinned_read(source, pending, producers).map_err(CollectionError::View)?;

        let evidence = ResolutionRpcEvidence { short, long };
        let prepared = CaptureArchive::prepare_resolution(self.rpc_archive, self.journal, &view,
            selection.source_id, funding, assets, evidence).map_err(CollectionError::Evidence)?;
        let pending = self.history.prepare_append(plan.first_request_id, &transcript).map_err(CollectionError::History)?;
        let retained = self.captures.retain_collected_resolution(pending.checkpoint(), prepared)
            .map_err(CollectionError::Evidence)?;
        Ok((pending, retained))
    }
}
