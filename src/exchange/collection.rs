//! Collect account evidence between the two reads of a selected momentum frontier.

#![allow(
    clippy::result_large_err,
    clippy::too_many_arguments,
    reason = "Phase 1 code, frozen: the change would alter its public API"
)]

use sha2::{Digest, Sha256};
use std::io::ErrorKind;

use crate::{
    Hash, RecoveryJournal, ReviewJournal, account_rpc,
    archive::ExchangeArchive,
    funding, payout,
    scan::ObservationSource,
    view::{self, MomentumId, Transcript},
    view_history::{
        self, AppendCandidate, Checkpoint, HistoryRecovery, PendingAppend, RecoveredHistory,
        RecoveryTarget, ReviewHistory, ViewHistory,
    },
};

use super::{
    CaptureArchive, CaptureError, ReclaimReceipts, ResolutionRpcEvidence, ResolutionRpcLegEvidence,
    RetainedResolution, RpcLegEvidence,
    capture::{PendingResolutionManifest, ResolutionManifest, collection_attempt::AttemptError},
};

mod account_progress;
pub use account_progress::AccountReadProgress;

const VIEW_REQUEST_IDS: u64 = 3;
const MAX_ACCOUNT_READS: u64 = 14;
const LEG_READS: usize = 7;

pub(super) type PlannedReads = [Option<(Hash, u64)>; LEG_READS];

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

impl CollectionPlan {
    fn validate(&self) -> Result<(), CollectionError> {
        if self.first_request_id == 0
            || self
                .first_request_id
                .checked_add(VIEW_REQUEST_IDS + MAX_ACCOUNT_READS)
                .is_none()
            || self.expected_tip.height == 0
            || self.expected_tip.hash == [0; 32]
            || (self.short.is_none() && self.long.is_none())
        {
            return Err(CollectionError::Plan);
        }
        Ok(())
    }

    fn attempt_binding(
        &self,
        id: Hash,
        journal: &RecoveryJournal<'_>,
        history: &ViewHistory,
    ) -> Result<Hash, CollectionError> {
        self.validate()?;
        let (_, producers) = history
            .pinned_selection(self.first_request_id)
            .ok_or(CollectionError::ProducerSelectionRequired)?;
        let mut digest = Sha256::new();
        digest.update(b"Zenon/PTLC/NoM/collection-attempt/v1\0");
        digest.update(id);
        digest.update(journal.terms.binding);
        digest.update(producers.digest());
        digest.update(self.first_request_id.to_be_bytes());
        digest.update(self.expected_tip.height.to_be_bytes());
        digest.update(self.expected_tip.hash);
        fn block(digest: &mut Sha256, selected: Option<Hash>) {
            match selected {
                Some(value) => {
                    digest.update([1]);
                    digest.update(value);
                }
                None => digest.update([0]),
            }
        }
        for leg in [&self.short, &self.long] {
            if let Some(leg) = leg {
                block(&mut digest, Some(leg.create));
                block(&mut digest, leg.create_receive);
                block(&mut digest, leg.unlock_receive);
                block(&mut digest, leg.recipient_receive);
                block(
                    &mut digest,
                    leg.reclaim.as_ref().map(|reclaim| reclaim.send),
                );
                if let Some(reclaim) = &leg.reclaim {
                    block(&mut digest, reclaim.contract_receive);
                    block(&mut digest, reclaim.funder_receive);
                }
            } else {
                block(&mut digest, None);
            }
        }
        Ok(digest.finalize().into())
    }

    pub(super) fn planned_reads(&self) -> [PlannedReads; 2] {
        let mut seen = Vec::new();
        let mut next_id = self.first_request_id + VIEW_REQUEST_IDS;
        [&self.short, &self.long].map(|leg| {
            let Some(leg) = leg else {
                return [None; LEG_READS];
            };
            let reclaim = leg.reclaim.as_ref();
            [
                Some(leg.create),
                leg.create_receive,
                leg.unlock_receive,
                leg.recipient_receive,
                reclaim.map(|reclaim| reclaim.send),
                reclaim.and_then(|reclaim| reclaim.contract_receive),
                reclaim.and_then(|reclaim| reclaim.funder_receive),
            ]
            .map(|hash| {
                hash.map(|hash| {
                    if let Some(&read) = seen.iter().find(|(selected, _)| *selected == hash) {
                        return read;
                    }
                    let read = (hash, next_id);
                    next_id += 1;
                    seen.push(read);
                    read
                })
            })
        })
    }
}

#[derive(Debug)]
pub enum CollectionError {
    Plan,
    ProducerSelectionRequired,
    UnexpectedTip(MomentumId),
    View(view::Error),
    MissingBlock(Hash),
    Account {
        hash: Hash,
        error: account_rpc::Error,
    },
    Evidence(CaptureError),
    Attempt(AttemptError),
    AttemptReference(AttemptError),
    History(view_history::Error),
    HistoryAfterManifest {
        checkpoint: Checkpoint,
        manifest: Hash,
        error: view_history::Error,
    },
}

pub struct Collection<'a, 'terms> {
    pub journal: &'a RecoveryJournal<'terms>,
    pub history: &'a mut ViewHistory,
    pub rpc_archive: &'a ExchangeArchive,
    pub captures: &'a CaptureArchive,
}

/// A verified local recovery action at the currently opened history head.
#[derive(Debug)]
pub struct RecoveryPreview {
    pub retained: RetainedResolution,
    pub current_head: Option<Hash>,
    pub already_recorded: bool,
}

struct VerifiedRecovery {
    preview: RecoveryPreview,
    first_request_id: u64,
    transcript: Transcript,
}

fn read_leg(
    planned: PlannedReads,
    read: &mut impl FnMut((Hash, u64)) -> Result<Hash, CollectionError>,
) -> Result<Option<ResolutionRpcLegEvidence>, CollectionError> {
    let [
        create,
        create_receive,
        unlock_receive,
        recipient_receive,
        reclaim_send,
        contract_receive,
        funder_receive,
    ] = planned;
    let Some(create) = create else {
        return Ok(None);
    };
    let unlock = RpcLegEvidence {
        create: read(create)?,
        create_receive: create_receive.map(&mut *read).transpose()?,
        unlock_receive: unlock_receive.map(&mut *read).transpose()?,
        recipient_receive: recipient_receive.map(&mut *read).transpose()?,
    };
    let reclaim = reclaim_send
        .map(|send| -> Result<ReclaimReceipts, CollectionError> {
            Ok(ReclaimReceipts {
                send: read(send)?,
                contract_receive: contract_receive.map(&mut *read).transpose()?,
                funder_receive: funder_receive.map(&mut *read).transpose()?,
            })
        })
        .transpose()?;
    Ok(Some(ResolutionRpcLegEvidence { unlock, reclaim }))
}

fn commit_resolution(
    pending: PendingAppend<'_>,
    retained: RetainedResolution,
) -> Result<RetainedResolution, CollectionError> {
    if pending.checkpoint() != retained.checkpoint {
        return Err(CollectionError::History(
            view_history::Error::InvalidHistory,
        ));
    }
    pending
        .commit()
        .map_err(|error| CollectionError::HistoryAfterManifest {
            checkpoint: retained.checkpoint,
            manifest: retained.digest,
            error,
        })?;
    Ok(retained)
}

impl CaptureArchive {
    /// Find a retained manifest for the exact caller-selected collection attempt.
    /// An unsealed record has no verified recovery reference.
    pub fn preview_attempt(
        &self,
        rpc_archive: &ExchangeArchive,
        journal: &ReviewJournal<'_>,
        history: &ReviewHistory,
        id: Hash,
        plan: &CollectionPlan,
        funding: &funding::Opening,
        assets: &payout::Opening,
    ) -> Result<Option<RecoveryPreview>, CollectionError> {
        self.verify_attempt(
            rpc_archive,
            journal.journal(),
            history.history(),
            id,
            plan,
            funding,
            assets,
        )
        .map(|verified| verified.map(|verified| verified.preview))
    }

    /// Verify the retained prefix of account reads without modifying the attempt.
    pub fn attempt_account_progress(
        &self,
        rpc_archive: &ExchangeArchive,
        journal: &ReviewJournal<'_>,
        history: &ReviewHistory,
        id: Hash,
        plan: &CollectionPlan,
    ) -> Result<Option<AccountReadProgress>, CollectionError> {
        let binding = plan.attempt_binding(id, journal.journal(), history.history())?;
        self.read_collection_attempt(id, binding)
            .map_err(CollectionError::Attempt)?;
        account_progress::read(
            &self.directory,
            rpc_archive,
            id,
            binding,
            plan,
            history.history().source_id(),
        )
    }

    /// Copy a torn history and the verified pending snapshot for one sealed collection attempt.
    pub fn recover_attempt_history(
        &self,
        rpc_archive: &ExchangeArchive,
        journal: &ReviewJournal<'_>,
        source: &HistoryRecovery,
        id: Hash,
        plan: &CollectionPlan,
        funding: &funding::Opening,
        assets: &payout::Opening,
        target: RecoveryTarget<'_>,
    ) -> Result<RecoveredHistory, CollectionError> {
        source
            .check_target(&target)
            .map_err(CollectionError::History)?;
        let verified = self
            .verify_attempt(
                rpc_archive,
                journal.journal(),
                source.history(),
                id,
                plan,
                funding,
                assets,
            )?
            .ok_or(CollectionError::Attempt(AttemptError::Incomplete))?;
        if verified.preview.already_recorded {
            return Err(CollectionError::History(view_history::Error::RecoveryTail));
        }
        source
            .recover_attempt_copy(target, verified.preview.retained.checkpoint)
            .map_err(CollectionError::History)
    }

    fn verify_attempt(
        &self,
        rpc_archive: &ExchangeArchive,
        journal: &RecoveryJournal<'_>,
        history: &ViewHistory,
        id: Hash,
        plan: &CollectionPlan,
        funding: &funding::Opening,
        assets: &payout::Opening,
    ) -> Result<Option<VerifiedRecovery>, CollectionError> {
        let binding = plan.attempt_binding(id, journal, history)?;
        let Some(reference) = self
            .read_collection_attempt(id, binding)
            .map_err(CollectionError::Attempt)?
        else {
            return Ok(None);
        };
        let manifest = match self.read_resolution_manifest(journal, &reference.manifest) {
            Ok(manifest) => manifest,
            Err(CaptureError::Storage(error)) if error.kind() == ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(error) => return Err(CollectionError::Evidence(error)),
        };
        let verified = self.verify_manifest(
            rpc_archive,
            journal,
            history,
            &manifest,
            Some(&reference.snapshot),
            funding,
            assets,
            Some(plan),
        )?;
        if verified.preview.retained.checkpoint.digest != reference.checkpoint
            || verified.preview.retained.checkpoint.tip != plan.expected_tip
            || verified.first_request_id != plan.first_request_id
        {
            return Err(CollectionError::Attempt(AttemptError::InvalidRecord));
        }
        Ok(Some(verified))
    }

    /// Check the selected recovery against a shared read-only journal and history.
    pub fn preview_collection(
        &self,
        rpc_archive: &ExchangeArchive,
        journal: &ReviewJournal<'_>,
        history: &ReviewHistory,
        manifest: &Hash,
        snapshot: Option<&Hash>,
        funding: &funding::Opening,
        assets: &payout::Opening,
    ) -> Result<RecoveryPreview, CollectionError> {
        self.verify_collection(
            rpc_archive,
            journal.journal(),
            history.history(),
            manifest,
            snapshot,
            funding,
            assets,
            None,
        )
        .map(|verified| verified.preview)
    }

    fn verify_collection(
        &self,
        rpc_archive: &ExchangeArchive,
        journal: &RecoveryJournal<'_>,
        history: &ViewHistory,
        manifest: &Hash,
        snapshot: Option<&Hash>,
        funding: &funding::Opening,
        assets: &payout::Opening,
        plan: Option<&CollectionPlan>,
    ) -> Result<VerifiedRecovery, CollectionError> {
        let manifest = self
            .read_resolution_manifest(journal, manifest)
            .map_err(CollectionError::Evidence)?;
        self.verify_manifest(
            rpc_archive,
            journal,
            history,
            &manifest,
            snapshot,
            funding,
            assets,
            plan,
        )
    }

    fn verify_manifest(
        &self,
        rpc_archive: &ExchangeArchive,
        journal: &RecoveryJournal<'_>,
        history: &ViewHistory,
        manifest: &ResolutionManifest,
        snapshot: Option<&Hash>,
        funding: &funding::Opening,
        assets: &payout::Opening,
        plan: Option<&CollectionPlan>,
    ) -> Result<VerifiedRecovery, CollectionError> {
        let snapshot = manifest
            .select_snapshot(snapshot)
            .map_err(CollectionError::Evidence)?;
        let (id, transcript) = history
            .retained_transcript(&snapshot)
            .map_err(CollectionError::History)?;
        let (selection, _) = history
            .pinned_selection(id)
            .ok_or(CollectionError::ProducerSelectionRequired)?;
        let current_head = history
            .latest()
            .map_err(CollectionError::History)?
            .map(|(checkpoint, _)| checkpoint.digest);
        let recorded = if plan.is_some() && Some(manifest.checkpoint()) != current_head {
            match history.checked_view(&manifest.checkpoint()) {
                Ok((checkpoint, view)) => Some(AppendCandidate {
                    checkpoint,
                    view,
                    already_recorded: true,
                }),
                Err(view_history::Error::MissingCheckpoint) => None,
                Err(error) => return Err(CollectionError::History(error)),
            }
        } else {
            None
        };
        let candidate = match recorded {
            Some(candidate) => candidate,
            None => history
                .preview_append(id, &transcript)
                .map_err(CollectionError::History)?,
        };
        let retained = Self::check_pending_resolution(
            rpc_archive,
            journal,
            &candidate,
            selection.source_id,
            manifest,
            funding,
            assets,
            plan,
        )
        .map_err(CollectionError::Evidence)?;
        let preview = RecoveryPreview {
            retained,
            current_head,
            already_recorded: candidate.already_recorded,
        };
        Ok(VerifiedRecovery {
            preview,
            first_request_id: id,
            transcript,
        })
    }
}

impl<'a, 'terms> Collection<'a, 'terms> {
    /// Keep the journal under a shared read-only lock while the history owner can append.
    pub fn with_read_only_journal(
        journal: &'a ReviewJournal<'terms>,
        history: &'a mut ViewHistory,
        rpc_archive: &'a ExchangeArchive,
        captures: &'a CaptureArchive,
    ) -> Self {
        Self {
            journal: journal.journal(),
            history,
            rpc_archive,
            captures,
        }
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

    /// Reserve an attempt before reading RPC and record the manifest reference before storing the manifest.
    pub fn observe_attempt<S: ObservationSource>(
        &mut self,
        source: &mut S,
        id: Hash,
        plan: CollectionPlan,
        funding: &funding::Opening,
        assets: &payout::Opening,
    ) -> Result<RetainedResolution, CollectionError> {
        let (pending, retained) = self.stage_attempt(source, id, plan, funding, assets, false)?;
        commit_resolution(pending, retained)
    }

    /// Record the matched RPC receipt prefix while collecting a named attempt.
    pub fn observe_attempt_tracking_accounts<S: ObservationSource>(
        &mut self,
        source: &mut S,
        id: Hash,
        plan: CollectionPlan,
        funding: &funding::Opening,
        assets: &payout::Opening,
    ) -> Result<RetainedResolution, CollectionError> {
        let (pending, retained) = self.stage_attempt(source, id, plan, funding, assets, true)?;
        commit_resolution(pending, retained)
    }

    pub(super) fn stage_attempt<S: ObservationSource>(
        &mut self,
        source: &mut S,
        id: Hash,
        plan: CollectionPlan,
        funding: &funding::Opening,
        assets: &payout::Opening,
        track_accounts: bool,
    ) -> Result<(PendingAppend<'_>, RetainedResolution), CollectionError> {
        let captures = self.captures;
        let (pending, manifest) =
            self.prepare_attempt(source, id, plan, funding, assets, track_accounts)?;
        let retained = manifest
            .retain(captures)
            .map_err(CollectionError::Evidence)?;
        Ok((pending, retained))
    }

    pub(super) fn prepare_attempt<S: ObservationSource>(
        &mut self,
        source: &mut S,
        id: Hash,
        plan: CollectionPlan,
        funding: &funding::Opening,
        assets: &payout::Opening,
        track_accounts: bool,
    ) -> Result<(PendingAppend<'_>, PendingResolutionManifest), CollectionError> {
        let binding = plan.attempt_binding(id, self.journal, self.history)?;
        let captures = self.captures;
        let writer = captures
            .begin_collection_attempt(id, binding)
            .map_err(CollectionError::Attempt)?;
        let mut accounts = track_accounts
            .then(|| account_progress::Writer::create(&captures.directory, id, binding))
            .transpose()
            .map_err(CollectionError::AttemptReference)?;
        let (pending, manifest) = self.prepare(source, plan, funding, assets, accounts.as_mut())?;
        writer
            .record(manifest.digest, manifest.checkpoint)
            .map_err(CollectionError::AttemptReference)?;
        Ok((pending, manifest))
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

    /// Complete a sealed attempt with the original selected plan and exclusive history ownership.
    /// Returns the retained resolution and whether its checkpoint was already recorded.
    pub fn finish_attempt(
        &mut self,
        id: Hash,
        plan: &CollectionPlan,
        funding: &funding::Opening,
        assets: &payout::Opening,
    ) -> Result<(RetainedResolution, bool), CollectionError> {
        let verified = self
            .captures
            .verify_attempt(
                self.rpc_archive,
                self.journal,
                self.history,
                id,
                plan,
                funding,
                assets,
            )?
            .ok_or(CollectionError::Attempt(AttemptError::Incomplete))?;
        let already_recorded = verified.preview.already_recorded;
        Ok((self.finish_verified(verified)?, already_recorded))
    }

    fn finish(
        &mut self,
        snapshot: Option<&Hash>,
        manifest: &Hash,
        funding: &funding::Opening,
        assets: &payout::Opening,
    ) -> Result<RetainedResolution, CollectionError> {
        let verified = self.captures.verify_collection(
            self.rpc_archive,
            self.journal,
            self.history,
            manifest,
            snapshot,
            funding,
            assets,
            None,
        )?;
        self.finish_verified(verified)
    }

    fn finish_verified(
        &mut self,
        verified: VerifiedRecovery,
    ) -> Result<RetainedResolution, CollectionError> {
        if verified.preview.already_recorded {
            return Ok(verified.preview.retained);
        }
        let pending = self
            .history
            .prepare_append(verified.first_request_id, &verified.transcript)
            .map_err(CollectionError::History)?;
        commit_resolution(pending, verified.preview.retained)
    }

    pub(super) fn stage<S: ObservationSource>(
        &mut self,
        source: &mut S,
        plan: CollectionPlan,
        funding: &funding::Opening,
        assets: &payout::Opening,
    ) -> Result<(PendingAppend<'_>, RetainedResolution), CollectionError> {
        let captures = self.captures;
        let (pending, manifest) = self.prepare(source, plan, funding, assets, None)?;
        let retained = manifest
            .retain(captures)
            .map_err(CollectionError::Evidence)?;
        Ok((pending, retained))
    }

    fn prepare<S: ObservationSource>(
        &mut self,
        source: &mut S,
        plan: CollectionPlan,
        funding: &funding::Opening,
        assets: &payout::Opening,
        mut accounts: Option<&mut account_progress::Writer<'_>>,
    ) -> Result<(PendingAppend<'_>, PendingResolutionManifest), CollectionError> {
        plan.validate()?;
        let (selection, producers) = self
            .history
            .pinned_selection(plan.first_request_id)
            .ok_or(CollectionError::ProducerSelectionRequired)?;
        let pending =
            view::begin_pinned_read(source, selection, producers).map_err(CollectionError::View)?;
        if pending.tip != plan.expected_tip {
            return Err(CollectionError::UnexpectedTip(pending.tip));
        }

        let [short, long] = plan.planned_reads();
        let mut matched = Vec::new();
        let mut read = |(hash, request_id)| -> Result<Hash, CollectionError> {
            if let Some(&(_, digest)) = matched.iter().find(|(block, _)| *block == hash) {
                return Ok(digest);
            }
            let request = account_rpc::Selection {
                source_id: selection.source_id,
                request_id,
                block_hash: hash,
            };
            let capture = account_rpc::fetch(source, request)
                .map_err(|error| CollectionError::Account { hash, error })?
                .ok_or(CollectionError::MissingBlock(hash))?;
            let digest = capture.receipt.digest();
            if let Some(writer) = accounts.as_mut() {
                writer
                    .record(&digest)
                    .map_err(CollectionError::AttemptReference)?;
            }
            matched.push((hash, digest));
            Ok(digest)
        };
        let short = read_leg(short, &mut read)?;
        let long = read_leg(long, &mut read)?;
        let (view, transcript) =
            view::finish_pinned_read(source, pending, producers).map_err(CollectionError::View)?;

        let evidence = ResolutionRpcEvidence { short, long };
        let prepared = CaptureArchive::prepare_resolution(
            self.rpc_archive,
            self.journal,
            &view,
            selection.source_id,
            funding,
            assets,
            evidence,
        )
        .map_err(CollectionError::Evidence)?;
        let pending = self
            .history
            .prepare_append(plan.first_request_id, &transcript)
            .map_err(CollectionError::History)?;
        let manifest = CaptureArchive::prepare_collected_manifest(pending.checkpoint(), prepared)
            .map_err(CollectionError::Evidence)?;
        Ok((pending, manifest))
    }
}
