//! Replay a combined claim and reclaim observation from exact retained RPC reads.

#![allow(
    clippy::too_many_arguments,
    reason = "Phase 1 code, frozen: the change would alter its public API"
)]

use sha2::{Digest, Sha256};

use crate::{
    Hash, JournalEvidence, RecoveryJournal, ReviewJournal, ShortEvidence, State, account_rpc,
    archive::{ExchangeArchive, FileFingerprint},
    exchange::{CollectionPlan, collection::PlannedReads, resolution},
    funding, payout, reclaim, scan,
    view::{Leg, View},
    view_history::{AppendCandidate, Checkpoint, ReviewHistory, ViewHistory},
};

use super::{
    CaptureArchive, CaptureError, Format, MAX_MANIFEST_BYTES, Manifest, NO_OBJECT, PER_LEG,
    RESOLUTION_PER_LEG, RESOLUTION_REFERENCES, RpcLegEvidence, StoredLeg, load_leg,
};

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
    pub capture_journal_checkpoint: Option<Hash>,
    pub observation: resolution::Observation,
}

pub(in crate::exchange) struct PreparedResolution {
    binding: Hash,
    journal_checkpoint: Hash,
    objects: [Hash; RESOLUTION_REFERENCES],
    observation: resolution::Observation,
}

pub(in crate::exchange) struct PendingResolutionManifest {
    pub(in crate::exchange) digest: Hash,
    pub(in crate::exchange) checkpoint: Checkpoint,
    journal_checkpoint: Hash,
    observation: resolution::Observation,
    raw: Vec<u8>,
}

impl PendingResolutionManifest {
    pub(in crate::exchange) fn retain(
        self,
        archive: &CaptureArchive,
    ) -> Result<RetainedResolution, CaptureError> {
        archive.retain_manifest_bytes(&self.digest, &self.raw)?;
        Ok(RetainedResolution {
            digest: self.digest,
            checkpoint: self.checkpoint,
            capture_journal_checkpoint: Some(self.journal_checkpoint),
            observation: self.observation,
        })
    }
}

pub(in crate::exchange) struct ResolutionManifest {
    digest: Hash,
    bytes: usize,
    record: Manifest<RESOLUTION_REFERENCES>,
}

impl ResolutionManifest {
    pub(in crate::exchange) fn checkpoint(&self) -> Hash {
        self.record.checkpoint
    }

    pub(in crate::exchange) fn select_snapshot(
        &self,
        supplied: Option<&Hash>,
    ) -> Result<Hash, CaptureError> {
        match supplied {
            Some(snapshot) => {
                self.check_snapshot(snapshot)?;
                Ok(*snapshot)
            }
            None => self.record.snapshot.ok_or(CaptureError::SnapshotSelection),
        }
    }

    fn check_snapshot(&self, snapshot: &Hash) -> Result<(), CaptureError> {
        if self
            .record
            .snapshot
            .is_some_and(|selected| selected != *snapshot)
        {
            return Err(CaptureError::SnapshotSelection);
        }
        Ok(())
    }

    fn check_journal_checkpoint(&self, checkpoint: &Hash) -> Result<(), CaptureError> {
        if self
            .record
            .journal_checkpoint
            .is_some_and(|recorded| recorded != *checkpoint)
        {
            return Err(CaptureError::JournalSelection);
        }
        Ok(())
    }
}

fn candidate_pin(state: &State, leg: Leg) -> Hash {
    let mut digest = Sha256::new();
    digest.update(b"Zenon/PTLC/NoM/retained-candidate/v1\0");
    match leg {
        Leg::Short => {
            let Some((receipt, original)) = &state.short else {
                return NO_OBJECT;
            };
            digest.update(receipt);
            match original {
                ShortEvidence::Original(original) => {
                    digest.update([1]);
                    digest.update(original.original_digest);
                    digest.update(original.block_hash);
                }
                ShortEvidence::Rpc {
                    capture_digest,
                    block_hash,
                    ..
                } => {
                    digest.update([2]);
                    digest.update(capture_digest);
                    digest.update(block_hash);
                }
            }
        }
        Leg::Long => {
            let Some(original) = &state.long else {
                return NO_OBJECT;
            };
            digest.update([3]);
            digest.update(original.original_digest);
            digest.update(original.block_hash);
        }
    }
    digest.finalize().into()
}

fn references(
    evidence: Option<ResolutionRpcLegEvidence>,
    state: &State,
    leg: Leg,
) -> Result<[Hash; RESOLUTION_PER_LEG], CaptureError> {
    let mut references = [NO_OBJECT; RESOLUTION_PER_LEG];
    let Some(evidence) = evidence else {
        return Ok(references);
    };
    let payout = evidence.unlock;
    let refund = evidence.reclaim.map(|reclaim| {
        [
            Some(reclaim.send),
            reclaim.contract_receive,
            reclaim.funder_receive,
        ]
    });
    let selected = [
        Some(payout.create),
        payout.create_receive,
        payout.unlock_receive,
        payout.recipient_receive,
    ];
    let hashes = selected.into_iter().chain(refund.unwrap_or_default());
    for (slot, supplied) in references.iter_mut().zip(hashes) {
        if let Some(supplied) = supplied {
            if supplied == NO_OBJECT {
                return Err(CaptureError::Manifest);
            }
            *slot = supplied;
        }
    }
    references[RESOLUTION_PER_LEG - 1] = candidate_pin(state, leg);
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
    short: Option<StoredResolutionLeg>,
    long: Option<StoredResolutionLeg>,
}

impl StoredResolutionLeg {
    fn borrow(&self) -> resolution::Evidence<'_> {
        let reclaim = self.reclaim.as_ref().map(|stored| {
            let send = reclaim::Send {
                block_json: &stored.send.body,
                capture_digest: stored.send.receipt.capture_digest,
                block_hash: stored.send.receipt.block_hash,
            };
            reclaim::Attempt {
                send: Some(send),
                contract_receive: stored.contract_receive.as_deref(),
                funder_receive: stored.funder_receive.as_deref(),
            }
        });
        resolution::Evidence {
            unlock: self.unlock.borrow(),
            reclaim,
        }
    }
}

fn load_resolution_leg(
    archive: &ExchangeArchive,
    source_id: Hash,
    state: &State,
    leg: Leg,
    references: &[Hash],
    planned: Option<&PlannedReads>,
) -> Result<Option<StoredResolutionLeg>, CaptureError> {
    let (unlock, reclaim) = references.split_at(PER_LEG);
    let [
        reclaim_send,
        contract_receive,
        funder_receive,
        selected_candidate,
    ] = reclaim
    else {
        return Err(CaptureError::Manifest);
    };
    if planned.is_some_and(|reads| {
        reads
            .iter()
            .zip(references)
            .any(|(read, digest)| read.is_some() != (*digest != NO_OBJECT))
    }) {
        return Err(CaptureError::CollectionSelection);
    }
    if unlock[0] == NO_OBJECT {
        return Ok(None);
    }
    if *selected_candidate != candidate_pin(state, leg) {
        return Err(CaptureError::CandidateSelection);
    }
    let read = |index: usize, digest: &Hash| {
        let capture =
            account_rpc::load(archive, source_id, digest).map_err(CaptureError::AccountRead)?;
        if let Some((hash, request_id)) = planned.and_then(|reads| reads[index]) {
            let request = scan::account_by_hash_request(request_id, hash);
            if capture.receipt.block_hash != hash
                || capture.receipt.request_digest != <Hash>::from(Sha256::digest(request))
            {
                return Err(CaptureError::CollectionSelection);
            }
        }
        Ok(capture)
    };
    let reclaim = if *reclaim_send == NO_OBJECT {
        if *contract_receive != NO_OBJECT || *funder_receive != NO_OBJECT {
            return Err(CaptureError::Manifest);
        }
        None
    } else {
        let optional = |index, digest: &Hash| {
            (*digest != NO_OBJECT)
                .then(|| read(index, digest).map(|capture| capture.body))
                .transpose()
        };
        let send = read(PER_LEG, reclaim_send)?;
        Some(StoredReclaim {
            send,
            contract_receive: optional(PER_LEG + 1, contract_receive)?,
            funder_receive: optional(PER_LEG + 2, funder_receive)?,
        })
    };
    let unlock = load_leg(unlock, &|index, digest| {
        read(index, digest).map(|capture| capture.body)
    })?
    .ok_or(CaptureError::Manifest)?;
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
        let (checkpoint, view) = history
            .checked_view(selected)
            .map_err(CaptureError::History)?;
        let prepared = Self::prepare_resolution(
            rpc_archive,
            journal,
            &view,
            history.source_id(),
            funding,
            assets,
            evidence,
        )?;
        Self::prepare_resolution_manifest(checkpoint, prepared, None)?.retain(self)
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
        let journal_checkpoint = journal.checkpoint().map_err(CaptureError::Journal)?;
        if evidence.short.is_none() && evidence.long.is_none() {
            return Err(CaptureError::Manifest);
        }
        let short = references(evidence.short, &journal.state, Leg::Short)?;
        let long = references(evidence.long, &journal.state, Leg::Long)?;
        let mut objects = [NO_OBJECT; RESOLUTION_REFERENCES];
        objects[..RESOLUTION_PER_LEG].copy_from_slice(&short);
        objects[RESOLUTION_PER_LEG..].copy_from_slice(&long);
        let short = load_resolution_leg(
            rpc_archive,
            source_id,
            &journal.state,
            Leg::Short,
            &short,
            None,
        )?;
        let long = load_resolution_leg(
            rpc_archive,
            source_id,
            &journal.state,
            Leg::Long,
            &long,
            None,
        )?;
        let observation = resolution::observe(
            journal,
            view,
            funding,
            assets,
            short.as_ref().map(StoredResolutionLeg::borrow),
            long.as_ref().map(StoredResolutionLeg::borrow),
        )
        .map_err(CaptureError::Resolution)?;
        journal.status().map_err(CaptureError::Journal)?;
        Ok(PreparedResolution {
            binding: journal.terms.binding,
            journal_checkpoint,
            objects,
            observation,
        })
    }

    pub(in crate::exchange) fn prepare_collected_manifest(
        checkpoint: Checkpoint,
        prepared: PreparedResolution,
    ) -> Result<PendingResolutionManifest, CaptureError> {
        Self::prepare_resolution_manifest(checkpoint, prepared, Some(checkpoint.snapshot))
    }

    fn prepare_resolution_manifest(
        checkpoint: Checkpoint,
        prepared: PreparedResolution,
        snapshot: Option<Hash>,
    ) -> Result<PendingResolutionManifest, CaptureError> {
        if checkpoint.tip != prepared.observation.tip {
            return Err(CaptureError::Manifest);
        }
        let PreparedResolution {
            binding,
            journal_checkpoint,
            objects,
            observation,
        } = prepared;
        let format = if snapshot.is_some() {
            Format::CollectedResolutionV2
        } else {
            Format::ResolutionRpcReceiptsV2
        };
        let raw = Manifest {
            format,
            binding,
            checkpoint: checkpoint.digest,
            snapshot,
            journal_checkpoint: Some(journal_checkpoint),
            objects,
        }
        .encode()?;
        let digest = Sha256::digest(&raw).into();
        Ok(PendingResolutionManifest {
            digest,
            checkpoint,
            journal_checkpoint,
            observation,
            raw,
        })
    }

    pub(in crate::exchange) fn check_pending_resolution(
        rpc_archive: &ExchangeArchive,
        journal: &RecoveryJournal<'_>,
        candidate: &AppendCandidate,
        source_id: Hash,
        manifest: &ResolutionManifest,
        funding: &funding::Opening,
        assets: &payout::Opening,
        plan: Option<&CollectionPlan>,
    ) -> Result<RetainedResolution, CaptureError> {
        if plan.is_some() && !manifest.record.format.has_snapshot() {
            return Err(CaptureError::CollectionSelection);
        }
        let checkpoint = candidate.checkpoint;
        if manifest.record.checkpoint != checkpoint.digest {
            return Err(CaptureError::History(
                crate::view_history::Error::MissingCheckpoint,
            ));
        }
        manifest.check_snapshot(&checkpoint.snapshot)?;
        let capture_journal_checkpoint = manifest.record.journal_checkpoint;
        let mut evidence = journal.evidence();
        let recorded_state = if let Some(recorded) = capture_journal_checkpoint {
            let current = journal.checkpoint().map_err(CaptureError::Journal)?;
            if !candidate.already_recorded {
                manifest.check_journal_checkpoint(&current)?;
            }
            if candidate.already_recorded && plan.is_some() && recorded != current {
                Some(
                    journal
                        .replay_at(&recorded)
                        .map_err(CaptureError::Journal)?,
                )
            } else {
                None
            }
        } else {
            None
        };
        if let Some(state) = &recorded_state {
            evidence.state = state;
        }
        let stored = Self::load_resolution(rpc_archive, evidence.state, source_id, manifest, plan)?;
        let observation = resolution::observe_in(
            evidence,
            &candidate.view,
            funding,
            assets,
            stored.short.as_ref().map(StoredResolutionLeg::borrow),
            stored.long.as_ref().map(StoredResolutionLeg::borrow),
        )
        .map_err(CaptureError::Resolution)?;
        Ok(RetainedResolution {
            digest: manifest.digest,
            checkpoint,
            capture_journal_checkpoint,
            observation,
        })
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
        let manifest = self.read_resolution_manifest(journal, digest)?;
        let stored = Self::load_resolution(
            rpc_archive,
            &journal.state,
            history.source_id(),
            &manifest,
            None,
        )?;
        let result = resolution::reconcile(
            journal,
            history,
            &manifest.record.checkpoint,
            funding,
            assets,
            stored.short.as_ref().map(StoredResolutionLeg::borrow),
            stored.long.as_ref().map(StoredResolutionLeg::borrow),
        )
        .map_err(CaptureError::ResolutionReplay)?;
        manifest.check_snapshot(&result.baseline.snapshot)?;
        Ok(result)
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
        let manifest = self.read_resolution_manifest(journal, digest)?;
        let stored = Self::load_resolution(
            rpc_archive,
            &journal.state,
            history.source_id(),
            &manifest,
            None,
        )?;
        let mut result = resolution::review::evaluate(
            journal,
            history,
            &manifest.record.checkpoint,
            policy,
            funding,
            assets,
            stored.short.as_ref().map(StoredResolutionLeg::borrow),
            stored.long.as_ref().map(StoredResolutionLeg::borrow),
        )
        .map_err(CaptureError::ResolutionReview)?;
        manifest.check_snapshot(&result.reconciliation.baseline.snapshot)?;
        result.capture_journal_checkpoint = manifest.record.journal_checkpoint;
        Ok(result)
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
        self.review_resolution(
            rpc_archive,
            journal.journal(),
            history.history(),
            digest,
            policy,
            funding,
            assets,
        )
    }

    /// Include a separately retained short rejection in the read-only head review.
    pub fn review_read_only_with_rejection(
        &self,
        rpc_archive: &ExchangeArchive,
        journal: &ReviewJournal<'_>,
        history: &ReviewHistory,
        digest: &Hash,
        rejection: &Hash,
        policy: resolution::review::Policy,
        funding: &funding::Opening,
        assets: &payout::Opening,
    ) -> Result<resolution::review::Review, CaptureError> {
        let mut review = self.review_read_only(
            rpc_archive,
            journal,
            history,
            digest,
            policy,
            funding,
            assets,
        )?;
        let head = review.reconciliation.head.digest;
        let retained = self.replay_earlier_rejection(
            rpc_archive,
            journal,
            history.history(),
            rejection,
            &head,
            funding,
            assets,
        )?;
        let (_, view) = history.checked_view(&head).map_err(CaptureError::History)?;
        review
            .apply_retained_rejection(&retained, &view)
            .map_err(CaptureError::ResolutionReview)?;
        Ok(review)
    }

    fn replay_earlier_rejection(
        &self,
        rpc_archive: &ExchangeArchive,
        journal: &ReviewJournal<'_>,
        history: &ViewHistory,
        digest: &Hash,
        later: &Hash,
        funding: &funding::Opening,
        assets: &payout::Opening,
    ) -> Result<RetainedResolution, CaptureError> {
        let live = journal.journal();
        let manifest = self.read_resolution_manifest(live, digest)?;
        let selected_journal =
            manifest
                .record
                .journal_checkpoint
                .ok_or(CaptureError::ResolutionReview(
                    resolution::review::Error::RetainedShortRejection,
                ))?;
        let (checkpoint, view) = history
            .checked_earlier_view(&manifest.record.checkpoint, later)
            .map_err(CaptureError::History)?;
        let state = journal
            .replay_at(&selected_journal)
            .map_err(CaptureError::Journal)?;
        let evidence = JournalEvidence {
            state: &state,
            ..live.evidence()
        };
        Self::replay_checked_resolution(
            rpc_archive,
            history.source_id(),
            manifest,
            checkpoint,
            &view,
            evidence,
            funding,
            assets,
        )
    }

    /// Replay a verified long Unlock outcome retained at the exact selected handoff's journal tail.
    /// Project its headers into two later views without interpreting placement as execution.
    pub fn replay_earlier_handoff_outcome(
        &self,
        rpc_archive: &ExchangeArchive,
        journal: &ReviewJournal<'_>,
        history: &ReviewHistory,
        digest: &Hash,
        previous: &Hash,
        current: &Hash,
        funding: &funding::Opening,
        assets: &payout::Opening,
    ) -> Result<resolution::review::RetainedHandoffOutcome, CaptureError> {
        use resolution::review::{Error, retained_handoff_outcome};

        let history = history.history();
        let live = journal.journal();
        let manifest = self.read_resolution_manifest(live, digest)?;
        if journal
            .selected_handoff()
            .map_err(CaptureError::Journal)?
            .is_none()
            || manifest.record.journal_checkpoint
                != Some(journal.checkpoint().map_err(CaptureError::Journal)?)
        {
            return Err(CaptureError::ResolutionReview(
                Error::RetainedHandoffOutcome,
            ));
        }
        let pair = history
            .checked_pair(previous)
            .map_err(CaptureError::History)?
            .ok_or(CaptureError::ResolutionReview(Error::EmptyHistory))?;
        if pair.head.digest != *current {
            return Err(CaptureError::ResolutionReview(Error::HeadMismatch {
                recorded: pair.head.digest,
            }));
        }
        let after = pair
            .after
            .as_ref()
            .ok_or(CaptureError::CheckpointSelection)?;
        let (checkpoint, view) = history
            .checked_earlier_view(&manifest.record.checkpoint, previous)
            .map_err(CaptureError::History)?;
        let source = Self::replay_checked_resolution(
            rpc_archive,
            history.source_id(),
            manifest,
            checkpoint,
            &view,
            live.evidence(),
            funding,
            assets,
        )?;
        let send = crate::view::retained_header(live, Leg::Long)
            .map_err(|error| CaptureError::History(crate::view_history::Error::View(error)))?;
        journal.checkpoint().map_err(CaptureError::Journal)?;
        retained_handoff_outcome(source, send, &pair.before, after)
            .map_err(CaptureError::ResolutionReview)
    }

    fn replay_checked_resolution(
        rpc_archive: &ExchangeArchive,
        source_id: Hash,
        manifest: ResolutionManifest,
        checkpoint: Checkpoint,
        view: &View,
        journal: JournalEvidence<'_>,
        funding: &funding::Opening,
        assets: &payout::Opening,
    ) -> Result<RetainedResolution, CaptureError> {
        manifest.check_snapshot(&checkpoint.snapshot)?;
        let stored = Self::load_resolution(rpc_archive, journal.state, source_id, &manifest, None)?;
        let observation = resolution::observe_in(
            journal,
            view,
            funding,
            assets,
            stored.short.as_ref().map(StoredResolutionLeg::borrow),
            stored.long.as_ref().map(StoredResolutionLeg::borrow),
        )
        .map_err(CaptureError::Resolution)?;
        Ok(RetainedResolution {
            digest: manifest.digest,
            checkpoint,
            capture_journal_checkpoint: manifest.record.journal_checkpoint,
            observation,
        })
    }

    /// Identify a checked resolution manifest and the RPC receipts it references.
    pub fn resolution_files(
        &self,
        journal: &ReviewJournal<'_>,
        digest: &Hash,
    ) -> Result<(FileFingerprint, Vec<Hash>), CaptureError> {
        let manifest = self.read_resolution_manifest(journal.journal(), digest)?;
        let receipts = manifest
            .record
            .objects
            .as_chunks::<RESOLUTION_PER_LEG>()
            .0
            .iter()
            .flat_map(|leg| &leg[..RESOLUTION_PER_LEG - 1])
            .copied()
            .filter(|digest| *digest != NO_OBJECT)
            .collect();
        Ok((
            FileFingerprint {
                sha256: manifest.digest,
                bytes: manifest.bytes,
            },
            receipts,
        ))
    }

    /// Compare two captures at their own checkpoints in one producer-pinned history.
    /// Use the earlier capture's recorded journal checkpoint when available.
    pub fn compare_resolution_captures(
        &self,
        rpc_archive: &ExchangeArchive,
        journal: &ReviewJournal<'_>,
        history: &ReviewHistory,
        selection: resolution::review::CaptureSelection,
        funding: &funding::Opening,
        assets: &payout::Opening,
    ) -> Result<resolution::review::CaptureComparison, CaptureError> {
        self.compare_resolution_captures_with_options(
            rpc_archive,
            journal,
            history,
            selection,
            resolution::review::CaptureReviewOptions::default(),
            funding,
            assets,
        )
    }

    /// Reevaluate the earlier capture under a caller-selected prefix of the held journal.
    /// A manifest's recorded journal checkpoint must agree with the supplied prefix.
    pub fn compare_resolution_captures_at(
        &self,
        rpc_archive: &ExchangeArchive,
        journal: &ReviewJournal<'_>,
        history: &ReviewHistory,
        selection: resolution::review::CaptureSelection,
        previous_journal_checkpoint: &Hash,
        funding: &funding::Opening,
        assets: &payout::Opening,
    ) -> Result<resolution::review::CaptureComparison, CaptureError> {
        let options = resolution::review::CaptureReviewOptions {
            previous_journal_checkpoint: Some(*previous_journal_checkpoint),
            include_short_admission: false,
        };
        self.compare_resolution_captures_with_options(
            rpc_archive,
            journal,
            history,
            selection,
            options,
            funding,
            assets,
        )
    }

    /// Compare captures and any requested custody observations under both read locks.
    pub fn compare_resolution_captures_with_options(
        &self,
        rpc_archive: &ExchangeArchive,
        journal: &ReviewJournal<'_>,
        history: &ReviewHistory,
        selection: resolution::review::CaptureSelection,
        options: resolution::review::CaptureReviewOptions,
        funding: &funding::Opening,
        assets: &payout::Opening,
    ) -> Result<resolution::review::CaptureComparison, CaptureError> {
        self.compare_resolution_captures_with_timing(
            rpc_archive,
            journal,
            history,
            selection,
            options,
            None,
            funding,
            assets,
        )
    }

    /// Compare both capture windows using a shared timing policy when supplied.
    pub fn compare_resolution_captures_with_timing(
        &self,
        rpc_archive: &ExchangeArchive,
        journal: &ReviewJournal<'_>,
        history: &ReviewHistory,
        selection: resolution::review::CaptureSelection,
        options: resolution::review::CaptureReviewOptions,
        timing: Option<resolution::review::CaptureTimingPolicy>,
        funding: &funding::Opening,
        assets: &payout::Opening,
    ) -> Result<resolution::review::CaptureComparison, CaptureError> {
        self.compare_resolution_captures_with_timing_review(
            rpc_archive,
            journal,
            history,
            selection,
            options,
            timing.map(|policy| resolution::review::CaptureTimingReview {
                policy,
                retained_short_rejection: None,
            }),
            funding,
            assets,
        )
    }

    /// Recheck an explicitly selected earlier short rejection in both comparison views.
    pub fn compare_resolution_captures_with_timing_review(
        &self,
        rpc_archive: &ExchangeArchive,
        journal: &ReviewJournal<'_>,
        history: &ReviewHistory,
        selection: resolution::review::CaptureSelection,
        options: resolution::review::CaptureReviewOptions,
        timing: Option<resolution::review::CaptureTimingReview>,
        funding: &funding::Opening,
        assets: &payout::Opening,
    ) -> Result<resolution::review::CaptureComparison, CaptureError> {
        use resolution::review::{
            CaptureComparison, Error, capture_handoff_timing, compare_short_admission,
            prior_short_rejection, prior_transfer_placement, retained_short_rejection,
        };

        let history = history.history();
        let live_journal = journal.journal();
        let previous = self.read_resolution_manifest(live_journal, &selection.previous_manifest)?;
        let current = self.read_resolution_manifest(live_journal, &selection.current_manifest)?;
        let pair = history
            .checked_pair(&previous.record.checkpoint)
            .map_err(CaptureError::History)?
            .ok_or(CaptureError::ResolutionReview(Error::EmptyHistory))?;
        if pair.head.digest != selection.expected_head {
            return Err(CaptureError::ResolutionReview(Error::HeadMismatch {
                recorded: pair.head.digest,
            }));
        }
        let after = pair
            .after
            .as_ref()
            .ok_or(CaptureError::CheckpointSelection)?;
        if current.record.checkpoint != pair.head.digest {
            return Err(CaptureError::CheckpointSelection);
        }
        let view_error = |error| CaptureError::History(crate::view_history::Error::View(error));
        let branch = after
            .pinned_branch()
            .map_err(view_error)?
            .compare(&pair.before.pinned_branch().map_err(view_error)?)
            .map_err(view_error)?;
        let current_journal = live_journal.evidence();
        let current_checkpoint = journal.checkpoint().map_err(CaptureError::Journal)?;
        current.check_journal_checkpoint(&current_checkpoint)?;
        if let Some(requested) = options.previous_journal_checkpoint {
            previous.check_journal_checkpoint(&requested)?;
        }
        let previous_checkpoint = previous
            .record
            .journal_checkpoint
            .or(options.previous_journal_checkpoint)
            .unwrap_or(current_checkpoint);
        let earlier_state = if previous_checkpoint == current_checkpoint {
            None
        } else {
            Some(
                journal
                    .replay_at(&previous_checkpoint)
                    .map_err(CaptureError::Journal)?,
            )
        };
        let previous_journal = JournalEvidence {
            state: earlier_state.as_ref().unwrap_or(current_journal.state),
            ..current_journal
        };
        let replay = |manifest, checkpoint, view: &View, journal: JournalEvidence<'_>| {
            Self::replay_checked_resolution(
                rpc_archive,
                history.source_id(),
                manifest,
                checkpoint,
                view,
                journal,
                funding,
                assets,
            )
        };
        let previous = replay(previous, pair.previous, &pair.before, previous_journal)?;
        let current = replay(current, pair.head, after, current_journal)?;
        let short_admission = if options.include_short_admission {
            compare_short_admission(previous_journal, current_journal, &pair.before, after)
                .map_err(view_error)?
        } else {
            None
        };
        let previous_short_rejection = if timing.is_some() {
            prior_short_rejection(&previous.observation, &current.observation, after)
                .map_err(view_error)?
        } else {
            None
        };
        let retained_short_rejection = timing
            .and_then(|timing| timing.retained_short_rejection)
            .map(|digest| {
                let retained = self.replay_earlier_rejection(
                    rpc_archive,
                    journal,
                    history,
                    &digest,
                    &pair.previous.digest,
                    funding,
                    assets,
                )?;
                retained_short_rejection(&retained, &previous, &pair.before, &current, after)
                    .map_err(CaptureError::ResolutionReview)
            })
            .transpose()?;
        let handoff_timing = timing
            .map(|timing| {
                let earlier = retained_short_rejection.map(|retained| retained.previous);
                let later = previous_short_rejection
                    .filter(|prior| prior.applies_to_current_send())
                    .or_else(|| retained_short_rejection.map(|retained| retained.current));
                Ok((
                    capture_handoff_timing(
                        &pair.before,
                        &previous.observation,
                        funding,
                        timing.policy,
                        earlier,
                    )?,
                    capture_handoff_timing(
                        after,
                        &current.observation,
                        funding,
                        timing.policy,
                        later,
                    )?,
                ))
            })
            .transpose()
            .map_err(CaptureError::ResolutionReview)?;
        journal.checkpoint().map_err(CaptureError::Journal)?;
        Ok(CaptureComparison {
            branch,
            previous_journal_phase: previous_journal.state.status(),
            previous_short_in_current: prior_transfer_placement(previous.observation.short, after)
                .map_err(view_error)?,
            previous_long_in_current: prior_transfer_placement(previous.observation.long, after)
                .map_err(view_error)?,
            short_admission,
            handoff_timing,
            previous_short_rejection,
            retained_short_rejection,
            previous,
            current,
        })
    }

    pub(in crate::exchange) fn read_resolution_manifest(
        &self,
        journal: &RecoveryJournal<'_>,
        digest: &Hash,
    ) -> Result<ResolutionManifest, CaptureError> {
        journal.status().map_err(CaptureError::Journal)?;
        let raw = self.read_verified(digest, "nswap", MAX_MANIFEST_BYTES)?;
        let format = [
            Format::CollectedResolutionV2,
            Format::ResolutionRpcReceiptsV2,
            Format::CollectedResolution,
            Format::ResolutionRpcReceipts,
        ]
        .into_iter()
        .find(|format| raw.starts_with(format.magic()))
        .ok_or(CaptureError::Manifest)?;
        let record = Manifest::<RESOLUTION_REFERENCES>::decode(&raw, format)?;
        if record.binding != journal.terms.binding {
            return Err(CaptureError::Agreement);
        }
        journal
            .log
            .require_checkpoint(record.journal_checkpoint)
            .map_err(|_| CaptureError::JournalSelection)?;
        Ok(ResolutionManifest {
            digest: *digest,
            bytes: raw.len(),
            record,
        })
    }

    fn load_resolution(
        rpc_archive: &ExchangeArchive,
        state: &State,
        source_id: Hash,
        manifest: &ResolutionManifest,
        plan: Option<&CollectionPlan>,
    ) -> Result<StoredResolution, CaptureError> {
        let (short, long) = manifest.record.objects.split_at(RESOLUTION_PER_LEG);
        let reads = plan.map(CollectionPlan::planned_reads);
        let short = load_resolution_leg(
            rpc_archive,
            source_id,
            state,
            Leg::Short,
            short,
            reads.as_ref().map(|reads| &reads[0]),
        )?;
        let long = load_resolution_leg(
            rpc_archive,
            source_id,
            state,
            Leg::Long,
            long,
            reads.as_ref().map(|reads| &reads[1]),
        )?;
        Ok(StoredResolution { short, long })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collected_manifest_requires_an_exact_nonzero_snapshot_field() {
        let mut objects = [NO_OBJECT; RESOLUTION_REFERENCES];
        objects[0] = [3; 32];
        let mut record = Manifest {
            format: Format::CollectedResolution,
            binding: [1; 32],
            checkpoint: [2; 32],
            snapshot: Some([4; 32]),
            journal_checkpoint: None,
            objects,
        };
        let raw = record.encode().unwrap();
        let parsed = Manifest::decode(&raw, Format::CollectedResolution).unwrap();
        let manifest = ResolutionManifest {
            digest: Sha256::digest(&raw).into(),
            bytes: raw.len(),
            record: parsed,
        };
        assert_eq!(manifest.select_snapshot(None).unwrap(), [4; 32]);
        assert!(matches!(
            manifest.check_snapshot(&[5; 32]),
            Err(CaptureError::SnapshotSelection)
        ));
        assert!(
            Manifest::<RESOLUTION_REFERENCES>::decode(&raw, Format::ResolutionRpcReceipts).is_err()
        );
        assert!(
            Manifest::<RESOLUTION_REFERENCES>::decode(
                &raw[..raw.len() - 1],
                Format::CollectedResolution
            )
            .is_err()
        );
        let mut zero_snapshot = raw;
        let start = Format::CollectedResolution.magic().len() + 64;
        zero_snapshot[start..start + 32].fill(0);
        assert!(
            Manifest::<RESOLUTION_REFERENCES>::decode(&zero_snapshot, Format::CollectedResolution)
                .is_err()
        );

        record.snapshot = None;
        assert!(record.encode().is_err());
        record.format = Format::ResolutionRpcReceipts;
        let legacy_raw = record.encode().unwrap();
        let legacy = Manifest::decode(&legacy_raw, Format::ResolutionRpcReceipts).unwrap();
        let legacy = ResolutionManifest {
            digest: [6; 32],
            bytes: legacy_raw.len(),
            record: legacy,
        };
        assert!(matches!(
            legacy.select_snapshot(None),
            Err(CaptureError::SnapshotSelection)
        ));
        assert_eq!(legacy.select_snapshot(Some(&[4; 32])).unwrap(), [4; 32]);
        assert!(legacy.record.journal_checkpoint.is_none());

        record.journal_checkpoint = Some([7; 32]);
        assert!(record.encode().is_err());
        for format in [
            Format::ResolutionRpcReceiptsV2,
            Format::CollectedResolutionV2,
        ] {
            record.format = format;
            record.snapshot = format.has_snapshot().then_some([4; 32]);
            let mut raw = record.encode().unwrap();
            let parsed = Manifest::<RESOLUTION_REFERENCES>::decode(&raw, format).unwrap();
            assert_eq!(parsed.journal_checkpoint, Some([7; 32]));
            assert_eq!(parsed.snapshot, record.snapshot);
            let start = format.magic().len() + format.header_bytes() - 32;
            raw[start..start + 32].fill(0);
            assert!(matches!(
                Manifest::<RESOLUTION_REFERENCES>::decode(&raw, format),
                Err(CaptureError::Manifest)
            ));
        }
    }
}
