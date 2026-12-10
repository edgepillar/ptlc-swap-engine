//! Durable history of checked NoM RPC views for one source and anchor.

use std::{
    collections::BTreeSet,
    io::{self, Seek, SeekFrom, Write},
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
};

use sha2::{Digest, Sha256};

use crate::{
    Hash,
    archive::{FileFingerprint, PrivateDirectory},
    log::LockedFile,
    scan::MAX_REPLY_BYTES,
    view::{
        self, AccountHeader, LongSendContext, MembershipChange, MomentumId, ProducerPins, Relation,
        Selection, Transcript, View, verify_pinned_transcript, verify_transcript,
    },
};

const MAGIC: &[u8] = b"PTLC-NOM-VIEW-HISTORY-v1\0";
const PINNED_MAGIC: &[u8] = b"PTLC-NOM-PRODUCER-PINNED-HISTORY-v1\0";
const LOG_NAME: &str = "views-v1.log";
const RECORD: usize = 64;
const MAX_RECORDS: usize = 128;
const MAX_SNAPSHOT: usize = 8 + 3 * 4 + 3 * MAX_REPLY_BYTES;

mod recovery;
pub use recovery::{HistoryRecovery, RecoveredHistory, RecoveryTarget, TailInspection};

/// Identifies the observed source and the independently selected common anchor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AnchorPin {
    pub source_id: Hash,
    pub chain_id: u64,
    pub anchor: MomentumId,
}

impl AnchorPin {
    fn header(&self, producers: Option<&ProducerPins>) -> Result<Vec<u8>, Error> {
        if self.source_id == [0; 32]
            || self.chain_id == 0
            || self.anchor.hash == [0; 32]
            || self.anchor.height == 0
        {
            return Err(Error::Anchor);
        }
        let mut bytes = Vec::from(if producers.is_some() {
            PINNED_MAGIC
        } else {
            MAGIC
        });
        bytes.extend(self.source_id);
        bytes.extend(self.chain_id.to_be_bytes());
        bytes.extend(self.anchor.height.to_be_bytes());
        bytes.extend(self.anchor.hash);
        if let Some(producers) = producers {
            producers
                .check_selection(self.selection(1))
                .map_err(Error::View)?;
            bytes.extend(producers.digest());
        }
        Ok(bytes)
    }

    fn selection(&self, first_request_id: u64) -> Selection {
        Selection {
            source_id: self.source_id,
            chain_id: self.chain_id,
            anchor: self.anchor,
            first_request_id,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Checkpoint {
    pub digest: Hash,
    pub snapshot: Hash,
    pub tip: MomentumId,
    pub relation_to_previous: Option<Relation>,
}

#[derive(Debug)]
pub enum Error {
    Anchor,
    InvalidHistory,
    InvalidSnapshot,
    MissingCheckpoint,
    CheckpointOrder,
    Capacity,
    WriteOutcomeUnknown,
    RecoveryLogDigest,
    RecoveryTail,
    NoIncompleteRecord,
    RecoveryDestination,
    RecoveryDestinationExists,
    View(crate::view::Error),
    Storage(io::Error),
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Storage(error)
    }
}

fn snapshot_bytes(first_request_id: u64, transcript: &Transcript) -> Vec<u8> {
    let mut bytes = Vec::from(first_request_id.to_be_bytes());
    for reply in [
        transcript.frontier_before.as_slice(),
        transcript.momentums.as_deref().unwrap_or_default(),
        transcript.frontier_after.as_slice(),
    ] {
        bytes.extend((reply.len() as u32).to_be_bytes());
        bytes.extend(reply);
    }
    bytes
}

fn take<const N: usize>(bytes: &[u8]) -> Result<([u8; N], &[u8]), Error> {
    let (field, remainder) = bytes.split_at_checked(N).ok_or(Error::InvalidSnapshot)?;
    Ok((
        field.try_into().map_err(|_| Error::InvalidSnapshot)?,
        remainder,
    ))
}

fn reply_bytes(bytes: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    let (length, remainder) = take(bytes)?;
    let size = u32::from_be_bytes(length) as usize;
    if size > MAX_REPLY_BYTES {
        return Err(Error::InvalidSnapshot);
    }
    remainder
        .split_at_checked(size)
        .ok_or(Error::InvalidSnapshot)
}

fn decode(bytes: &[u8]) -> Result<(u64, Transcript), Error> {
    let (id, bytes) = take(bytes)?;
    let (before, bytes) = reply_bytes(bytes)?;
    let (window, bytes) = reply_bytes(bytes)?;
    let (after, remainder) = reply_bytes(bytes)?;
    if !remainder.is_empty() || before.is_empty() || after.is_empty() {
        return Err(Error::InvalidSnapshot);
    }
    Ok((
        u64::from_be_bytes(id),
        Transcript {
            frontier_before: before.to_vec(),
            momentums: (!window.is_empty()).then(|| window.to_vec()),
            frontier_after: after.to_vec(),
        },
    ))
}

fn checkpoint_digest(previous: &Hash, snapshot: &Hash) -> Hash {
    let mut hash = Sha256::new();
    hash.update(b"Zenon/PTLC/NoM/view-history/v1\0");
    hash.update(previous);
    hash.update(snapshot);
    hash.finalize().into()
}

fn checkpoint_record(checkpoint: Checkpoint) -> [u8; RECORD] {
    let mut record = [0; RECORD];
    record[..32].copy_from_slice(&checkpoint.snapshot);
    record[32..].copy_from_slice(&checkpoint.digest);
    record
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum OpenMode {
    Writer,
    Reader,
    InspectTail,
}

/// Exclusive owner of one bounded, append-only history in a private directory.
pub struct ViewHistory {
    directory: PrivateDirectory,
    path: PathBuf,
    log: LockedFile,
    pin: AnchorPin,
    producers: Option<ProducerPins>,
    log_size: usize,
    checkpoints: Vec<Checkpoint>,
    review_prefix_len: Option<usize>,
    tail: Hash,
    latest: Option<(Checkpoint, View)>,
    uncertain: bool,
}

/// A verified, retained snapshot with an exclusive claim on the current history tail.
pub(crate) struct PendingAppend<'a> {
    history: &'a mut ViewHistory,
    candidate: AppendCandidate,
}

pub(crate) struct AppendCandidate {
    pub(crate) checkpoint: Checkpoint,
    pub(crate) view: View,
    pub(crate) already_recorded: bool,
}

impl PendingAppend<'_> {
    pub(crate) fn checkpoint(&self) -> Checkpoint {
        self.candidate.checkpoint
    }

    pub(crate) fn commit(self) -> Result<Checkpoint, Error> {
        let Self { history, candidate } = self;
        let AppendCandidate {
            checkpoint,
            view,
            already_recorded,
        } = candidate;
        if !already_recorded {
            history.append_record(checkpoint, view)?;
        }
        Ok(checkpoint)
    }
}

/// A shared read-only handle to one checked view history.
pub struct ReviewHistory(ViewHistory);

/// Exact inputs needed to reopen the selected view history.
#[derive(Debug)]
pub struct ViewHistoryFiles {
    pub log: FileFingerprint,
    pub snapshots: Vec<FileFingerprint>,
}

impl ReviewHistory {
    /// Select a historical review head while keeping the complete log checked.
    pub fn at_checkpoint(mut self, digest: &Hash) -> Result<Self, Error> {
        let selected = self.checked_view(digest)?;
        let index = self
            .0
            .available_checkpoints()
            .iter()
            .position(|entry| &entry.digest == digest)
            .ok_or(Error::MissingCheckpoint)?;
        self.0.review_prefix_len = Some(index + 1);
        self.0.latest = Some(selected);
        Ok(self)
    }

    /// Reverify the exact checkpoint under this shared read-only handle.
    pub fn checked_view(&self, digest: &Hash) -> Result<(Checkpoint, View), Error> {
        self.0.checked_view(digest)
    }

    pub(crate) fn checked_current_view(&self, digest: &Hash) -> Result<View, Error> {
        if self.0.checkpoints.last().map(|entry| &entry.digest) != Some(digest) {
            return Err(Error::CheckpointOrder);
        }
        self.checked_view(digest).map(|(_, view)| view)
    }

    /// Identify the checked log and every distinct snapshot it references.
    pub fn fingerprints(&self) -> Result<ViewHistoryFiles, Error> {
        let log = FileFingerprint::of(&self.0.checked_log_bytes()?);
        let selected: BTreeSet<_> = self
            .0
            .checkpoints
            .iter()
            .map(|checkpoint| checkpoint.snapshot)
            .collect();
        let snapshots = selected
            .into_iter()
            .map(|sha256| {
                Ok(FileFingerprint {
                    sha256,
                    bytes: self.0.load_snapshot(&sha256)?.len(),
                })
            })
            .collect::<Result<_, Error>>()?;
        Ok(ViewHistoryFiles { log, snapshots })
    }

    /// Compare an account position at two checkpoints in record order.
    pub fn reconcile_header(
        &self,
        baseline: &Hash,
        selected: &Hash,
        header: &AccountHeader,
    ) -> Result<MembershipChange, Error> {
        let (before, after) = self.ordered_views(baseline, selected)?;
        after
            .as_ref()
            .unwrap_or(&before)
            .reconcile_header(&before, header)
            .map_err(Error::View)
    }

    fn ordered_views(
        &self,
        baseline: &Hash,
        selected: &Hash,
    ) -> Result<(View, Option<View>), Error> {
        let position = |digest| {
            self.0
                .available_checkpoints()
                .iter()
                .position(|checkpoint| &checkpoint.digest == digest)
                .ok_or(Error::MissingCheckpoint)
        };
        let start = position(baseline)?;
        let end = position(selected)?;
        if start > end {
            return Err(Error::CheckpointOrder);
        }
        let (_, before) = self.checked_view(baseline)?;
        let after = if start == end {
            None
        } else {
            Some(self.checked_view(selected)?.1)
        };
        Ok((before, after))
    }

    /// Compare a retained send under both the journal and the history read locks.
    pub fn reconcile_retained_send(
        &self,
        baseline: &Hash,
        selected: &Hash,
        journal: &crate::ReviewJournal<'_>,
        leg: crate::view::Leg,
    ) -> Result<MembershipChange, Error> {
        let journal = journal.journal();
        if journal.recovery.chain_id() != self.0.pin.chain_id {
            return Err(Error::View(crate::view::Error::Selection));
        }
        let header = crate::view::retained_header(journal, leg).map_err(Error::View)?;
        self.reconcile_header(baseline, selected, &header)
    }

    /// Observe the long original's predecessor and acknowledgment without advancing either log.
    pub fn reconcile_long_send_context(
        &self,
        baseline: &Hash,
        selected: &Hash,
        journal: &crate::ReviewJournal<'_>,
    ) -> Result<LongSendContext, Error> {
        let journal = journal.journal();
        if journal.recovery.chain_id() != self.0.pin.chain_id {
            return Err(Error::View(crate::view::Error::Selection));
        }
        let send =
            crate::view::retained_send(journal, crate::view::Leg::Long).map_err(Error::View)?;
        let (before, after) = self.ordered_views(baseline, selected)?;
        after
            .as_ref()
            .unwrap_or(&before)
            .reconcile_long_context(&before, send)
            .map_err(Error::View)
    }

    /// Review the retained short send and the long sender's observed account progress.
    pub fn reconcile_handoff_account_progress(
        &self,
        baseline: &Hash,
        selected: &Hash,
        journal: &crate::ReviewJournal<'_>,
    ) -> Result<HandoffAccountProgress, Error> {
        let journal = journal.journal();
        if journal.recovery.chain_id() != self.0.pin.chain_id {
            return Err(Error::View(crate::view::Error::Selection));
        }
        let short = view::retained_header(journal, view::Leg::Short).map_err(Error::View)?;
        let long = view::retained_header(journal, view::Leg::Long).map_err(Error::View)?;
        let (before, after) = self.ordered_views(baseline, selected)?;
        let after = after.as_ref().unwrap_or(&before);
        Ok(HandoffAccountProgress {
            short,
            long,
            short_membership: after
                .reconcile_header(&before, &short)
                .map_err(Error::View)?,
            long_before: before.sender_progress(&long).map_err(Error::View)?,
            long_after: after.sender_progress(&long).map_err(Error::View)?,
        })
    }

    pub(crate) fn history(&self) -> &ViewHistory {
        &self.0
    }
}

/// An account-window comparison under the same journal and history read locks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HandoffAccountProgress {
    pub short: AccountHeader,
    pub short_membership: MembershipChange,
    pub long: AccountHeader,
    pub long_before: view::SenderProgress,
    pub long_after: view::SenderProgress,
}

pub(crate) struct ViewPair {
    pub(crate) previous: Checkpoint,
    pub(crate) head: Checkpoint,
    pub(crate) before: View,
    pub(crate) after: Option<View>,
}

impl ViewHistory {
    pub fn create(directory: &Path, pin: AnchorPin) -> Result<Self, Error> {
        Self::create_using(directory, pin, None)
    }

    /// Create a history whose append and replay checks require the selected producer pins.
    pub fn create_pinned(
        directory: &Path,
        pin: AnchorPin,
        producers: ProducerPins,
    ) -> Result<Self, Error> {
        Self::create_using(directory, pin, Some(producers))
    }

    fn create_using(
        directory: &Path,
        pin: AnchorPin,
        producers: Option<ProducerPins>,
    ) -> Result<Self, Error> {
        let header = pin.header(producers.as_ref())?;
        let directory = PrivateDirectory::open(directory)?;
        let path = directory.path(LOG_NAME);
        let mut log = directory.open_file(&path, true)?;
        log.write_all(&header)?;
        log.sync_all()?;
        directory.sync()?;
        let history = Self {
            directory,
            path,
            log,
            pin,
            producers,
            log_size: header.len(),
            checkpoints: Vec::new(),
            review_prefix_len: None,
            tail: Sha256::digest(header).into(),
            latest: None,
            uncertain: false,
        };
        history.check()?;
        Ok(history)
    }

    /// Require a supplied independent checkpoint to appear in the verified history.
    /// Later complete checkpoints can be recovered after an interrupted return.
    pub fn open(
        directory: &Path,
        pin: AnchorPin,
        required_checkpoint: Option<Hash>,
    ) -> Result<Self, Error> {
        Self::open_using(directory, pin, required_checkpoint, None, false)
    }

    /// Reopen with the exact original producer selection and optional external checkpoint.
    pub fn open_pinned(
        directory: &Path,
        pin: AnchorPin,
        producers: ProducerPins,
        required_checkpoint: Option<Hash>,
    ) -> Result<Self, Error> {
        Self::open_using(directory, pin, required_checkpoint, Some(producers), false)
    }

    /// Replay a pinned history with a shared read-only lock.
    pub fn open_pinned_for_review(
        directory: &Path,
        pin: AnchorPin,
        producers: ProducerPins,
        required_checkpoint: Option<Hash>,
    ) -> Result<ReviewHistory, Error> {
        Self::open_using(directory, pin, required_checkpoint, Some(producers), true)
            .map(ReviewHistory)
    }

    fn open_using(
        directory: &Path,
        pin: AnchorPin,
        required_checkpoint: Option<Hash>,
        producers: Option<ProducerPins>,
        read_only: bool,
    ) -> Result<Self, Error> {
        let mode = if read_only {
            OpenMode::Reader
        } else {
            OpenMode::Writer
        };
        Self::read_using(directory, pin, required_checkpoint, producers, mode)
            .map(|(history, _)| history)
    }

    fn read_using(
        directory: &Path,
        pin: AnchorPin,
        required_checkpoint: Option<Hash>,
        producers: Option<ProducerPins>,
        mode: OpenMode,
    ) -> Result<(Self, Vec<u8>), Error> {
        let header = pin.header(producers.as_ref())?;
        let directory = PrivateDirectory::open(directory)?;
        let path = directory.path(LOG_NAME);
        let log = if mode == OpenMode::Writer {
            directory.open_file(&path, false)?
        } else {
            directory.open_read(&path)?
        };
        let bytes = directory.read_file(&path, &log, header.len() + MAX_RECORDS * RECORD)?;
        let records = bytes
            .strip_prefix(header.as_slice())
            .ok_or(Error::InvalidHistory)?;
        if records.len() % RECORD != 0 && mode != OpenMode::InspectTail {
            return Err(Error::InvalidHistory);
        }
        let mut history = Self {
            directory,
            path,
            log,
            pin,
            producers,
            log_size: bytes.len(),
            checkpoints: Vec::with_capacity(records.len() / RECORD),
            review_prefix_len: None,
            tail: Sha256::digest(header).into(),
            latest: None,
            uncertain: false,
        };
        let mut found = required_checkpoint.is_none();
        for record in records.chunks_exact(RECORD) {
            let snapshot: Hash = record[..32].try_into().map_err(|_| Error::InvalidHistory)?;
            let digest = checkpoint_digest(&history.tail, &snapshot);
            if record[32..] != digest {
                return Err(Error::InvalidHistory);
            }
            let raw = history.load_snapshot(&snapshot)?;
            let (id, transcript) = decode(&raw)?;
            let view = history.verify(id, &transcript)?;
            let checkpoint = history.checkpoint(snapshot, digest, &view)?;
            found |= required_checkpoint == Some(digest);
            history.checkpoints.push(checkpoint);
            history.latest = Some((checkpoint, view));
            history.tail = digest;
        }
        if !found {
            return Err(Error::MissingCheckpoint);
        }
        if mode == OpenMode::Writer {
            history.log.sync_all()?;
            history.directory.sync()?;
        }
        history.check()?;
        Ok((history, bytes))
    }

    fn check(&self) -> Result<(), Error> {
        if self.uncertain {
            return Err(Error::WriteOutcomeUnknown);
        }
        self.directory.check_file(&self.path, &self.log)?;
        if self.log.metadata()?.len() != self.log_size as u64 {
            return Err(Error::InvalidHistory);
        }
        Ok(())
    }

    fn load_snapshot(&self, digest: &Hash) -> Result<Vec<u8>, Error> {
        let path = self.directory.digest_path(digest, "nview");
        let file = self.directory.open_read(&path)?;
        let raw = self.directory.read_file(&path, &file, MAX_SNAPSHOT)?;
        if <Hash>::from(Sha256::digest(&raw)) != *digest {
            return Err(Error::InvalidSnapshot);
        }
        Ok(raw)
    }

    fn checkpoint(&self, snapshot: Hash, digest: Hash, view: &View) -> Result<Checkpoint, Error> {
        let relation = self
            .latest
            .as_ref()
            .map(|(_, previous)| view.relation_to(previous))
            .transpose()
            .map_err(Error::View)?;
        Ok(Checkpoint {
            digest,
            snapshot,
            tip: view.tip(),
            relation_to_previous: relation,
        })
    }

    pub fn latest(&self) -> Result<Option<(Checkpoint, &View)>, Error> {
        self.check()?;
        Ok(self
            .latest
            .as_ref()
            .map(|(checkpoint, view)| (*checkpoint, view)))
    }

    pub(crate) fn source_id(&self) -> Hash {
        self.pin.source_id
    }

    pub(crate) fn pinned_selection(
        &self,
        first_request_id: u64,
    ) -> Option<(Selection, &ProducerPins)> {
        self.producers
            .as_ref()
            .map(|pins| (self.pin.selection(first_request_id), pins))
    }

    fn verify(&self, id: u64, transcript: &Transcript) -> Result<View, Error> {
        let selection = self.pin.selection(id);
        match &self.producers {
            Some(producers) => verify_pinned_transcript(selection, transcript, producers),
            None => verify_transcript(selection, transcript),
        }
        .map_err(Error::View)
    }

    /// Recheck a recorded checkpoint and its exact signed replies at read time.
    /// A retained snapshot alone cannot select a view.
    pub fn checked_view(&self, digest: &Hash) -> Result<(Checkpoint, View), Error> {
        self.check()?;
        let checkpoint = *self
            .available_checkpoints()
            .iter()
            .find(|entry| &entry.digest == digest)
            .ok_or(Error::MissingCheckpoint)?;
        self.checked_log_bytes()?;
        let (id, transcript) = decode(&self.load_snapshot(&checkpoint.snapshot)?)?;
        let view = self.verify(id, &transcript)?;
        if view.tip() != checkpoint.tip {
            return Err(Error::InvalidSnapshot);
        }
        Ok((checkpoint, view))
    }

    /// Require a strictly earlier record, even when a fork lowers the tip height.
    pub(crate) fn checked_earlier_view(
        &self,
        earlier: &Hash,
        later: &Hash,
    ) -> Result<(Checkpoint, View), Error> {
        let mut records = self.available_checkpoints().iter();
        let earlier = records
            .find(|entry| &entry.digest == earlier)
            .ok_or(Error::MissingCheckpoint)?;
        if !records.any(|entry| &entry.digest == later) {
            return Err(Error::CheckpointOrder);
        }
        self.checked_view(&earlier.digest)
    }

    fn available_checkpoints(&self) -> &[Checkpoint] {
        &self.checkpoints[..self.review_prefix_len.unwrap_or(self.checkpoints.len())]
    }

    fn checked_log_bytes(&self) -> Result<Vec<u8>, Error> {
        self.check()?;
        let header = self.pin.header(self.producers.as_ref())?;
        let mut bytes = vec![0; self.log_size];
        self.log.read_exact_at(&mut bytes, 0)?;
        self.check()?;
        let records = bytes
            .strip_prefix(header.as_slice())
            .ok_or(Error::InvalidHistory)?;
        if records.len() != self.checkpoints.len() * RECORD
            || records
                .chunks_exact(RECORD)
                .zip(&self.checkpoints)
                .any(|(raw, entry)| raw[..32] != entry.snapshot || raw[32..] != entry.digest)
        {
            return Err(Error::InvalidHistory);
        }
        Ok(bytes)
    }

    pub(crate) fn checked_pair(&self, baseline: &Hash) -> Result<Option<ViewPair>, Error> {
        let Some((head, _)) = self.latest()? else {
            return Ok(None);
        };
        let (previous, before) = self.checked_view(baseline)?;
        let after = if head.digest == previous.digest {
            None
        } else {
            Some(self.checked_view(&head.digest)?.1)
        };
        Ok(Some(ViewPair {
            previous,
            head,
            before,
            after,
        }))
    }

    /// Load exact captured replies by snapshot digest for source review.
    pub fn retained_transcript(&self, snapshot: &Hash) -> Result<(u64, Transcript), Error> {
        self.check()?;
        decode(&self.load_snapshot(snapshot)?)
    }

    /// Verify and retain exact RPC replies before advancing the history.
    pub fn append(
        &mut self,
        first_request_id: u64,
        transcript: &Transcript,
    ) -> Result<Checkpoint, Error> {
        self.prepare_append(first_request_id, transcript)?.commit()
    }

    #[cfg(test)]
    fn append_with(
        &mut self,
        first_request_id: u64,
        transcript: &Transcript,
        snapshot_synced: impl FnOnce(),
    ) -> Result<Checkpoint, Error> {
        let pending = self.prepare_append(first_request_id, transcript)?;
        if !pending.candidate.already_recorded {
            snapshot_synced();
        }
        pending.commit()
    }

    pub(crate) fn prepare_append(
        &mut self,
        first_request_id: u64,
        transcript: &Transcript,
    ) -> Result<PendingAppend<'_>, Error> {
        let (candidate, raw) = self.check_append(first_request_id, transcript)?;
        if !candidate.already_recorded {
            let path = self
                .directory
                .digest_path(&candidate.checkpoint.snapshot, "nview");
            self.directory.retain(&path, &raw, MAX_SNAPSHOT)?;
        }
        Ok(PendingAppend {
            history: self,
            candidate,
        })
    }

    pub(crate) fn preview_append(
        &self,
        first_request_id: u64,
        transcript: &Transcript,
    ) -> Result<AppendCandidate, Error> {
        self.check_append(first_request_id, transcript)
            .map(|(candidate, _)| candidate)
    }

    fn check_append(
        &self,
        first_request_id: u64,
        transcript: &Transcript,
    ) -> Result<(AppendCandidate, Vec<u8>), Error> {
        self.check()?;
        let view = self.verify(first_request_id, transcript)?;
        let raw = snapshot_bytes(first_request_id, transcript);
        let snapshot = Sha256::digest(&raw).into();
        if let Some((current, _)) = self.latest.as_ref() {
            if current.snapshot == snapshot {
                if self.load_snapshot(&snapshot)? != raw {
                    return Err(Error::InvalidSnapshot);
                }
                return Ok((
                    AppendCandidate {
                        checkpoint: *current,
                        view,
                        already_recorded: true,
                    },
                    raw,
                ));
            }
        }
        if self.checkpoints.len() == MAX_RECORDS {
            return Err(Error::Capacity);
        }
        let digest = checkpoint_digest(&self.tail, &snapshot);
        let checkpoint = self.checkpoint(snapshot, digest, &view)?;
        Ok((
            AppendCandidate {
                checkpoint,
                view,
                already_recorded: false,
            },
            raw,
        ))
    }

    fn append_record(&mut self, checkpoint: Checkpoint, view: View) -> Result<(), Error> {
        self.check()?;
        self.uncertain = true;
        self.log.seek(SeekFrom::End(0))?;
        let record = checkpoint_record(checkpoint);
        self.log.write_all(&record)?;
        self.log.sync_all()?;
        let mut persisted = [0; RECORD];
        self.log
            .read_exact_at(&mut persisted, self.log_size as u64)?;
        self.directory.check_file(&self.path, &self.log)?;
        if persisted != record || self.log.metadata()?.len() != (self.log_size + RECORD) as u64 {
            return Err(Error::InvalidHistory);
        }
        self.log_size += RECORD;
        self.checkpoints.push(checkpoint);
        self.tail = checkpoint.digest;
        self.latest = Some((checkpoint, view));
        self.uncertain = false;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests;
