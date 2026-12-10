#![forbid(unsafe_code)]
#![cfg(unix)]

//! Durable recovery of public completions for the fixed-recipient NoM profile.

pub mod account_rpc;
pub mod archive;
pub mod bitcoin;
pub mod btc;
pub mod exchange;
pub mod funding;
pub mod http;
pub mod local_http;
mod log;
pub mod nom;
pub mod payout;
pub mod peer;
pub mod reclaim;
mod rpc;
pub mod runtime;
pub mod scan;
pub mod session;
pub mod view;
pub mod view_history;

pub use rpc::{RpcError, RpcObservation};

use std::{io, path::Path};

use ptlc_crypto_core::{
    AdaptorPoint, PreSignature, VerificationKey,
    nom_original::{OriginalError, VerifiedOriginalSend, verify_original_send},
    nom_unlock::{
        FixedUnlock, UnlockError,
        recovery::{FixedRecovery, RecoveryError, RecoveryLeg},
    },
};
use sha2::{Digest, Sha256};

pub(crate) const MAX_ORIGINAL: usize = 8192;
type Hash = [u8; 32];
type Signature = [u8; 64];

#[derive(Debug)]
pub enum Error {
    Busy,
    InvalidJournal,
    JournalCheckpointMissing,
    AgreementMismatch,
    Agreement,
    Observation,
    OutOfOrder,
    DifferentOriginal,
    RecoveryOutcomeUnknown,
    WriteOutcomeUnknown,
    Core(ptlc_crypto_core::Error),
    Unlock(UnlockError),
    Recovery(RecoveryError),
    Original(OriginalError),
    Rpc(RpcError),
    Storage(io::Error),
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Storage(error)
    }
}

impl From<RpcError> for Error {
    fn from(error: RpcError) -> Self {
        Self::Rpc(error)
    }
}

/// One role's public authorization from the selected terms.
pub struct LegTerms {
    pub entry_id: Hash,
    pub recipient: [u8; 20],
    pub entry_key: [u8; 32],
    pub pre_signature: [u8; 65],
}

/// Public terms selected and authenticated by the caller.
pub struct Terms {
    pub agreement_digest: Hash,
    pub chain_id: u64,
    pub adaptor: [u8; 33],
    pub short: LegTerms,
    pub long: LegTerms,
}

struct Leg {
    unlock: FixedUnlock,
    entry_id: Hash,
    point_lock: [u8; 32],
    recipient: [u8; 20],
    entry_key: VerificationKey,
    pre_signature: PreSignature,
}

impl Leg {
    fn new(chain: u64, terms: &LegTerms) -> Result<Self, Error> {
        Ok(Self {
            unlock: FixedUnlock::new(chain, terms.entry_id, terms.recipient)
                .map_err(Error::Unlock)?,
            entry_id: terms.entry_id,
            point_lock: terms.entry_key,
            recipient: terms.recipient,
            entry_key: VerificationKey::from_bytes(terms.entry_key).map_err(Error::Core)?,
            pre_signature: PreSignature::from_bytes(&terms.pre_signature).map_err(Error::Core)?,
        })
    }

    fn recovery_leg(&self) -> RecoveryLeg<'_> {
        RecoveryLeg {
            unlock: &self.unlock,
            entry_key: &self.entry_key,
            pre_signature: &self.pre_signature,
        }
    }
}

/// Canonically bound recovery context that must outlive the journal owner.
pub struct PreparedTerms {
    binding: Hash,
    agreement_digest: Hash,
    chain_id: u64,
    short: Leg,
    long: Leg,
    adaptor: AdaptorPoint,
}

impl PreparedTerms {
    pub fn new(terms: &Terms) -> Result<Self, Error> {
        if terms.agreement_digest == [0; 32] {
            return Err(Error::Agreement);
        }
        let mut hash = Sha256::new();
        hash.update(b"Zenon/PTLC/NoM/recovery-terms/v1\0");
        hash.update(terms.agreement_digest);
        hash.update(terms.chain_id.to_be_bytes());
        hash.update(terms.adaptor);
        for leg in [&terms.short, &terms.long] {
            hash.update(leg.entry_id);
            hash.update(leg.recipient);
            hash.update(leg.entry_key);
            hash.update(leg.pre_signature);
        }
        let prepared = Self {
            binding: hash.finalize().into(),
            agreement_digest: terms.agreement_digest,
            chain_id: terms.chain_id,
            short: Leg::new(terms.chain_id, &terms.short)?,
            long: Leg::new(terms.chain_id, &terms.long)?,
            adaptor: AdaptorPoint::from_bytes(terms.adaptor).map_err(Error::Core)?,
        };
        Ok(prepared)
    }

    /// Return the digest binding all selected public recovery terms.
    pub fn binding_digest(&self) -> Hash {
        self.binding
    }

    fn recovery(&self) -> Result<FixedRecovery<'_>, Error> {
        FixedRecovery::new(
            self.short.recovery_leg(),
            self.long.recovery_leg(),
            &self.adaptor,
        )
        .map_err(Error::Recovery)
    }
}

/// Original bytes and both identifiers selected by the caller.
pub struct Selection<'a> {
    pub original: &'a [u8],
    pub original_digest: Hash,
    pub block_hash: Hash,
}

impl Selection<'_> {
    fn verify(&self) -> Result<VerifiedOriginalSend<'_>, Error> {
        verify_original_send(self.original, &self.original_digest, &self.block_hash)
            .map_err(Error::Original)
    }
}

/// Input already admitted by the caller's observation policy.
pub struct ShortObservation<'a> {
    pub selection: Selection<'a>,
    pub receipt_digest: Hash,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredOriginal {
    pub original: Vec<u8>,
    pub original_digest: Hash,
    pub block_hash: Hash,
}

impl StoredOriginal {
    fn from_verified(send: &VerifiedOriginalSend<'_>) -> Self {
        Self {
            original: send.original().to_vec(),
            original_digest: *send.original_digest(),
            block_hash: *send.block_hash(),
        }
    }

    fn verify(&self) -> Result<VerifiedOriginalSend<'_>, Error> {
        verify_original_send(&self.original, &self.original_digest, &self.block_hash)
            .map_err(Error::Original)
    }

    fn encode_into(&self, bytes: &mut Vec<u8>) {
        encode_selected(
            bytes,
            &self.original_digest,
            &self.block_hash,
            &self.original,
        );
    }

    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (original_digest, block_hash, original) = decode_selected(bytes, MAX_ORIGINAL)?;
        Ok(Self {
            original_digest,
            block_hash,
            original: original.to_vec(),
        })
    }
}

fn encode_selected(bytes: &mut Vec<u8>, digest: &Hash, block_hash: &Hash, selected: &[u8]) {
    bytes.extend(digest);
    bytes.extend(block_hash);
    bytes.extend(selected);
}

fn decode_selected(bytes: &[u8], limit: usize) -> Result<(Hash, Hash, &[u8]), Error> {
    let (identifiers, selected) = bytes.split_at_checked(64).ok_or(Error::InvalidJournal)?;
    if selected.is_empty() || selected.len() > limit {
        return Err(Error::InvalidJournal);
    }
    Ok((
        fixed(&identifiers[..32])?,
        fixed(&identifiers[32..])?,
        selected,
    ))
}

fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N], Error> {
    bytes.try_into().map_err(|_| Error::InvalidJournal)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Empty,
    RecoveryOutcomeUnknown,
    LongCompletionRetained,
    LongOriginalRetained,
    HandoffOutcomeUnknown,
}

#[derive(Eq, PartialEq)]
enum ShortEvidence {
    Original(StoredOriginal),
    Rpc {
        block_json: Vec<u8>,
        capture_digest: Hash,
        block_hash: Hash,
    },
}

impl ShortEvidence {
    fn check(&self, recovery: &FixedRecovery<'_>) -> Result<(), Error> {
        match self {
            Self::Original(original) => recovery
                .check_short_original(&original.verify()?)
                .map_err(Error::Recovery),
            Self::Rpc {
                block_json,
                capture_digest,
                block_hash,
            } => rpc::with_verified(block_json, capture_digest, block_hash, |send| {
                recovery.check_short_send(send).map_err(Error::Recovery)
            }),
        }
    }

    fn recover(&self, recovery: &FixedRecovery<'_>) -> Result<Signature, Error> {
        match self {
            Self::Original(original) => recovery
                .recover_from_short(&original.verify()?)
                .map(|result| result.signature)
                .map_err(Error::Recovery),
            Self::Rpc {
                block_json,
                capture_digest,
                block_hash,
            } => rpc::with_verified(block_json, capture_digest, block_hash, |send| {
                recovery
                    .recover_from_short_send(send)
                    .map_err(Error::Recovery)
            }),
        }
    }
}

enum Event {
    Charge(Hash, ShortEvidence),
    Completion(Signature),
    LongOriginal(StoredOriginal),
    Handoff(HandoffRecord),
}

#[derive(Clone, Copy)]
enum HandoffRecord {
    Legacy,
    Selected(Hash),
}

impl Event {
    fn encode(&self) -> Vec<u8> {
        match self {
            Self::Charge(receipt, ShortEvidence::Original(original)) => {
                let mut bytes = vec![1];
                bytes.extend(receipt);
                original.encode_into(&mut bytes);
                bytes
            }
            Self::Charge(
                receipt,
                ShortEvidence::Rpc {
                    block_json,
                    capture_digest,
                    block_hash,
                },
            ) => {
                let mut bytes = vec![5];
                bytes.extend(receipt);
                encode_selected(&mut bytes, capture_digest, block_hash, block_json);
                bytes
            }
            Self::Completion(signature) => std::iter::once(2).chain(*signature).collect(),
            Self::LongOriginal(original) => {
                let mut bytes = vec![3];
                original.encode_into(&mut bytes);
                bytes
            }
            Self::Handoff(HandoffRecord::Legacy) => vec![4],
            Self::Handoff(HandoffRecord::Selected(receipt)) => {
                std::iter::once(6).chain(*receipt).collect()
            }
        }
    }

    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        match bytes.split_first() {
            Some((tag @ (1 | 5), body)) => {
                let (receipt, original) = body.split_at_checked(32).ok_or(Error::InvalidJournal)?;
                let evidence = if *tag == 1 {
                    ShortEvidence::Original(StoredOriginal::decode(original)?)
                } else {
                    let (capture_digest, block_hash, block_json) =
                        decode_selected(original, rpc::MAX_CAPTURE_BYTES)?;
                    ShortEvidence::Rpc {
                        block_json: block_json.to_vec(),
                        capture_digest,
                        block_hash,
                    }
                };
                Ok(Self::Charge(fixed(receipt)?, evidence))
            }
            Some((2, body)) => Ok(Self::Completion(fixed(body)?)),
            Some((3, body)) => Ok(Self::LongOriginal(StoredOriginal::decode(body)?)),
            Some((4, [])) => Ok(Self::Handoff(HandoffRecord::Legacy)),
            Some((6, body)) => Ok(Self::Handoff(HandoffRecord::Selected(fixed(body)?))),
            _ => Err(Error::InvalidJournal),
        }
    }
}

#[derive(Default)]
struct State {
    short: Option<(Hash, ShortEvidence)>,
    completion: Option<Signature>,
    long: Option<StoredOriginal>,
    handoff: Option<HandoffRecord>,
}

impl State {
    fn replay(records: Vec<Vec<u8>>, recovery: &FixedRecovery<'_>) -> Result<Self, Error> {
        let mut state = Self::default();
        for bytes in records {
            state.apply(Event::decode(&bytes)?, recovery, |_| Ok(()))?;
        }
        Ok(state)
    }

    fn status(&self) -> Status {
        match (&self.short, &self.completion, &self.long, self.handoff) {
            (_, _, _, Some(_)) => Status::HandoffOutcomeUnknown,
            (_, _, Some(_), _) => Status::LongOriginalRetained,
            (_, Some(_), _, _) => Status::LongCompletionRetained,
            (Some(_), _, _, _) => Status::RecoveryOutcomeUnknown,
            _ => Status::Empty,
        }
    }

    fn apply(
        &mut self,
        event: Event,
        recovery: &FixedRecovery<'_>,
        persist: impl FnOnce(&Event) -> Result<(), Error>,
    ) -> Result<(), Error> {
        match (self.status(), &event) {
            (Status::Empty, Event::Charge(receipt, short)) => {
                if *receipt == [0; 32] {
                    return Err(Error::Observation);
                }
                short.check(recovery)?;
            }
            (Status::RecoveryOutcomeUnknown, Event::Completion(completion)) => {
                recovery
                    .check_long_completion(completion)
                    .map_err(Error::Recovery)?;
            }
            (Status::LongCompletionRetained, Event::LongOriginal(long)) => {
                let completion = self.completion.as_ref().ok_or(Error::OutOfOrder)?;
                recovery
                    .check_long_original(completion, &long.verify()?)
                    .map_err(Error::Recovery)?;
            }
            (Status::LongOriginalRetained, Event::Handoff(HandoffRecord::Selected(receipt)))
                if *receipt == [0; 32] =>
            {
                return Err(Error::Observation);
            }
            (Status::LongOriginalRetained, Event::Handoff(_)) => (),
            _ => return Err(Error::OutOfOrder),
        }
        persist(&event)?;
        match event {
            Event::Charge(receipt, short) => self.short = Some((receipt, short)),
            Event::Completion(completion) => self.completion = Some(completion),
            Event::LongOriginal(long) => self.long = Some(long),
            Event::Handoff(record) => self.handoff = Some(record),
        }
        Ok(())
    }
}

/// Bounded local recovery journal with exclusive ownership for mutation.
pub struct RecoveryJournal<'a> {
    log: log::Log,
    terms: &'a PreparedTerms,
    recovery: FixedRecovery<'a>,
    state: State,
}

#[derive(Clone, Copy)]
struct JournalEvidence<'a> {
    log: &'a log::Log,
    terms: &'a PreparedTerms,
    state: &'a State,
}

/// A shared read-only handle to the journal's checked bytes.
pub struct ReviewJournal<'a>(RecoveryJournal<'a>);

/// Structural relation between two validated journals for one agreement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JournalRelation {
    Same,
    LeftIsPrefix,
    RightIsPrefix,
    Diverged,
}

/// Checkpoint and recovery phase evidence from a read-only comparison.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JournalComparison {
    pub relation: JournalRelation,
    pub common_checkpoint: Hash,
    pub left_checkpoint: Hash,
    pub right_checkpoint: Hash,
    pub left_status: Status,
    pub right_status: Status,
}

/// Diagnostic evidence about the complete, replayed prefix of a journal file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JournalInspection {
    pub journal_sha256: Hash,
    pub verified_checkpoint: Hash,
    pub verified_phase: Status,
    pub verified_bytes: usize,
    pub trailing_bytes: usize,
}

/// Identity and journal phase of the retained long original.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LongOriginalReview {
    pub checkpoint: Hash,
    pub status: Status,
    pub original_digest: Hash,
    pub block_hash: Hash,
}

/// Exact long original and review selected before a possible handoff.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HandoffSelection {
    pub reviewed_checkpoint: Hash,
    pub original_digest: Hash,
    pub block_hash: Hash,
    pub review_receipt_digest: Hash,
}

/// State of an exact selection in an inspected local journal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HandoffInspection {
    RecordAbsent,
    RecordedMatch,
    IncompleteTail,
}

impl<'a> ReviewJournal<'a> {
    pub fn status(&self) -> Result<Status, Error> {
        self.0.status()
    }

    /// Return the checked journal tail without syncing or advancing it.
    pub fn checkpoint(&self) -> Result<Hash, Error> {
        self.0.checkpoint()
    }

    /// Identify the exact journal file while holding its read lock.
    pub fn fingerprint(&self) -> Result<archive::FileFingerprint, Error> {
        self.0.log.fingerprint()
    }

    /// Read the selected short send hash under the journal lock.
    pub fn review_short_block_hash(&self) -> Result<Option<Hash>, Error> {
        self.0.log.check()?;
        Ok(self.0.state.short.as_ref().map(|(_, short)| match short {
            ShortEvidence::Original(original) => original.block_hash,
            ShortEvidence::Rpc { block_hash, .. } => *block_hash,
        }))
    }

    /// Read the identity of the selected long original under the journal lock.
    pub fn review_long_original(&self) -> Result<Option<LongOriginalReview>, Error> {
        let checkpoint = self.checkpoint()?;
        Ok(self
            .0
            .state
            .long
            .as_ref()
            .map(|original| LongOriginalReview {
                checkpoint,
                status: self.0.state.status(),
                original_digest: original.original_digest,
                block_hash: original.block_hash,
            }))
    }

    /// Read a recorded handoff selection without returning original bytes.
    pub fn selected_handoff(&self) -> Result<Option<HandoffSelection>, Error> {
        self.0.selected_handoff()
    }

    /// Reopen the recorded pre-handoff state in memory under the same shared lock.
    /// The whole backing journal stays checked and the returned handle is read-only.
    pub fn before_selected_handoff(mut self, required: Option<Hash>) -> Result<Self, Error> {
        let selected = self.selected_handoff()?.ok_or(Error::OutOfOrder)?;
        self.0.state = self.0.replay_at(&selected.reviewed_checkpoint)?;
        self.0
            .log
            .select_review_prefix(&selected.reviewed_checkpoint)?;
        self.0.log.require_checkpoint(required)?;
        Ok(self)
    }

    /// Compare retained histories under the same terms and their held read locks.
    pub fn compare(&self, other: &ReviewJournal<'_>) -> Result<JournalComparison, Error> {
        if self.0.terms.binding_digest() != other.0.terms.binding_digest() {
            return Err(Error::AgreementMismatch);
        }
        let left = self.0.log.checkpoints()?;
        let right = other.0.log.checkpoints()?;
        let left_checkpoint = *left.last().ok_or(Error::InvalidJournal)?;
        let right_checkpoint = *right.last().ok_or(Error::InvalidJournal)?;
        let common_checkpoint = left
            .iter()
            .zip(right)
            .take_while(|(a, b)| a == b)
            .last()
            .map(|(checkpoint, _)| *checkpoint)
            .ok_or(Error::InvalidJournal)?;
        let relation = match (
            left_checkpoint == common_checkpoint,
            right_checkpoint == common_checkpoint,
        ) {
            (true, true) => JournalRelation::Same,
            (true, false) => JournalRelation::LeftIsPrefix,
            (false, true) => JournalRelation::RightIsPrefix,
            (false, false) => JournalRelation::Diverged,
        };
        Ok(JournalComparison {
            relation,
            common_checkpoint,
            left_checkpoint,
            right_checkpoint,
            left_status: self.0.state.status(),
            right_status: other.0.state.status(),
        })
    }

    pub(crate) fn journal(&self) -> &RecoveryJournal<'a> {
        &self.0
    }

    fn replay_at(&self, checkpoint: &Hash) -> Result<State, Error> {
        self.0.replay_at(checkpoint)
    }
}

impl<'a> RecoveryJournal<'a> {
    fn evidence(&self) -> JournalEvidence<'_> {
        JournalEvidence {
            log: &self.log,
            terms: self.terms,
            state: &self.state,
        }
    }

    fn replay_at(&self, checkpoint: &Hash) -> Result<State, Error> {
        State::replay(self.log.records_at(checkpoint)?, &self.recovery)
    }

    /// Create a new journal in the caller's existing private directory.
    pub fn create(directory: &Path, terms: &'a PreparedTerms) -> Result<Self, Error> {
        let recovery = terms.recovery()?;
        let log = log::Log::create(directory, &terms.binding)?;
        Ok(Self {
            log,
            terms,
            recovery,
            state: State::default(),
        })
    }

    /// Open and validate the existing journal under the exact selected terms.
    pub fn open(directory: &Path, terms: &'a PreparedTerms) -> Result<Self, Error> {
        Self::open_with_checkpoint(directory, terms, None)
    }

    /// Reopen exclusively and require an independently retained checkpoint when supplied.
    pub fn open_with_checkpoint(
        directory: &Path,
        terms: &'a PreparedTerms,
        required: Option<Hash>,
    ) -> Result<Self, Error> {
        Self::open_using(directory, terms, required, false)
    }

    /// Check an existing journal under a shared read-only lock for observation.
    /// This handle provides evidence review without confirming a recovery write.
    pub fn open_for_review(
        directory: &Path,
        terms: &'a PreparedTerms,
    ) -> Result<ReviewJournal<'a>, Error> {
        Self::open_for_review_with_checkpoint(directory, terms, None)
    }

    /// Reopen for shared review and check any independently retained checkpoint.
    pub fn open_for_review_with_checkpoint(
        directory: &Path,
        terms: &'a PreparedTerms,
        required: Option<Hash>,
    ) -> Result<ReviewJournal<'a>, Error> {
        Self::open_using(directory, terms, required, true).map(ReviewJournal)
    }

    /// Inspect a journal under a shared lock, allowing an incomplete final frame.
    pub fn inspect(
        directory: &Path,
        terms: &'a PreparedTerms,
        required: Option<Hash>,
    ) -> Result<JournalInspection, Error> {
        Self::open_inspected_prefix(directory, terms, required).map(|(_, inspection)| inspection)
    }

    /// Inspect the exact retained original and selected frame using the pre-write checkpoint.
    /// A partial frame contributes no selection, even if part of it resembles the requested record.
    pub fn inspect_selected_handoff(
        directory: &Path,
        terms: &'a PreparedTerms,
        required: Option<Hash>,
        selection: HandoffSelection,
    ) -> Result<(JournalInspection, HandoffInspection), Error> {
        if selection.review_receipt_digest == [0; 32] {
            return Err(Error::Observation);
        }
        let (journal, inspection) = Self::open_inspected_prefix(directory, terms, required)?;
        journal
            .log
            .require_checkpoint(Some(selection.reviewed_checkpoint))?;
        let original = journal.state.long.as_ref().ok_or(Error::OutOfOrder)?;
        if original.original_digest != selection.original_digest
            || original.block_hash != selection.block_hash
        {
            return Err(Error::DifferentOriginal);
        }
        let state = match journal.state.handoff {
            None if inspection.verified_checkpoint == selection.reviewed_checkpoint => {
                if inspection.trailing_bytes == 0 {
                    HandoffInspection::RecordAbsent
                } else {
                    HandoffInspection::IncompleteTail
                }
            }
            Some(HandoffRecord::Selected(_))
                if inspection.trailing_bytes == 0
                    && journal.selected_handoff()? == Some(selection) =>
            {
                HandoffInspection::RecordedMatch
            }
            _ => return Err(Error::Observation),
        };
        Ok((inspection, state))
    }

    fn open_inspected_prefix(
        directory: &Path,
        terms: &'a PreparedTerms,
        required: Option<Hash>,
    ) -> Result<(Self, JournalInspection), Error> {
        let recovery = terms.recovery()?;
        let (log, records, tail) = log::Log::read_prefix(directory, &terms.binding, true)?;
        log.require_checkpoint(required)?;
        let state = State::replay(records, &recovery)?;
        let (verified_checkpoint, journal_sha256) = log.checkpoint_with_digest()?;
        let inspection = JournalInspection {
            journal_sha256,
            verified_checkpoint,
            verified_phase: state.status(),
            verified_bytes: tail.start,
            trailing_bytes: tail.len(),
        };
        Ok((
            Self {
                log,
                terms,
                recovery,
                state,
            },
            inspection,
        ))
    }

    fn open_using(
        directory: &Path,
        terms: &'a PreparedTerms,
        required: Option<Hash>,
        read_only: bool,
    ) -> Result<Self, Error> {
        let recovery = terms.recovery()?;
        let (log, records) = log::Log::open(directory, &terms.binding, required, read_only)?;
        let state = State::replay(records, &recovery)?;
        if read_only {
            log.check()?;
        } else {
            log.confirm_durable()?;
        }
        Ok(Self {
            log,
            terms,
            recovery,
            state,
        })
    }

    pub fn status(&self) -> Result<Status, Error> {
        self.log.check()?;
        Ok(self.state.status())
    }

    /// Return the latest checked journal digest for independent retention.
    pub fn checkpoint(&self) -> Result<Hash, Error> {
        self.log.checkpoint()
    }

    /// Return the public completion if it has already passed durable recovery.
    pub fn retained_completion(&self) -> Result<Option<Signature>, Error> {
        self.log.check()?;
        Ok(self.state.completion)
    }

    /// Identify the retained short admission after reopening the journal.
    pub fn short_receipt_digest(&self) -> Result<Option<Hash>, Error> {
        self.log.check()?;
        Ok(self.state.short.as_ref().map(|(receipt, _)| *receipt))
    }

    fn append(&mut self, event: Event) -> Result<(), Error> {
        let log = &mut self.log;
        log.check()?;
        self.state.apply(event, &self.recovery, |validated| {
            log.append(&validated.encode())
        })
    }

    /// Record the exact short original and admission before deriving the long completion.
    pub fn recover(&mut self, observed: ShortObservation<'_>) -> Result<Signature, Error> {
        self.recover_with(observed, || {})
    }

    /// Recover from an admitted exact block JSON capture before contract receive.
    /// The caller authenticates the observer and selects the captured bytes.
    pub fn recover_from_rpc(&mut self, observed: RpcObservation<'_>) -> Result<Signature, Error> {
        self.recover_from_rpc_with(observed, || {})
    }

    fn recover_from_rpc_with(
        &mut self,
        observed: RpcObservation<'_>,
        after_charge: impl FnOnce(),
    ) -> Result<Signature, Error> {
        if observed.block_json.is_empty() || observed.block_json.len() > rpc::MAX_CAPTURE_BYTES {
            return Err(RpcError::Size.into());
        }
        let short = ShortEvidence::Rpc {
            block_json: observed.block_json.to_vec(),
            capture_digest: observed.capture_digest,
            block_hash: observed.block_hash,
        };
        self.recover_evidence(observed.receipt_digest, short, after_charge)
    }

    fn recover_with(
        &mut self,
        observed: ShortObservation<'_>,
        after_charge: impl FnOnce(),
    ) -> Result<Signature, Error> {
        self.log.check()?;
        let selected =
            ShortEvidence::Original(StoredOriginal::from_verified(&observed.selection.verify()?));
        self.recover_evidence(observed.receipt_digest, selected, after_charge)
    }

    fn recover_evidence(
        &mut self,
        receipt_digest: Hash,
        selected: ShortEvidence,
        after_charge: impl FnOnce(),
    ) -> Result<Signature, Error> {
        self.log.check()?;
        if let Some((receipt, original)) = &self.state.short {
            if *receipt != receipt_digest || *original != selected {
                return Err(Error::DifferentOriginal);
            }
            return self.state.completion.ok_or(Error::RecoveryOutcomeUnknown);
        }
        self.append(Event::Charge(receipt_digest, selected))?;
        after_charge();
        let (_, short) = self.state.short.as_ref().ok_or(Error::InvalidJournal)?;
        let completed = short.recover(&self.recovery)?;
        self.append(Event::Completion(completed))?;
        Ok(completed)
    }

    /// Retain separately supplied exact long bytes after checking the durable completion.
    pub fn retain_long(&mut self, selection: Selection<'_>) -> Result<(), Error> {
        self.log.check()?;
        let selected = StoredOriginal::from_verified(&selection.verify()?);
        if let Some(original) = &self.state.long {
            return if *original == selected {
                Ok(())
            } else {
                Err(Error::DifferentOriginal)
            };
        }
        self.append(Event::LongOriginal(selected))
    }

    /// Persist the unknown handoff outcome before returning owned original bytes.
    pub fn prepare_handoff(&mut self) -> Result<StoredOriginal, Error> {
        self.prepare_handoff_with(|| {})
    }

    fn prepare_handoff_with(
        &mut self,
        after_handoff: impl FnOnce(),
    ) -> Result<StoredOriginal, Error> {
        self.log.check()?;
        match self.state.handoff {
            None => self.append(Event::Handoff(HandoffRecord::Legacy))?,
            Some(HandoffRecord::Legacy) => (),
            Some(HandoffRecord::Selected(_)) => return Err(Error::OutOfOrder),
        }
        after_handoff();
        self.state.long.clone().ok_or(Error::OutOfOrder)
    }

    /// Sync a handoff selection before returning the retained long original.
    /// The caller verifies the review receipt and decides whether to disclose the bytes.
    pub fn prepare_selected_handoff(
        &mut self,
        selection: HandoffSelection,
    ) -> Result<StoredOriginal, Error> {
        self.prepare_selected_handoff_with(selection, || {})
    }

    fn prepare_selected_handoff_with(
        &mut self,
        selection: HandoffSelection,
        after_handoff: impl FnOnce(),
    ) -> Result<StoredOriginal, Error> {
        self.sync_selected_handoff(selection)?;
        after_handoff();
        self.state.long.clone().ok_or(Error::OutOfOrder)
    }

    /// Record a fresh, caller-verified selection without returning the original.
    /// The journal's exclusive lock and the history's shared lock span the sync.
    pub fn record_selected_handoff(
        &mut self,
        selection: HandoffSelection,
        history: &view_history::ReviewHistory,
        expected_view: Hash,
        producer_selection: Hash,
    ) -> Result<Hash, Error> {
        if self.checkpoint()? != selection.reviewed_checkpoint || self.state.handoff.is_some() {
            return Err(Error::Observation);
        }
        let view = history
            .checked_current_view(&expected_view)
            .map_err(|_| Error::Observation)?;
        if view.chain_id() != self.terms.chain_id
            || view.producer_selection_digest() != Some(producer_selection)
        {
            return Err(Error::Observation);
        }
        self.sync_selected_handoff(selection)?;
        self.checkpoint()
    }

    fn sync_selected_handoff(&mut self, selection: HandoffSelection) -> Result<(), Error> {
        let checkpoint = self.checkpoint()?;
        let original = self.state.long.as_ref().ok_or(Error::OutOfOrder)?;
        if selection.original_digest != original.original_digest
            || selection.block_hash != original.block_hash
        {
            return Err(Error::DifferentOriginal);
        }
        match self.state.handoff {
            None if selection.reviewed_checkpoint == checkpoint => {
                self.append(Event::Handoff(HandoffRecord::Selected(
                    selection.review_receipt_digest,
                )))?;
            }
            Some(HandoffRecord::Selected(_)) if self.selected_handoff()? == Some(selection) => (),
            Some(HandoffRecord::Legacy) => return Err(Error::OutOfOrder),
            _ => return Err(Error::Observation),
        }
        Ok(())
    }

    fn selected_handoff(&self) -> Result<Option<HandoffSelection>, Error> {
        let checkpoints = self.log.checkpoints()?;
        let Some(HandoffRecord::Selected(review_receipt_digest)) = self.state.handoff else {
            return Ok(None);
        };
        // The terminal handoff frame links to the checkpoint that was reviewed.
        let [.., reviewed_checkpoint, _] = checkpoints else {
            return Err(Error::InvalidJournal);
        };
        let original = self.state.long.as_ref().ok_or(Error::InvalidJournal)?;
        Ok(Some(HandoffSelection {
            reviewed_checkpoint: *reviewed_checkpoint,
            original_digest: original.original_digest,
            block_hash: original.block_hash,
            review_receipt_digest,
        }))
    }
}

#[cfg(test)]
mod tests;
