#![forbid(unsafe_code)]
#![cfg(unix)]

//! Durable recovery of public completions for the fixed-recipient NoM profile.

mod log;

use std::{io, path::Path};

use ptlc_crypto_core::{
    AdaptorPoint, PreSignature, VerificationKey,
    nom_original::{OriginalError, VerifiedOriginalSend, verify_original_send},
    nom_unlock::{FixedUnlock, UnlockError, recovery::{FixedRecovery, RecoveryError, RecoveryLeg}},
};
use sha2::{Digest, Sha256};

pub(crate) const MAX_ORIGINAL: usize = 8192;
type Hash = [u8; 32];
type Signature = [u8; 64];

#[derive(Debug)]
pub enum Error {
    Busy,
    InvalidJournal,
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
    Storage(io::Error),
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Storage(error)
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
    entry_key: VerificationKey,
    pre_signature: PreSignature,
}

impl Leg {
    fn new(chain: u64, terms: &LegTerms) -> Result<Self, Error> {
        Ok(Self {
            unlock: FixedUnlock::new(chain, terms.entry_id, terms.recipient).map_err(Error::Unlock)?,
            entry_key: VerificationKey::from_bytes(terms.entry_key).map_err(Error::Core)?,
            pre_signature: PreSignature::from_bytes(&terms.pre_signature).map_err(Error::Core)?,
        })
    }

    fn recovery_leg(&self) -> RecoveryLeg<'_> {
        RecoveryLeg { unlock: &self.unlock, entry_key: &self.entry_key, pre_signature: &self.pre_signature }
    }
}

/// Canonically bound recovery context that must outlive the journal owner.
pub struct PreparedTerms {
    binding: Hash,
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
            short: Leg::new(terms.chain_id, &terms.short)?,
            long: Leg::new(terms.chain_id, &terms.long)?,
            adaptor: AdaptorPoint::from_bytes(terms.adaptor).map_err(Error::Core)?,
        };
        Ok(prepared)
    }

    fn recovery(&self) -> Result<FixedRecovery<'_>, Error> {
        FixedRecovery::new(self.short.recovery_leg(), self.long.recovery_leg(), &self.adaptor)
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
        verify_original_send(self.original, &self.original_digest, &self.block_hash).map_err(Error::Original)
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
        verify_original_send(&self.original, &self.original_digest, &self.block_hash).map_err(Error::Original)
    }

    fn encode_into(&self, bytes: &mut Vec<u8>) {
        bytes.extend(self.original_digest);
        bytes.extend(self.block_hash);
        bytes.extend(&self.original);
    }

    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (identifiers, original) = bytes.split_at_checked(64).ok_or(Error::InvalidJournal)?;
        if original.is_empty() || original.len() > MAX_ORIGINAL {
            return Err(Error::InvalidJournal);
        }
        Ok(Self {
            original_digest: fixed(&identifiers[..32])?,
            block_hash: fixed(&identifiers[32..])?,
            original: original.to_vec(),
        })
    }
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

enum Event {
    Charge(Hash, StoredOriginal),
    Completion(Signature),
    LongOriginal(StoredOriginal),
    Handoff,
}

impl Event {
    fn encode(&self) -> Vec<u8> {
        match self {
            Self::Charge(receipt, original) => {
                let mut bytes = vec![1];
                bytes.extend(receipt);
                original.encode_into(&mut bytes);
                bytes
            }
            Self::Completion(signature) => std::iter::once(2).chain(*signature).collect(),
            Self::LongOriginal(original) => {
                let mut bytes = vec![3];
                original.encode_into(&mut bytes);
                bytes
            }
            Self::Handoff => vec![4],
        }
    }

    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        match bytes.split_first() {
            Some((1, body)) => {
                let (receipt, original) = body.split_at_checked(32).ok_or(Error::InvalidJournal)?;
                Ok(Self::Charge(fixed(receipt)?, StoredOriginal::decode(original)?))
            }
            Some((2, body)) => Ok(Self::Completion(fixed(body)?)),
            Some((3, body)) => Ok(Self::LongOriginal(StoredOriginal::decode(body)?)),
            Some((4, [])) => Ok(Self::Handoff),
            _ => Err(Error::InvalidJournal),
        }
    }
}

#[derive(Default)]
struct State {
    short: Option<(Hash, StoredOriginal)>,
    completion: Option<Signature>,
    long: Option<StoredOriginal>,
    handoff: bool,
}

impl State {
    fn status(&self) -> Status {
        match (&self.short, &self.completion, &self.long, self.handoff) {
            (_, _, _, true) => Status::HandoffOutcomeUnknown,
            (_, _, Some(_), _) => Status::LongOriginalRetained,
            (_, Some(_), _, _) => Status::LongCompletionRetained,
            (Some(_), _, _, _) => Status::RecoveryOutcomeUnknown,
            _ => Status::Empty,
        }
    }

    fn apply(&mut self, event: Event, recovery: &FixedRecovery<'_>) -> Result<(), Error> {
        match (self.status(), event) {
            (Status::Empty, Event::Charge(receipt, short)) => {
                if receipt == [0; 32] {
                    return Err(Error::Observation);
                }
                recovery.check_short_original(&short.verify()?).map_err(Error::Recovery)?;
                self.short = Some((receipt, short));
            }
            (Status::RecoveryOutcomeUnknown, Event::Completion(completion)) => {
                recovery.check_long_completion(&completion).map_err(Error::Recovery)?;
                self.completion = Some(completion);
            }
            (Status::LongCompletionRetained, Event::LongOriginal(long)) => {
                let completion = self.completion.as_ref().ok_or(Error::OutOfOrder)?;
                recovery.check_long_original(completion, &long.verify()?).map_err(Error::Recovery)?;
                self.long = Some(long);
            }
            (Status::LongOriginalRetained, Event::Handoff) => self.handoff = true,
            _ => return Err(Error::OutOfOrder),
        }
        Ok(())
    }
}

/// Exclusive owner of a bounded local recovery journal.
pub struct RecoveryJournal<'a> {
    log: log::Log,
    recovery: FixedRecovery<'a>,
    state: State,
}

impl<'a> RecoveryJournal<'a> {
    /// Create a new journal in the caller's existing private directory.
    pub fn create(directory: &Path, terms: &'a PreparedTerms) -> Result<Self, Error> {
        let recovery = terms.recovery()?;
        let log = log::Log::create(directory, &terms.binding)?;
        Ok(Self { log, recovery, state: State::default() })
    }

    /// Open and validate the existing journal under the exact selected terms.
    pub fn open(directory: &Path, terms: &'a PreparedTerms) -> Result<Self, Error> {
        let recovery = terms.recovery()?;
        let (log, records) = log::Log::open(directory, &terms.binding)?;
        let mut state = State::default();
        for bytes in records {
            state.apply(Event::decode(&bytes)?, &recovery)?;
        }
        log.confirm_durable()?;
        Ok(Self { log, recovery, state })
    }

    pub fn status(&self) -> Result<Status, Error> {
        self.log.check()?;
        Ok(self.state.status())
    }

    fn append(&mut self, event: Event) -> Result<(), Error> {
        self.log.check()?;
        let wire = event.encode();
        self.state.apply(event, &self.recovery)?;
        self.log.append(&wire)
    }

    /// Record the exact short original and admission before deriving the long completion.
    pub fn recover(&mut self, observed: ShortObservation<'_>) -> Result<Signature, Error> {
        self.recover_with(observed, || {})
    }

    fn recover_with(
        &mut self,
        observed: ShortObservation<'_>,
        after_charge: impl FnOnce(),
    ) -> Result<Signature, Error> {
        self.log.check()?;
        let short = observed.selection.verify()?;
        let selected = StoredOriginal::from_verified(&short);
        if let Some((receipt, original)) = &self.state.short {
            if *receipt != observed.receipt_digest || *original != selected {
                return Err(Error::DifferentOriginal);
            }
            return self.state.completion.ok_or(Error::RecoveryOutcomeUnknown);
        }
        self.append(Event::Charge(observed.receipt_digest, selected))?;
        after_charge();
        let completed = self.recovery.recover_from_short(&short).map_err(Error::Recovery)?;
        self.append(Event::Completion(completed.signature))?;
        Ok(completed.signature)
    }

    /// Retain separately supplied exact long bytes after checking the durable completion.
    pub fn retain_long(&mut self, selection: Selection<'_>) -> Result<(), Error> {
        self.log.check()?;
        let selected = StoredOriginal::from_verified(&selection.verify()?);
        if let Some(original) = &self.state.long {
            return if *original == selected { Ok(()) } else { Err(Error::DifferentOriginal) };
        }
        self.append(Event::LongOriginal(selected))
    }

    /// Persist the unknown handoff outcome before returning owned original bytes.
    pub fn prepare_handoff(&mut self) -> Result<StoredOriginal, Error> {
        self.prepare_handoff_with(|| {})
    }

    fn prepare_handoff_with(&mut self, after_handoff: impl FnOnce()) -> Result<StoredOriginal, Error> {
        self.log.check()?;
        if !self.state.handoff {
            self.append(Event::Handoff)?;
        }
        after_handoff();
        self.state.long.clone().ok_or(Error::OutOfOrder)
    }
}

#[cfg(test)]
mod tests;
