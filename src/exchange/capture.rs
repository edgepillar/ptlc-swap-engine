//! Durable custody of exact account captures used to replay one exchange.

#![allow(
    clippy::too_many_arguments,
    reason = "Phase 1 code, frozen: the change would alter its public API"
)]

use std::{io, path::Path};

use sha2::{Digest, Sha256};

use crate::{
    Error as JournalError, Hash, RecoveryJournal, account_rpc,
    archive::{ExchangeArchive, PrivateDirectory},
    funding, payout,
    rpc::{MAX_CAPTURE_BYTES, RpcBlock, RpcError},
    view_history::{self, Checkpoint, ViewHistory},
};

use super::{
    Error as ObservationError, LegEvidence, Observation, ReconcileError, Reconciliation,
    observed_exchange, reconcile_exchange,
};

pub(super) mod collection_attempt;
mod resolution_archive;
pub(super) use resolution_archive::{PendingResolutionManifest, ResolutionManifest};
pub use resolution_archive::{
    ReclaimReceipts, ResolutionRpcEvidence, ResolutionRpcLegEvidence, RetainedResolution,
};

const MAGIC: &[u8] = b"PTLC-NOM-ACCOUNT-CAPTURES-v1\0";
const RPC_MAGIC: &[u8] = b"PTLC-NOM-ACCOUNT-RPC-CAPTURES-v1\0";
const RESOLUTION_MAGIC: &[u8] = b"PTLC-NOM-RESOLUTION-RPC-CAPTURES-v1\0";
const COLLECTION_MAGIC: &[u8] = b"PTLC-NOM-COLLECTED-RESOLUTION-v1\0";
const RESOLUTION_V2_MAGIC: &[u8] = b"PTLC-NOM-RESOLUTION-RPC-CAPTURES-v2\0";
const COLLECTION_V2_MAGIC: &[u8] = b"PTLC-NOM-COLLECTED-RESOLUTION-v2\0";
const PER_LEG: usize = 4;
const REFERENCES: usize = 2 * PER_LEG;
const RESOLUTION_PER_LEG: usize = 8;
const RESOLUTION_REFERENCES: usize = 2 * RESOLUTION_PER_LEG;
const MAX_MANIFEST_BYTES: usize = RESOLUTION_V2_MAGIC.len() + (4 + RESOLUTION_REFERENCES) * 32;
const NO_OBJECT: Hash = [0; 32];

#[derive(Debug)]
pub enum CaptureError {
    Manifest,
    Digest,
    SnapshotSelection,
    CheckpointSelection,
    JournalSelection,
    Agreement,
    CandidateSelection,
    CollectionSelection,
    Storage(io::Error),
    Rpc(RpcError),
    AccountRead(account_rpc::Error),
    Journal(JournalError),
    History(view_history::Error),
    Observation(ObservationError),
    Reconciliation(ReconcileError),
    Resolution(super::resolution::Error),
    ResolutionReplay(super::resolution::ReplayError),
    ResolutionReview(super::resolution::review::Error),
}

impl From<io::Error> for CaptureError {
    fn from(error: io::Error) -> Self {
        Self::Storage(error)
    }
}

/// A durable capture reference and the result scoped to its selected checkpoint.
#[derive(Debug)]
pub struct RetainedCapture {
    pub digest: Hash,
    pub checkpoint: Checkpoint,
    pub observation: Observation,
}

/// Stores one file per exact account body and a separate manifest per selection.
pub struct CaptureArchive {
    pub(super) directory: PrivateDirectory,
}

/// Digests of retained RPC receipts for one leg.
pub struct RpcLegEvidence {
    pub create: Hash,
    pub create_receive: Option<Hash>,
    pub unlock_receive: Option<Hash>,
    pub recipient_receive: Option<Hash>,
}

pub struct RpcEvidence {
    pub short: Option<RpcLegEvidence>,
    pub long: Option<RpcLegEvidence>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Format {
    Bodies,
    RpcReceipts,
    ResolutionRpcReceipts,
    CollectedResolution,
    ResolutionRpcReceiptsV2,
    CollectedResolutionV2,
}

impl Format {
    fn magic(self) -> &'static [u8] {
        match self {
            Self::Bodies => MAGIC,
            Self::RpcReceipts => RPC_MAGIC,
            Self::ResolutionRpcReceipts => RESOLUTION_MAGIC,
            Self::CollectedResolution => COLLECTION_MAGIC,
            Self::ResolutionRpcReceiptsV2 => RESOLUTION_V2_MAGIC,
            Self::CollectedResolutionV2 => COLLECTION_V2_MAGIC,
        }
    }

    fn width(self) -> usize {
        match self {
            Self::Bodies | Self::RpcReceipts => PER_LEG,
            _ => RESOLUTION_PER_LEG,
        }
    }

    fn has_snapshot(self) -> bool {
        matches!(
            self,
            Self::CollectedResolution | Self::CollectedResolutionV2
        )
    }

    fn has_journal_checkpoint(self) -> bool {
        matches!(
            self,
            Self::ResolutionRpcReceiptsV2 | Self::CollectedResolutionV2
        )
    }

    fn header_bytes(self) -> usize {
        32 * (2 + usize::from(self.has_snapshot()) + usize::from(self.has_journal_checkpoint()))
    }
}

struct Manifest<const N: usize> {
    format: Format,
    binding: Hash,
    checkpoint: Hash,
    snapshot: Option<Hash>,
    journal_checkpoint: Option<Hash>,
    objects: [Hash; N],
}

impl<const N: usize> Manifest<N> {
    fn encode(&self) -> Result<Vec<u8>, CaptureError> {
        if self.format.has_snapshot() != self.snapshot.is_some()
            || self.snapshot == Some(NO_OBJECT)
            || self.format.has_journal_checkpoint() != self.journal_checkpoint.is_some()
            || self.journal_checkpoint == Some(NO_OBJECT)
        {
            return Err(CaptureError::Manifest);
        }
        let mut raw =
            Vec::with_capacity(self.format.magic().len() + self.format.header_bytes() + N * 32);
        raw.extend(self.format.magic());
        raw.extend(self.binding);
        raw.extend(self.checkpoint);
        if let Some(snapshot) = self.snapshot {
            raw.extend(snapshot);
        }
        if let Some(checkpoint) = self.journal_checkpoint {
            raw.extend(checkpoint);
        }
        for digest in self.objects {
            raw.extend(digest);
        }
        Ok(raw)
    }

    fn decode(raw: &[u8], format: Format) -> Result<Self, CaptureError> {
        let payload = raw
            .strip_prefix(format.magic())
            .ok_or(CaptureError::Manifest)?;
        let width = format.width();
        let header = format.header_bytes();
        if N != 2 * width || payload.len() != header + N * 32 {
            return Err(CaptureError::Manifest);
        }
        let binding = payload[..32]
            .try_into()
            .map_err(|_| CaptureError::Manifest)?;
        let checkpoint = payload[32..64]
            .try_into()
            .map_err(|_| CaptureError::Manifest)?;
        let field = |start| {
            let digest = payload[start..start + 32]
                .try_into()
                .map_err(|_| CaptureError::Manifest)?;
            if digest == NO_OBJECT {
                return Err(CaptureError::Manifest);
            }
            Ok(digest)
        };
        let snapshot = format.has_snapshot().then(|| field(64)).transpose()?;
        let journal_checkpoint = format
            .has_journal_checkpoint()
            .then(|| field(header - 32))
            .transpose()?;
        let mut objects = [NO_OBJECT; N];
        for (digest, chunk) in objects
            .iter_mut()
            .zip(payload[header..].as_chunks::<32>().0)
        {
            *digest = *chunk;
        }
        if (objects[0] == NO_OBJECT && objects[width] == NO_OBJECT)
            || objects
                .chunks_exact(width)
                .any(|leg| leg[0] == NO_OBJECT && leg[1..].iter().any(|hash| *hash != NO_OBJECT))
        {
            return Err(CaptureError::Manifest);
        }
        Ok(Self {
            format,
            binding,
            checkpoint,
            snapshot,
            journal_checkpoint,
            objects,
        })
    }
}

fn ordered(evidence: Option<LegEvidence<'_>>) -> [Option<&[u8]>; PER_LEG] {
    evidence
        .map(|leg| {
            [
                Some(leg.create),
                leg.create_receive,
                leg.unlock_receive,
                leg.recipient_receive,
            ]
        })
        .unwrap_or_default()
}

struct StoredLeg {
    create: Vec<u8>,
    create_receive: Option<Vec<u8>>,
    unlock_receive: Option<Vec<u8>>,
    recipient_receive: Option<Vec<u8>>,
}

impl StoredLeg {
    fn borrow(&self) -> LegEvidence<'_> {
        LegEvidence {
            create: &self.create,
            create_receive: self.create_receive.as_deref(),
            unlock_receive: self.unlock_receive.as_deref(),
            recipient_receive: self.recipient_receive.as_deref(),
        }
    }
}

fn load_leg(
    digests: &[Hash],
    read: &impl Fn(usize, &Hash) -> Result<Vec<u8>, CaptureError>,
) -> Result<Option<StoredLeg>, CaptureError> {
    let [create, create_receive, unlock_receive, recipient_receive] = digests else {
        return Err(CaptureError::Manifest);
    };
    if *create == NO_OBJECT {
        return Ok(None);
    }
    let optional = |index, digest: &Hash| {
        (*digest != NO_OBJECT)
            .then(|| read(index, digest))
            .transpose()
    };
    Ok(Some(StoredLeg {
        create: read(0, create)?,
        create_receive: optional(1, create_receive)?,
        unlock_receive: optional(2, unlock_receive)?,
        recipient_receive: optional(3, recipient_receive)?,
    }))
}

impl CaptureArchive {
    /// Use an existing private local directory for objects and manifests.
    pub fn open(path: &Path) -> Result<Self, CaptureError> {
        Ok(Self {
            directory: PrivateDirectory::open(path)?,
        })
    }

    /// Retain exact captures against a recorded checkpoint before returning its reference.
    pub fn retain_at(
        &self,
        journal: &RecoveryJournal<'_>,
        history: &ViewHistory,
        selected: &Hash,
        funding: &funding::Opening,
        assets: &payout::Opening,
        short: Option<LegEvidence<'_>>,
        long: Option<LegEvidence<'_>>,
    ) -> Result<RetainedCapture, CaptureError> {
        journal.status().map_err(CaptureError::Journal)?;
        if short.is_none() && long.is_none() {
            return Err(CaptureError::Manifest);
        }
        let bodies = [ordered(short), ordered(long)];
        let mut objects = [NO_OBJECT; REFERENCES];
        for (digest, body) in objects.iter_mut().zip(bodies.iter().flatten()) {
            if let Some(body) = body {
                RpcBlock::parse(body).map_err(CaptureError::Rpc)?;
                *digest = Sha256::digest(body).into();
                if *digest == NO_OBJECT {
                    return Err(CaptureError::Digest);
                }
            }
        }
        let (checkpoint, view) = history
            .checked_view(selected)
            .map_err(CaptureError::History)?;
        let observation = observed_exchange(journal, &view, funding, assets, short, long)
            .map_err(CaptureError::Observation)?;
        // A manifest is usable only after every referenced body is synced.
        for (digest, body) in objects.iter().zip(bodies.iter().flatten()) {
            if let Some(body) = body {
                let path = self.directory.digest_path(digest, "nblock");
                self.directory.retain(&path, body, MAX_CAPTURE_BYTES)?;
            }
        }
        let digest = self.retain_manifest(Manifest {
            format: Format::Bodies,
            binding: journal.terms.binding,
            checkpoint: checkpoint.digest,
            snapshot: None,
            journal_checkpoint: None,
            objects,
        })?;
        Ok(RetainedCapture {
            digest,
            checkpoint,
            observation,
        })
    }

    /// Reference retained exact RPC exchanges from the checkpoint's selected source.
    pub fn retain_rpc_at(
        &self,
        rpc_archive: &ExchangeArchive,
        journal: &RecoveryJournal<'_>,
        history: &ViewHistory,
        selected: &Hash,
        funding: &funding::Opening,
        assets: &payout::Opening,
        evidence: RpcEvidence,
    ) -> Result<RetainedCapture, CaptureError> {
        journal.status().map_err(CaptureError::Journal)?;
        if evidence.short.is_none() && evidence.long.is_none() {
            return Err(CaptureError::Manifest);
        }
        let ordered = |leg: Option<RpcLegEvidence>| {
            leg.map(|leg| {
                [
                    Some(leg.create),
                    leg.create_receive,
                    leg.unlock_receive,
                    leg.recipient_receive,
                ]
            })
            .unwrap_or_default()
        };
        let mut objects = [NO_OBJECT; REFERENCES];
        for (digest, supplied) in objects.iter_mut().zip(
            ordered(evidence.short)
                .into_iter()
                .chain(ordered(evidence.long)),
        ) {
            if let Some(supplied) = supplied {
                if supplied == NO_OBJECT {
                    return Err(CaptureError::Manifest);
                }
                *digest = supplied;
            }
        }
        let (checkpoint, view) = history
            .checked_view(selected)
            .map_err(CaptureError::History)?;
        let read = |_, digest: &Hash| read_rpc(rpc_archive, history.source_id(), digest);
        let short = load_leg(&objects[..PER_LEG], &read)?;
        let long = load_leg(&objects[PER_LEG..], &read)?;
        let observation = observed_exchange(
            journal,
            &view,
            funding,
            assets,
            short.as_ref().map(StoredLeg::borrow),
            long.as_ref().map(StoredLeg::borrow),
        )
        .map_err(CaptureError::Observation)?;
        let digest = self.retain_manifest(Manifest {
            format: Format::RpcReceipts,
            binding: journal.terms.binding,
            checkpoint: checkpoint.digest,
            snapshot: None,
            journal_checkpoint: None,
            objects,
        })?;
        Ok(RetainedCapture {
            digest,
            checkpoint,
            observation,
        })
    }

    fn retain_manifest<const N: usize>(&self, manifest: Manifest<N>) -> Result<Hash, CaptureError> {
        let raw = manifest.encode()?;
        let digest = Sha256::digest(&raw).into();
        self.retain_manifest_bytes(&digest, &raw)?;
        Ok(digest)
    }

    fn retain_manifest_bytes(&self, digest: &Hash, raw: &[u8]) -> Result<(), CaptureError> {
        let path = self.directory.digest_path(digest, "nswap");
        self.directory.retain(&path, raw, MAX_MANIFEST_BYTES)?;
        Ok(())
    }

    fn read_verified(
        &self,
        digest: &Hash,
        extension: &str,
        limit: usize,
    ) -> Result<Vec<u8>, CaptureError> {
        let path = self.directory.digest_path(digest, extension);
        let file = self.directory.open_read(&path)?;
        let raw = self.directory.read_file(&path, &file, limit)?;
        if <Hash>::from(Sha256::digest(&raw)) != *digest {
            return Err(CaptureError::Digest);
        }
        Ok(raw)
    }

    /// Load the exact captured bodies and replay them at the baseline and current head.
    pub fn reconcile(
        &self,
        journal: &RecoveryJournal<'_>,
        history: &ViewHistory,
        digest: &Hash,
        funding: &funding::Opening,
        assets: &payout::Opening,
    ) -> Result<Reconciliation, CaptureError> {
        let inputs = Replay {
            journal,
            history,
            funding,
            assets,
        };
        self.replay(digest, Format::Bodies, inputs, |digest| {
            self.read_verified(digest, "nblock", MAX_CAPTURE_BYTES)
        })
    }

    /// Replay a manifest only through its exact retained RPC requests and responses.
    pub fn reconcile_rpc(
        &self,
        rpc_archive: &ExchangeArchive,
        journal: &RecoveryJournal<'_>,
        history: &ViewHistory,
        digest: &Hash,
        funding: &funding::Opening,
        assets: &payout::Opening,
    ) -> Result<Reconciliation, CaptureError> {
        let inputs = Replay {
            journal,
            history,
            funding,
            assets,
        };
        self.replay(digest, Format::RpcReceipts, inputs, |digest| {
            read_rpc(rpc_archive, history.source_id(), digest)
        })
    }

    fn replay(
        &self,
        digest: &Hash,
        format: Format,
        inputs: Replay<'_, '_>,
        read: impl Fn(&Hash) -> Result<Vec<u8>, CaptureError>,
    ) -> Result<Reconciliation, CaptureError> {
        let Replay {
            journal,
            history,
            funding,
            assets,
        } = inputs;
        journal.status().map_err(CaptureError::Journal)?;
        let manifest = Manifest::<REFERENCES>::decode(
            &self.read_verified(digest, "nswap", MAX_MANIFEST_BYTES)?,
            format,
        )?;
        if manifest.binding != journal.terms.binding {
            return Err(CaptureError::Agreement);
        }
        let (short, long) = manifest.objects.split_at(PER_LEG);
        let read = |_, digest: &Hash| read(digest);
        let short = load_leg(short, &read)?;
        let long = load_leg(long, &read)?;
        reconcile_exchange(
            journal,
            history,
            &manifest.checkpoint,
            funding,
            assets,
            short.as_ref().map(StoredLeg::borrow),
            long.as_ref().map(StoredLeg::borrow),
        )
        .map_err(CaptureError::Reconciliation)
    }
}

struct Replay<'a, 't> {
    journal: &'a RecoveryJournal<'t>,
    history: &'a ViewHistory,
    funding: &'a funding::Opening,
    assets: &'a payout::Opening,
}

fn read_rpc(
    archive: &ExchangeArchive,
    source_id: Hash,
    digest: &Hash,
) -> Result<Vec<u8>, CaptureError> {
    account_rpc::load(archive, source_id, digest)
        .map(|capture| capture.body)
        .map_err(CaptureError::AccountRead)
}
