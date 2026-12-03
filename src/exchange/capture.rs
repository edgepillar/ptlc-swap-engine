//! Durable custody of exact account captures used to replay one exchange.

use std::{io, path::Path};

use sha2::{Digest, Sha256};

use crate::{Error as JournalError, Hash, RecoveryJournal, archive::PrivateDirectory, funding, payout,
    rpc::{MAX_CAPTURE_BYTES, RpcBlock, RpcError}, view_history::{self, Checkpoint, ViewHistory}};

use super::{Error as ObservationError, LegEvidence, Observation, ReconcileError, Reconciliation, observed_exchange, reconcile_exchange};

const MAGIC: &[u8] = b"PTLC-NOM-ACCOUNT-CAPTURES-v1\0";
const PER_LEG: usize = 4;
const REFERENCES: usize = 2 * PER_LEG;
const MANIFEST_BYTES: usize = MAGIC.len() + (2 + REFERENCES) * 32;
const NO_OBJECT: Hash = [0; 32];

#[derive(Debug)]
pub enum CaptureError {
    Manifest,
    Digest,
    Agreement,
    Storage(io::Error),
    Rpc(RpcError),
    Journal(JournalError),
    History(view_history::Error),
    Observation(ObservationError),
    Reconciliation(ReconcileError),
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
    directory: PrivateDirectory,
}

struct Manifest {
    binding: Hash,
    checkpoint: Hash,
    objects: [Hash; REFERENCES],
}

impl Manifest {
    fn encode(&self) -> Vec<u8> {
        let mut raw = Vec::with_capacity(MANIFEST_BYTES);
        raw.extend(MAGIC);
        raw.extend(self.binding);
        raw.extend(self.checkpoint);
        for digest in self.objects {
            raw.extend(digest);
        }
        raw
    }

    fn decode(raw: &[u8]) -> Result<Self, CaptureError> {
        let payload = raw.strip_prefix(MAGIC).ok_or(CaptureError::Manifest)?;
        if raw.len() != MANIFEST_BYTES {
            return Err(CaptureError::Manifest);
        }
        let binding = payload[..32].try_into().map_err(|_| CaptureError::Manifest)?;
        let checkpoint = payload[32..64].try_into().map_err(|_| CaptureError::Manifest)?;
        let mut objects = [NO_OBJECT; REFERENCES];
        for (digest, chunk) in objects.iter_mut().zip(payload[64..].chunks_exact(32)) {
            digest.copy_from_slice(chunk);
        }
        if (objects[0] == NO_OBJECT && objects[PER_LEG] == NO_OBJECT)
            || objects.chunks_exact(PER_LEG).any(|leg| leg[0] == NO_OBJECT && leg[1..].iter().any(|hash| *hash != NO_OBJECT))
        {
            return Err(CaptureError::Manifest);
        }
        Ok(Self { binding, checkpoint, objects })
    }
}

fn ordered(evidence: Option<LegEvidence<'_>>) -> [Option<&[u8]>; PER_LEG] {
    evidence.map(|leg| [Some(leg.create), leg.create_receive, leg.unlock_receive, leg.recipient_receive])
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
        LegEvidence { create: &self.create, create_receive: self.create_receive.as_deref(),
            unlock_receive: self.unlock_receive.as_deref(), recipient_receive: self.recipient_receive.as_deref() }
    }
}

impl CaptureArchive {
    /// Use an existing private local directory for objects and manifests.
    pub fn open(path: &Path) -> Result<Self, CaptureError> {
        Ok(Self { directory: PrivateDirectory::open(path)? })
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
        let (checkpoint, view) = history.checked_view(selected).map_err(CaptureError::History)?;
        let observation = observed_exchange(journal, &view, funding, assets, short, long).map_err(CaptureError::Observation)?;
        // A manifest is usable only after every referenced body is synced.
        for (digest, body) in objects.iter().zip(bodies.iter().flatten()) {
            if let Some(body) = body {
                let path = self.directory.digest_path(digest, "nblock");
                self.directory.retain(&path, body, MAX_CAPTURE_BYTES)?;
            }
        }
        let raw = Manifest { binding: journal.terms.binding, checkpoint: checkpoint.digest, objects }.encode();
        let digest = Sha256::digest(&raw).into();
        let path = self.directory.digest_path(&digest, "nswap");
        self.directory.retain(&path, &raw, MANIFEST_BYTES)?;
        Ok(RetainedCapture { digest, checkpoint, observation })
    }

    fn read_verified(&self, digest: &Hash, extension: &str, limit: usize) -> Result<Vec<u8>, CaptureError> {
        let path = self.directory.digest_path(digest, extension);
        let file = self.directory.open_file(&path, false)?;
        let raw = self.directory.read_file(&path, &file, limit)?;
        if <Hash>::from(Sha256::digest(&raw)) != *digest {
            return Err(CaptureError::Digest);
        }
        Ok(raw)
    }

    fn load_leg(&self, digests: &[Hash]) -> Result<Option<StoredLeg>, CaptureError> {
        if digests[0] == NO_OBJECT {
            return Ok(None);
        }
        let read = |digest| {
            (digest != &NO_OBJECT).then(|| self.read_verified(digest, "nblock", MAX_CAPTURE_BYTES)).transpose()
        };
        let create = self.read_verified(&digests[0], "nblock", MAX_CAPTURE_BYTES)?;
        Ok(Some(StoredLeg { create, create_receive: read(&digests[1])?,
            unlock_receive: read(&digests[2])?, recipient_receive: read(&digests[3])? }))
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
        journal.status().map_err(CaptureError::Journal)?;
        let manifest = Manifest::decode(&self.read_verified(digest, "nswap", MANIFEST_BYTES)?)?;
        if manifest.binding != journal.terms.binding {
            return Err(CaptureError::Agreement);
        }
        let (short, long) = manifest.objects.split_at(PER_LEG);
        let short = self.load_leg(short)?;
        let long = self.load_leg(long)?;
        reconcile_exchange(journal, history, &manifest.checkpoint, funding, assets,
            short.as_ref().map(StoredLeg::borrow), long.as_ref().map(StoredLeg::borrow)).map_err(CaptureError::Reconciliation)
    }
}
